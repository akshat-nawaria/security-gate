"""GitHub: parse the input, pin it to an exact commit, and stream the code tarball.

Why `git ls-remote` instead of the REST API: unauthenticated REST calls are limited to 60/hour,
which a demo with many scans would exhaust. `ls-remote` is the lightweight call git itself uses.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import time
from collections.abc import Iterator
from dataclasses import dataclass

import httpx

from scanner.ingest.errors import BadInput, DownloadFailed, LimitExceeded, NotFound, ToolMissing
from scanner.shared.models import Limits

_OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
_SHORT_SHA = re.compile(r"^[0-9a-f]{7,39}$")
_BAD_REF = re.compile(r"[\x00-\x20~^:?*\[\\]|\.\.|@\{|//|\.lock$|/$|\.$")
_URL = re.compile(
    r"^(?:https?://)?(?:www\.)?github\.com/(?P<owner>[^/]+)/(?P<repo>[^/?#]+?)(?:\.git)?"
    r"(?:/(?:(?:tree|commit)/(?P<ref>[^?#]+?))?)?/?(?:[?#].*)?$",
    re.IGNORECASE,
)
_SHORTHAND = re.compile(r"^(?P<owner>[A-Za-z0-9-]+)/(?P<repo>[A-Za-z0-9._-]+?)(?:\.git)?$")

ALLOWED_DOWNLOAD_HOSTS = frozenset({"codeload.github.com", "api.github.com", "github.com"})
LS_REMOTE_TIMEOUT = 20


@dataclass(frozen=True)
class RepoSpec:
    owner: str
    repo: str
    ref: str | None = None

    @property
    def url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}.git"

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.repo}"


@dataclass(frozen=True)
class Resolved:
    commit: str
    resolved_ref: str | None  # e.g. "refs/heads/main"; None when a full commit was given
    default_branch: bool


def looks_like_github(text: str) -> bool:
    return bool(_URL.match(text.strip()) or _SHORTHAND.match(text.strip()))


def parse_repo(text: str, ref: str | None = None) -> RepoSpec:
    s = text.strip()
    m = _URL.match(s) or _SHORTHAND.match(s)
    if not m:
        if "://" in s and "github.com" not in s.lower():
            raise BadInput("Only GitHub repositories are supported for now (GitLab/Bitbucket come later).")
        raise BadInput(f"Not a GitHub repository address: {text!r}")
    owner, repo = m.group("owner"), m.group("repo")
    url_ref = m.groupdict().get("ref")
    if not _OWNER.match(owner) or not _REPO.match(repo) or repo in {".", ".."}:
        raise BadInput(f"Invalid GitHub owner or repository name: {owner}/{repo}")
    if ref and url_ref and ref != url_ref:
        raise BadInput(f"Two different versions given: {url_ref!r} in the URL and {ref!r} as --ref.")
    final_ref = ref or (url_ref.strip("/") if url_ref else None)
    if final_ref is not None:
        validate_ref(final_ref)
    return RepoSpec(owner, repo, final_ref)


def validate_ref(ref: str) -> None:
    # Leading '-' would be read by git as an option (argument injection). The rest follows git's ref rules.
    if not ref or ref.startswith(("-", "/")) or len(ref) > 255 or _BAD_REF.search(ref):
        raise BadInput(f"Invalid branch/tag/commit name: {ref!r}")


# ---------------------------------------------------------------- resolve


def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_TERMINAL_PROMPT="0",       # never wait for a username/password prompt
        GCM_INTERACTIVE="never",       # Git Credential Manager (Windows): never pop up a login window
        GIT_ASKPASS="",
        SSH_ASKPASS="",
    )
    return env


def run_ls_remote(spec: RepoSpec, patterns: list[str], symref: bool = False) -> str:
    git = shutil.which("git")
    if git is None:
        raise ToolMissing("git is not installed or not on PATH; it is needed to look up GitHub versions.")
    args = [
        git,
        "-c", "credential.helper=",          # no stored credentials, no helper prompts
        "-c", "core.askPass=",
        "-c", "protocol.allow=never",        # only https, never file://, ext::, ssh ...
        "-c", "protocol.https.allow=always",
        "ls-remote",
    ]
    if symref:
        args.append("--symref")
    args += [spec.url, *patterns]
    try:
        proc = subprocess.run(  # noqa: S603 — argument list, no shell, inputs validated by parse_repo
            args, capture_output=True, text=True, timeout=LS_REMOTE_TIMEOUT, env=_git_env(),
            stdin=subprocess.DEVNULL, check=False,
        )
    except subprocess.TimeoutExpired as e:
        raise DownloadFailed(f"GitHub did not answer within {LS_REMOTE_TIMEOUT} s. Try again.") from e
    if proc.returncode != 0:
        err = proc.stderr.lower()
        if proc.returncode == 128 and ("not found" in err or "could not read username" in err
                                       or "authentication" in err or "terminal prompts disabled" in err):
            raise NotFound(
                f"Repo {spec.slug} not found, or it's private. "
                "Private repos will be supported through our GitHub App."
            )
        raise DownloadFailed(f"git ls-remote failed (exit {proc.returncode}): {proc.stderr.strip()[:300]}")
    return proc.stdout


def parse_ls_remote(output: str) -> tuple[dict[str, str], str | None]:
    """Return ({ref: sha}, symref target of HEAD if present)."""
    refs: dict[str, str] = {}
    head_target: str | None = None
    for line in output.splitlines():
        if line.startswith("ref: "):
            target, _, name = line[5:].partition("\t")
            if name == "HEAD":
                head_target = target
            continue
        sha, _, name = line.partition("\t")
        if _FULL_SHA.match(sha) and name:
            refs[name] = sha
    return refs, head_target


def pick_ref(refs: dict[str, str], ref: str) -> tuple[str, str] | None:
    """Prefer a branch, then an annotated tag's commit (peeled ^{}), then a lightweight tag."""
    if ref.startswith("refs/"):
        candidates = [ref + "^{}", ref]
    else:
        candidates = [f"refs/heads/{ref}", f"refs/tags/{ref}^{{}}", f"refs/tags/{ref}"]
    for c in candidates:
        if c in refs:
            return refs[c], c.removesuffix("^{}")
    return None


def resolve(spec: RepoSpec) -> Resolved:
    if spec.ref is None:
        refs, head = parse_ls_remote(run_ls_remote(spec, ["HEAD"], symref=True))
        if "HEAD" not in refs:
            raise NotFound(f"Repo {spec.slug} has no default branch (is it empty?).")
        return Resolved(refs["HEAD"], head, default_branch=True)
    if _FULL_SHA.match(spec.ref.lower()):
        return Resolved(spec.ref.lower(), None, default_branch=False)
    if spec.ref.startswith("refs/"):
        patterns = [spec.ref, spec.ref + "^{}"]
    else:
        patterns = [f"refs/heads/{spec.ref}", f"refs/tags/{spec.ref}", f"refs/tags/{spec.ref}^{{}}"]
    refs, _ = parse_ls_remote(run_ls_remote(spec, patterns))
    picked = pick_ref(refs, spec.ref)
    if picked is None:
        # Empty output with exit 0 means "no such ref" — never treat it as success.
        if _SHORT_SHA.match(spec.ref.lower()):
            raise BadInput(
                f"{spec.ref!r} looks like a short commit id. Please give the full 40-character commit "
                "or a branch/tag name."
            )
        raise NotFound(f"Branch or tag {spec.ref!r} not found in {spec.slug}.")
    return Resolved(picked[0], picked[1], default_branch=False)


# ---------------------------------------------------------------- download


class StreamReader(io.RawIOBase):
    """A file-like view over an httpx byte stream that enforces the download cap and the deadline."""

    def __init__(self, chunks: Iterator[bytes], limits: Limits, started: float) -> None:
        self._chunks = chunks
        self._buf = b""
        self._limits = limits
        self._started = started
        self.bytes_read = 0

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:  # type: ignore[no-untyped-def]
        while not self._buf:
            if time.monotonic() - self._started > self._limits.total_seconds:
                raise LimitExceeded("time", f"{self._limits.total_seconds:.0f} s")
            try:
                chunk = next(self._chunks)
            except StopIteration:
                return 0
            except httpx.TimeoutException as e:
                raise DownloadFailed(f"Download stalled for {self._limits.read_idle_seconds:.0f} s.") from e
            except httpx.HTTPError as e:
                raise DownloadFailed(f"Download interrupted: {e}") from e
            self.bytes_read += len(chunk)
            if self.bytes_read > self._limits.max_download_bytes:
                raise LimitExceeded("download", f"{self._limits.max_download_bytes // (1024 * 1024)} MB")
            self._buf = chunk
        n = min(len(b), len(self._buf))
        b[:n] = self._buf[:n]
        self._buf = self._buf[n:]
        return n


def _check_host(request: httpx.Request) -> None:
    # Redirects may only stay on GitHub's own download hosts.
    if request.url.host not in ALLOWED_DOWNLOAD_HOSTS or request.url.scheme != "https":
        raise DownloadFailed(f"Refusing to download from unexpected host {request.url.host}.")


def make_client(limits: Limits, transport: httpx.BaseTransport | None = None) -> httpx.Client:
    timeout = httpx.Timeout(connect=limits.connect_seconds, read=limits.read_idle_seconds,
                            write=limits.read_idle_seconds, pool=limits.connect_seconds)
    return httpx.Client(
        timeout=timeout, follow_redirects=True, transport=transport,
        headers={"User-Agent": "security-scanner-ingest/0.1"},
        event_hooks={"request": [_check_host]},
    )


def tarball_url(spec: RepoSpec, commit: str, token: str | None) -> str:
    if token:
        # The API endpoint accepts a token (private repos) and redirects to a short-lived codeload URL.
        return f"https://api.github.com/repos/{spec.owner}/{spec.repo}/tarball/{commit}"
    return f"https://codeload.github.com/{spec.owner}/{spec.repo}/tar.gz/{commit}"


def open_tarball(client: httpx.Client, spec: RepoSpec, commit: str, token: str | None = None) -> httpx.Response:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    req = client.build_request("GET", tarball_url(spec, commit, token), headers=headers)
    try:
        resp = client.send(req, stream=True)
    except httpx.TimeoutException as e:
        raise DownloadFailed("GitHub did not respond in time.") from e
    except httpx.HTTPError as e:
        raise DownloadFailed(f"Could not reach GitHub: {e}") from e
    if resp.status_code == 404:
        resp.close()
        raise NotFound(f"Commit {commit[:12]} not found in {spec.slug} (or the repo is private).")
    if resp.status_code != 200:
        resp.close()
        raise DownloadFailed(f"GitHub returned HTTP {resp.status_code} for the code download.")
    return resp
