"""GitHub input parsing, version resolution, download limits and the commit cache — all offline."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from helpers import Entry, TarSpec, make_tar_gz

from scanner.ingest import github
from scanner.ingest.cache import Cache
from scanner.ingest.errors import BadInput, DownloadFailed, LimitExceeded, NotFound
from scanner.ingest.pipeline import ingest
from scanner.shared.models import Limits

SHA = "a" * 40


# ---------------------------------------------------------------- parsing

@pytest.mark.parametrize(
    ("text", "owner", "repo", "ref"),
    [
        ("https://github.com/OWASP/NodeGoat", "OWASP", "NodeGoat", None),
        ("https://github.com/OWASP/NodeGoat.git", "OWASP", "NodeGoat", None),
        ("https://github.com/OWASP/NodeGoat/", "OWASP", "NodeGoat", None),
        ("github.com/OWASP/NodeGoat", "OWASP", "NodeGoat", None),
        ("OWASP/NodeGoat", "OWASP", "NodeGoat", None),
        ("https://github.com/o/r/tree/main", "o", "r", "main"),
        ("https://github.com/o/r/tree/feature/login-fix", "o", "r", "feature/login-fix"),
        (f"https://github.com/o/r/commit/{SHA}", "o", "r", SHA),
        ("https://www.github.com/o/my.repo_name-2?tab=readme", "o", "my.repo_name-2", None),
    ],
)
def test_parse_repo(text: str, owner: str, repo: str, ref: str | None) -> None:
    spec = github.parse_repo(text)
    assert (spec.owner, spec.repo, spec.ref) == (owner, repo, ref)


@pytest.mark.parametrize(
    "text",
    [
        "https://gitlab.com/o/r",
        "https://github.com/-bad/repo",
        "https://github.com/o/..",
        "https://github.com/o/r; rm -rf /",
        "not a repo at all",
        "https://github.com/o/r/tree/--upload-pack=evil",   # option injection via ref
        "https://github.com/o/r/tree/a..b",
    ],
)
def test_parse_repo_rejects(text: str) -> None:
    with pytest.raises(BadInput):
        github.parse_repo(text)


def test_conflicting_refs_rejected() -> None:
    with pytest.raises(BadInput, match="Two different"):
        github.parse_repo("https://github.com/o/r/tree/main", ref="dev")


# ---------------------------------------------------------------- resolution

LS_DEFAULT = f"ref: refs/heads/main\tHEAD\n{SHA}\tHEAD\n"
LS_TAGS = (
    f"{'1' * 40}\trefs/tags/v1.0\n"
    f"{'2' * 40}\trefs/tags/v1.0^{{}}\n"
    f"{'3' * 40}\trefs/heads/v1.0\n"
)


def test_parse_ls_remote_default_branch() -> None:
    refs, head = github.parse_ls_remote(LS_DEFAULT)
    assert refs == {"HEAD": SHA}
    assert head == "refs/heads/main"


def test_pick_ref_prefers_branch_then_peeled_tag() -> None:
    refs, _ = github.parse_ls_remote(LS_TAGS)
    assert github.pick_ref(refs, "v1.0") == ("3" * 40, "refs/heads/v1.0")
    del refs["refs/heads/v1.0"]
    assert github.pick_ref(refs, "v1.0") == ("2" * 40, "refs/tags/v1.0")  # the commit, not the tag object


def fake_ls_remote(output: str):  # type: ignore[no-untyped-def]
    calls: list[list[str]] = []

    def run(spec, patterns, symref=False):  # type: ignore[no-untyped-def]
        calls.append(patterns)
        return output

    return run, calls


def test_missing_branch_is_an_error_not_an_empty_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    run, _ = fake_ls_remote("")  # git exits 0 with no output for a missing branch
    monkeypatch.setattr(github, "run_ls_remote", run)
    with pytest.raises(NotFound, match="not found"):
        github.resolve(github.RepoSpec("o", "r", "no-such-branch"))


def test_short_sha_is_refused_politely(monkeypatch: pytest.MonkeyPatch) -> None:
    run, _ = fake_ls_remote("")
    monkeypatch.setattr(github, "run_ls_remote", run)
    with pytest.raises(BadInput, match="full 40-character"):
        github.resolve(github.RepoSpec("o", "r", "a1b2c3d"))


def test_full_sha_needs_no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    run, calls = fake_ls_remote("")
    monkeypatch.setattr(github, "run_ls_remote", run)
    assert github.resolve(github.RepoSpec("o", "r", SHA.upper())).commit == SHA
    assert calls == []


# ---------------------------------------------------------------- download + cache

class FakeGitHub(httpx.BaseTransport):
    """Serves one tarball from codeload and counts requests."""

    def __init__(self, body: bytes, status: int = 200, chunk: int = 4096) -> None:
        self.body, self.status, self.chunk, self.calls = body, status, chunk, 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        assert request.url.host == "codeload.github.com"
        assert request.url.path == f"/o/r/tar.gz/{SHA}"
        stream = httpx.ByteStream(self.body) if self.chunk >= len(self.body) else _Chunked(self.body, self.chunk)
        return httpx.Response(self.status, stream=stream)


class _Chunked(httpx.SyncByteStream):
    def __init__(self, body: bytes, size: int) -> None:
        self.body, self.size = body, size

    def __iter__(self):  # type: ignore[no-untyped-def]
        for i in range(0, len(self.body), self.size):
            yield self.body[i : i + self.size]


@pytest.fixture
def resolved_default(monkeypatch: pytest.MonkeyPatch) -> None:
    run, _ = fake_ls_remote(LS_DEFAULT)
    monkeypatch.setattr(github, "run_ls_remote", run)


def repo_tarball() -> bytes:
    return make_tar_gz(TarSpec([
        Entry("app/main.py", b"from fastapi import FastAPI\n"),
        Entry("requirements.txt", b"fastapi==0.115\n"),
        Entry(".env", b"OPENAI_API_KEY=sk-test\n"),
    ]))


def test_second_scan_of_same_commit_downloads_nothing(tmp_path: Path, resolved_default: None) -> None:
    cache = Cache(tmp_path / "cache")
    transport = FakeGitHub(repo_tarball())

    first = ingest("o/r", cache=cache, transport=transport)
    assert transport.calls == 1
    assert first.stats.cache_hit is False
    assert first.stats.bytes_downloaded > 0
    assert first.source.commit_sha == SHA
    assert first.framework_hints == ["fastapi"]

    second = ingest("https://github.com/o/r", cache=cache, transport=transport)
    assert transport.calls == 1, "cache hit must make zero download requests"
    assert second.stats.cache_hit is True
    assert second.stats.bytes_downloaded == 0
    assert [f.path for f in second.files] == [f.path for f in first.files]
    assert Path(second.root, "app", "main.py").read_bytes() == b"from fastapi import FastAPI\n"


def test_cached_files_are_read_only(tmp_path: Path, resolved_default: None) -> None:
    snap = ingest("o/r", cache=Cache(tmp_path / "cache"), transport=FakeGitHub(repo_tarball()))
    with pytest.raises(PermissionError):
        Path(snap.root, "app", "main.py").write_text("tampered")


def test_failed_download_leaves_no_cache_entry(tmp_path: Path, resolved_default: None) -> None:
    cache = Cache(tmp_path / "cache")
    with pytest.raises(LimitExceeded, match="download"):
        ingest("o/r", cache=cache, transport=FakeGitHub(repo_tarball()), limits=Limits(max_download_bytes=100))
    assert cache.load(cache.entry("github", "o", "r", SHA)) is None
    assert not list((tmp_path / "cache").rglob("*.lock"))
    assert not list((tmp_path / "cache").rglob(".tmp-*"))


def test_http_errors_are_reported(tmp_path: Path, resolved_default: None) -> None:
    with pytest.raises(NotFound):
        ingest("o/r", cache=Cache(tmp_path), transport=FakeGitHub(b"", status=404))
    with pytest.raises(DownloadFailed, match="HTTP 502"):
        ingest("o/r", cache=Cache(tmp_path), transport=FakeGitHub(b"", status=502))


def test_redirect_to_foreign_host_is_refused(tmp_path: Path, resolved_default: None) -> None:
    class Redirector(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"Location": "https://evil.example.com/x.tar.gz"})

    with pytest.raises(DownloadFailed, match="unexpected host"):
        ingest("o/r", cache=Cache(tmp_path), transport=Redirector())


def test_eviction_by_age_and_size(tmp_path: Path, resolved_default: None) -> None:
    import os
    import time

    cache = Cache(tmp_path / "cache")
    snap = ingest("o/r", cache=cache, transport=FakeGitHub(repo_tarball()))
    entry = Path(snap.root).parent
    old = time.time() - 25 * 3600
    os.utime(entry / "meta.json", (old, old))
    assert cache.evict() == 1
    assert not entry.exists()
