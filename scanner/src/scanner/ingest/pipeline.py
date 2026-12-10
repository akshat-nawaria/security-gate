"""One entry point for all three ways in: GitHub repo, zip file, local folder."""

from __future__ import annotations

import hashlib
import io
import tempfile
from pathlib import Path

import httpx

from scanner.ingest import github
from scanner.ingest.archives import extract_tar_stream, extract_zip
from scanner.ingest.cache import Cache
from scanner.ingest.errors import BadInput, LimitExceeded
from scanner.ingest.local import walk_local
from scanner.ingest.writer import Deadline, SnapshotWriter
from scanner.shared.models import Limits, Snapshot, SourceRef


def detect_kind(source: str) -> str:
    p = Path(source)
    if p.is_dir():
        return "local"
    if p.is_file():
        if p.suffix.lower() == ".zip":
            return "zip"
        raise BadInput(f"{source} is a file, but not a .zip. Give a folder, a .zip, or a GitHub repo.")
    if github.looks_like_github(source):
        return "github"
    raise BadInput(f"Can't find {source!r}: not a folder, a .zip file, or a GitHub repo address.")


def ingest(
    source: str,
    ref: str | None = None,
    *,
    use_cache: bool = True,
    limits: Limits | None = None,
    cache: Cache | None = None,
    transport: httpx.BaseTransport | None = None,
    token: str | None = None,
) -> Snapshot:
    limits = limits or Limits()
    cache = cache or Cache()
    kind = detect_kind(source)
    if kind == "local":
        if ref:
            raise BadInput("--ref only applies to GitHub repos.")
        return ingest_local(Path(source), limits)
    if kind == "zip":
        if ref:
            raise BadInput("--ref only applies to GitHub repos.")
        return ingest_zip(Path(source), limits, cache, use_cache)
    return ingest_github(source, ref, limits, cache, use_cache, transport, token)


# ---------------------------------------------------------------- GitHub


def ingest_github(
    source: str,
    ref: str | None,
    limits: Limits,
    cache: Cache,
    use_cache: bool,
    transport: httpx.BaseTransport | None = None,
    token: str | None = None,
) -> Snapshot:
    deadline = Deadline(limits.total_seconds)
    spec = github.parse_repo(source, ref)
    resolved = github.resolve(spec)
    commit = resolved.commit
    src = SourceRef(
        kind="github",
        display=f"{spec.slug}@{commit[:7]}",
        owner=spec.owner,
        repo=spec.repo,
        requested_ref=spec.ref,
        resolved_ref=resolved.resolved_ref,
        commit_sha=commit,
    )
    key = f"github:{spec.owner.lower()}/{spec.repo.lower()}@{commit}"
    entry = cache.entry("github", spec.owner.lower(), spec.repo.lower(), commit)

    def download_into(folder: Path) -> Snapshot:
        writer = SnapshotWriter(folder, limits, deadline)
        with github.make_client(limits, transport) as client:
            resp = github.open_tarball(client, spec, commit, token)
            try:
                reader = github.StreamReader(resp.iter_bytes(), limits, deadline.started)
                extract_tar_stream(io.BufferedReader(reader, 1024 * 1024), writer, expect_commit=commit)
            finally:
                resp.close()
        return writer.finish(key, src, reader.bytes_read)

    if not use_cache:
        folder = Path(tempfile.mkdtemp(prefix="scanner-nocache-"))
        return download_into(folder)

    if (hit := cache.load(entry)) is not None:
        hit.source = src  # same code; keep what the user asked for this time
        hit.stats.seconds = round(deadline.elapsed, 2)
        return hit
    with cache.lock(entry):
        if (hit := cache.load(entry)) is not None:  # another scan finished it while we waited
            hit.source = src
            hit.stats.seconds = round(deadline.elapsed, 2)
            return hit
        tmp = cache.staging(entry)
        try:
            snap = download_into(tmp / "files")
            snap = cache.commit(tmp, entry, snap)
        except BaseException:
            cache.discard(tmp)
            raise
    cache.evict()
    return snap


# ---------------------------------------------------------------- zip


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def ingest_zip(path: Path, limits: Limits, cache: Cache, use_cache: bool) -> Snapshot:
    deadline = Deadline(limits.total_seconds)
    size = path.stat().st_size
    if size > limits.max_download_bytes:
        raise LimitExceeded("upload", f"{limits.max_download_bytes // (1024 * 1024)} MB")
    digest = _sha256_file(path)
    src = SourceRef(kind="zip", display=f"{path.name} ({digest[:12]})", zip_sha256=digest, local_path=str(path))
    key = f"zip:{digest}"
    entry = cache.entry("zip", digest)

    def unpack_into(folder: Path) -> Snapshot:
        writer = SnapshotWriter(folder, limits, deadline)
        extract_zip(path, writer)
        return writer.finish(key, src, size)

    if not use_cache:
        return unpack_into(Path(tempfile.mkdtemp(prefix="scanner-nocache-")))
    if (hit := cache.load(entry)) is not None:
        hit.source = src
        hit.stats.seconds = round(deadline.elapsed, 2)
        return hit
    with cache.lock(entry):
        if (hit := cache.load(entry)) is not None:
            hit.source = src
            hit.stats.seconds = round(deadline.elapsed, 2)
            return hit
        tmp = cache.staging(entry)
        try:
            snap = cache.commit(tmp, entry, unpack_into(tmp / "files"))
        except BaseException:
            cache.discard(tmp)
            raise
    cache.evict()
    return snap


# ---------------------------------------------------------------- local folder


def ingest_local(folder: Path, limits: Limits) -> Snapshot:
    """Local folders are inventoried in place and never cached (they change, and are already on disk)."""
    deadline = Deadline(limits.total_seconds)
    root = folder.resolve()
    src = SourceRef(kind="local", display=str(root), local_path=str(root))
    writer = SnapshotWriter(root, limits, deadline, write=False)
    walk_local(root, writer)
    return writer.finish(f"local:{root}", src)
