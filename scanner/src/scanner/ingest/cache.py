"""Snapshot cache keyed by exact version (commit SHA, or the zip file's SHA-256).

Code at a commit never changes, so a cache hit is always valid. The cache is only a speed-up:
the server's disk is temporary, entries expire after 24 h, and the total is capped at 2 GB.

Layout:
    <root>/github/<owner>/<repo>/<commit>/files/...      the kept files (read-only)
    <root>/github/<owner>/<repo>/<commit>/manifest.json  the inventory (written last = entry complete)
    <root>/github/<owner>/<repo>/<commit>/meta.json      size + timestamps, for cheap eviction
    <root>/github/<owner>/<repo>/<commit>.lock           one download per commit at a time
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import stat
import sys
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from scanner.ingest.errors import DownloadFailed
from scanner.shared.fs import long_path
from scanner.shared.models import Snapshot

MAX_BYTES = 2 * 1024 * 1024 * 1024
MAX_AGE_SECONDS = 24 * 3600
LOCK_STALE_SECONDS = 10 * 60
LOCK_WAIT_SECONDS = 150.0


def default_cache_root() -> Path:
    if env := os.environ.get("SCANNER_CACHE_DIR"):
        return Path(env)
    if sys.platform == "win32" and (local := os.environ.get("LOCALAPPDATA")):
        return Path(local) / "scanner" / "cache"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "scanner"


def _make_writable_and_retry(func: Callable[..., Any], path: str, _exc: BaseException) -> None:
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    func(path)


def remove_tree(path: Path) -> None:
    if path.exists():
        shutil.rmtree(long_path(path), onexc=_make_writable_and_retry)


class Cache:
    def __init__(self, root: Path | None = None, max_bytes: int = MAX_BYTES, max_age: float = MAX_AGE_SECONDS):
        self.root = root or default_cache_root()
        self.max_bytes = max_bytes
        self.max_age = max_age

    def entry(self, *parts: str) -> Path:
        return self.root.joinpath(*parts)

    # ---------------------------------------------------------------- read
    def load(self, entry: Path) -> Snapshot | None:
        manifest = entry / "manifest.json"
        if not manifest.is_file():
            return None
        try:
            snap = Snapshot.model_validate_json(manifest.read_bytes())
        except ValueError:
            return None  # corrupt entry: treat as a miss (it will be replaced)
        snap.root = str(entry / "files")
        snap.stats.cache_hit = True
        snap.stats.bytes_downloaded = 0
        with contextlib.suppress(OSError):
            os.utime(entry / "meta.json")  # mark as recently used
        return snap

    # ---------------------------------------------------------------- lock
    @contextlib.contextmanager
    def lock(self, entry: Path, wait_seconds: float = LOCK_WAIT_SECONDS) -> Iterator[None]:
        entry.parent.mkdir(parents=True, exist_ok=True)
        lock_path = entry.parent / f"{entry.name}.lock"
        give_up = time.monotonic() + wait_seconds
        while True:
            try:
                fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, str(os.getpid()).encode())
                os.close(fd)
                break
            except FileExistsError:
                with contextlib.suppress(OSError):
                    if time.time() - lock_path.stat().st_mtime > LOCK_STALE_SECONDS:
                        lock_path.unlink()  # a crashed scan left it behind
                        continue
                if time.monotonic() > give_up:
                    raise DownloadFailed(
                        "Another scan of this exact version is still downloading. Try again shortly."
                    ) from None
                time.sleep(0.25)
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                lock_path.unlink()

    # ---------------------------------------------------------------- write
    def staging(self, entry: Path) -> Path:
        tmp = entry.parent / f".tmp-{entry.name}-{uuid.uuid4().hex[:8]}"
        (tmp / "files").mkdir(parents=True)
        return tmp

    def commit(self, tmp: Path, entry: Path, snap: Snapshot) -> Snapshot:
        """Make the staged folder the cache entry. The manifest is written last, so a half-written
        entry is never mistaken for a complete one."""
        _make_read_only(tmp / "files")
        snap.root = str(entry / "files")
        (tmp / "meta.json").write_text(json.dumps({"bytes": snap.stats.bytes_kept, "created": time.time()}))
        (tmp / "manifest.json").write_text(snap.model_dump_json(), encoding="utf-8")
        try:
            os.replace(tmp, entry)
        except OSError:
            # Someone else finished the same commit first (or a stale entry exists): keep theirs if valid.
            if self.load(entry) is None:
                remove_tree(entry)
                os.replace(tmp, entry)
            else:
                remove_tree(tmp)
        return snap

    def discard(self, tmp: Path) -> None:
        with contextlib.suppress(OSError):
            remove_tree(tmp)

    # ---------------------------------------------------------------- evict
    def evict(self) -> int:
        """Delete expired entries, then oldest-first until under the size cap. Returns entries removed."""
        if not self.root.exists():
            return 0
        now = time.time()
        entries: list[tuple[float, int, Path]] = []
        removed = 0
        for meta in self.root.rglob("meta.json"):
            entry = meta.parent
            try:
                used = meta.stat().st_mtime
                size = int(json.loads(meta.read_text()).get("bytes", 0))
            except (OSError, ValueError):
                continue
            if now - used > self.max_age:
                remove_tree(entry)
                removed += 1
            else:
                entries.append((used, size, entry))
        for tmp in self.root.rglob(".tmp-*"):
            with contextlib.suppress(OSError):
                if tmp.is_dir() and now - tmp.stat().st_mtime > 3600:
                    remove_tree(tmp)
        total = sum(size for _, size, _ in entries)
        for _used, size, entry in sorted(entries):
            if total <= self.max_bytes:
                break
            remove_tree(entry)
            total -= size
            removed += 1
        return removed


def _make_read_only(folder: Path) -> None:
    for dirpath, _dirs, files in os.walk(long_path(folder)):
        for name in files:
            with contextlib.suppress(OSError):
                os.chmod(os.path.join(dirpath, name), stat.S_IREAD)
