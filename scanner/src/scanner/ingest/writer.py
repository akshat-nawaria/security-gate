"""The single place where bytes from untrusted code reach the disk.

Every source (tarball, zip, local folder) feeds entries into a SnapshotWriter, which:
- applies the keep/skip rules before reading any content,
- refuses binaries after peeking at the first 8 KB,
- writes with exclusive-create inside the snapshot folder only (never follows or creates links),
- hashes, counts lines and checks UTF-8 while writing (no second read),
- enforces the file-count, byte and time limits.
"""

from __future__ import annotations

import codecs
import hashlib
import os
import time
from collections.abc import Callable
from pathlib import Path

from scanner.engine.inventory.build import RawFile, RawLink, build_inventory
from scanner.engine.inventory.hints import is_hint_source
from scanner.engine.inventory.paths import CollisionMap, link_escapes
from scanner.engine.inventory.rules import binary_allowed, decide_by_path, looks_binary
from scanner.ingest.errors import ArchiveRejected, LimitExceeded
from scanner.shared.fs import long_path
from scanner.shared.models import Limits, SkipSummary, Snapshot, SnapshotStats, SourceRef

CHUNK = 64 * 1024
HEAD = 8192
MAX_HINT_TEXT = 2 * 1024 * 1024

Reader = Callable[[int], bytes]


def _mb(n: int) -> str:
    return f"{n / (1024 * 1024):.0f} MB"


class Deadline:
    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self.started = time.monotonic()

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.started

    def check(self) -> None:
        if self.elapsed > self.seconds:
            raise LimitExceeded("time", f"{self.seconds:.0f} s")


class SnapshotWriter:
    def __init__(self, root: Path, limits: Limits, deadline: Deadline, *, write: bool = True) -> None:
        """`write=False` is for local folders: files are inventoried in place, nothing is copied."""
        self.root = root
        self.root_resolved = root.resolve()
        self.limits = limits
        self.deadline = deadline
        self.write = write
        self.files: list[RawFile] = []
        self.links: list[RawLink] = []
        self.skipped = SkipSummary()
        self.names = CollisionMap()
        self.seen_paths: set[str] = set()
        self.bytes_unpacked = 0
        self.bytes_kept = 0
        self.gitattributes: str | None = None
        self.manifests: dict[str, str] = {}

    # ---------------------------------------------------------------- accounting
    def skip(self, reason: str, path: str) -> None:
        self.skipped.add(reason, path)

    def count_unpacked(self, n: int) -> None:
        self.bytes_unpacked += n
        if self.bytes_unpacked > self.limits.max_unpacked_bytes:
            raise LimitExceeded("unpacked size", _mb(self.limits.max_unpacked_bytes))

    # ---------------------------------------------------------------- links
    def add_link(self, path: str, target: str) -> None:
        """Links are recorded, never created. One pointing outside the repo is a finding for later."""
        self.links.append(RawLink(path=path, target=target, escapes=link_escapes(path, target)))

    # ---------------------------------------------------------------- files
    def add_file(self, path: str, declared_size: int, read: Reader) -> None:
        self.deadline.check()
        if path in self.seen_paths:
            self.skip("duplicate_entry", path)
            return
        decision = decide_by_path(path, declared_size, self.limits)
        if not decision.keep:
            self.skip(decision.reason or "skipped", path)
            return

        head = _read_up_to(read, HEAD)
        if looks_binary(head) and not binary_allowed(path):
            self.skip("binary", path)
            return
        if len(self.files) >= self.limits.max_files:
            raise LimitExceeded("file count", f"{self.limits.max_files:,} files")

        stored = self.names.claim(path) if self.write else path
        hasher = hashlib.sha256()
        decoder = codecs.getincrementaldecoder("utf-8")()
        utf8 = True
        newlines = 0
        size = 0
        try:
            out = self._open_for_write(stored) if self.write else None
        except OSError:  # e.g. a path longer than Windows allows
            self.skip("unwritable_path", path)
            return
        try:
            chunk = head
            while chunk:
                size += len(chunk)
                if size > decision.max_bytes:  # declared size lied (zip/local) — stop reading
                    raise _TooLarge
                hasher.update(chunk)
                newlines += chunk.count(b"\n")
                if utf8:
                    try:
                        decoder.decode(chunk)
                    except UnicodeDecodeError:
                        utf8 = False
                if out is not None:
                    out.write(chunk)
                chunk = read(CHUNK)
                self.deadline.check()
            if utf8:
                try:
                    decoder.decode(b"", final=True)
                except UnicodeDecodeError:
                    utf8 = False
        except _TooLarge:
            if out is not None:
                out.close()
                Path(long_path(self.root / stored)).unlink(missing_ok=True)
                out = None
            self.skip("too_large", path)
            return
        finally:
            if out is not None:
                out.close()

        self.seen_paths.add(path)
        self.bytes_kept += size
        self.files.append(RawFile(path, stored, size, hasher.hexdigest(), newlines, utf8))
        self._remember_small_text(path, stored, size)

    def _open_for_write(self, stored: str):  # type: ignore[no-untyped-def]
        target = Path(os.path.normpath(os.path.join(self.root_resolved, stored)))
        # Containment check on the final path (defence in depth after path normalization).
        if not target.is_relative_to(self.root_resolved) or target == self.root_resolved:
            raise ArchiveRejected(f"Refusing to write outside the snapshot folder: {stored!r}")
        full = long_path(target)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        # O_EXCL: never overwrite, never write through a pre-existing link.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(full, flags, 0o644)
        return os.fdopen(fd, "wb")

    def _remember_small_text(self, path: str, stored: str, size: int) -> None:
        """Keep the few small files the hint/role logic needs (manifests, root .gitattributes)."""
        if size > MAX_HINT_TEXT:
            return
        if path == ".gitattributes" or is_hint_source(path):
            with open(long_path(self.root / stored), encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            if path == ".gitattributes":
                self.gitattributes = text
            else:
                self.manifests[path] = text

    # ---------------------------------------------------------------- result
    def finish(self, snapshot_id: str, source: SourceRef, bytes_downloaded: int = 0) -> Snapshot:
        inv = build_inventory(self.files, self.links, self.gitattributes, self.manifests)
        renamed = {f.path: f.stored_as for f in inv.files if f.stored_as}
        return Snapshot(
            id=snapshot_id,
            source=source,
            root=str(self.root),
            files=inv.files,
            links=inv.links,
            skipped=self.skipped,
            renamed=renamed,
            project_roots=inv.project_roots,
            framework_hints=inv.framework_hints,
            package_managers=inv.package_managers,
            stats=SnapshotStats(
                bytes_downloaded=bytes_downloaded,
                bytes_unpacked=self.bytes_unpacked,
                bytes_kept=self.bytes_kept,
                files_kept=len(inv.files),
                files_skipped=self.skipped.total,
                seconds=round(self.deadline.elapsed, 2),
            ),
        )


class _TooLarge(Exception):
    pass


def _read_up_to(read: Reader, n: int) -> bytes:
    """Readers may return short chunks; collect up to n bytes or until EOF."""
    parts: list[bytes] = []
    got = 0
    while got < n:
        chunk = read(n - got)
        if not chunk:
            break
        parts.append(chunk)
        got += len(chunk)
    return b"".join(parts)
