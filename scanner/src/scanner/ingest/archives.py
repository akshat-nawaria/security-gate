"""Read tar.gz streams and zip files entry by entry, handing each entry to the SnapshotWriter.

Nothing here calls `extract()` / `extractall()`: we never let the archive library decide where
bytes go. Each member is checked, then its content is streamed through the writer.
"""

from __future__ import annotations

import stat
import tarfile
import zipfile
import zlib
from pathlib import Path
from typing import IO

from scanner.engine.inventory.paths import UnsafePath, normalize_member, top_folder
from scanner.ingest.errors import ArchiveRejected, LimitExceeded
from scanner.ingest.writer import SnapshotWriter

ZIP_RATIO_MIN_SIZE = 1024 * 1024  # tiny files can compress absurdly well; only judge ratios above 1 MB


def extract_tar_stream(fileobj: IO[bytes], writer: SnapshotWriter, expect_commit: str | None = None) -> None:
    """Stream a GitHub-style tar.gz (`owner-repo-sha/...`). Memory stays flat regardless of size."""
    top: str | None = None
    try:
        with tarfile.open(fileobj=fileobj, mode="r|gz") as tar:
            checked_commit = False
            for member in tar:
                writer.deadline.check()
                if not checked_commit:
                    # `git archive` stores the commit id in a pax global header. Make sure GitHub sent
                    # the version we asked for.
                    comment = tar.pax_headers.get("comment")
                    if expect_commit and comment and comment != expect_commit:
                        raise ArchiveRejected(f"Archive is for commit {comment[:12]}, expected {expect_commit[:12]}.")
                    checked_commit = True
                _tar_member(tar, member, writer, top)
                if top is None:
                    top = top_folder(member.name)
    except (tarfile.TarError, EOFError, zlib.error) as e:
        raise ArchiveRejected(f"The download is not a valid tar.gz archive ({e}).") from e


def _tar_member(tar: tarfile.TarFile, member: tarfile.TarInfo, writer: SnapshotWriter, top: str | None) -> None:
    name = member.name
    if top is not None and top_folder(name) != top:
        writer.skip("unsafe_path", name)  # everything in a GitHub tarball sits under one folder
        return
    try:
        path = normalize_member(name, strip_top=True)
    except UnsafePath:
        writer.skip("unsafe_path", name)
        return
    if not path or member.isdir():
        return
    if member.issym():
        writer.add_link(path, member.linkname)
        return
    if member.islnk():
        # Hard-link targets are archive paths (under the top folder); record them relative to the link.
        try:
            writer.add_link(path, _relative(path, normalize_member(member.linkname, strip_top=True)))
        except UnsafePath:
            writer.add_link(path, member.linkname)  # absolute or '..' target: recorded as escaping
        return
    if not member.isreg():
        writer.skip("special_file", path)  # devices, fifos ...
        return
    try:
        tarfile.data_filter(member, str(writer.root))  # Python's own safety check, as a second opinion
    except tarfile.FilterError:
        writer.skip("unsafe_path", path)
        return
    writer.count_unpacked(member.size)
    fh = tar.extractfile(member)
    if fh is None:
        writer.skip("special_file", path)
        return
    writer.add_file(path, member.size, fh.read)


def _relative(link_path: str, target: str) -> str:
    """Express a hard-link target (repo-root relative) relative to the link's folder, for recording."""
    depth = link_path.count("/")
    return "../" * depth + target


def extract_zip(path: Path, writer: SnapshotWriter) -> None:
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile as e:
        raise ArchiveRejected("That file is not a valid zip archive.") from e
    with zf:
        infos = zf.infolist()
        limits = writer.limits
        declared = sum(i.file_size for i in infos)
        if declared > limits.max_unpacked_bytes:
            raise LimitExceeded("unpacked size", f"{limits.max_unpacked_bytes // (1024 * 1024)} MB")
        for i in infos:
            if i.file_size > ZIP_RATIO_MIN_SIZE and i.file_size > limits.max_zip_ratio * max(i.compress_size, 1):
                raise ArchiveRejected(
                    f"Rejected: '{i.filename}' expands {i.file_size // max(i.compress_size, 1)}x "
                    f"(limit {limits.max_zip_ratio}x). This looks like a zip bomb."
                )

        # "Download ZIP" style archives wrap everything in one folder; strip it like GitHub's tarball.
        names = [i.filename.replace("\\", "/") for i in infos]
        tops = {top_folder(n) for n in names}
        strip = len(tops) == 1 and all("/" in n.lstrip("/") or n.endswith("/") for n in names)

        for info in infos:
            writer.deadline.check()
            try:
                rel = normalize_member(info.filename, strip_top=strip)
            except UnsafePath:
                writer.skip("unsafe_path", info.filename)
                continue
            if not rel or info.is_dir():
                continue
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                target = zf.read(info)[:4096].decode("utf-8", errors="replace")
                writer.add_link(rel, target)
                continue
            if mode and stat.S_IFMT(mode) and not stat.S_ISREG(mode):
                writer.skip("special_file", rel)
                continue
            if info.flag_bits & 0x1:
                writer.skip("encrypted", rel)
                continue
            writer.count_unpacked(info.file_size)
            try:
                with zf.open(info) as fh:
                    writer.add_file(rel, info.file_size, fh.read)
            except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, EOFError):
                writer.skip("corrupt_entry", rel)
