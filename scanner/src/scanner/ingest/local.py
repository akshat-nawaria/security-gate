"""Inventory a folder on this machine, in place (nothing is copied).

Dependency/build folders are pruned without walking into them, so a project with a 300 MB
`node_modules/` is as fast to inventory as one without.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from scanner.engine.inventory.rules import SKIP_DIR_PAIRS, SKIP_DIRS
from scanner.ingest.writer import SnapshotWriter
from scanner.shared.fs import long_path


def _is_link(p: str) -> bool:
    return os.path.islink(p) or os.path.isjunction(p)


def walk_local(root: Path, writer: SnapshotWriter) -> None:
    root_str = long_path(root)
    for dirpath, dirnames, filenames in os.walk(root_str, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root_str).replace("\\", "/")
        rel_dir = "" if rel_dir == "." else rel_dir
        keep: list[str] = []
        for d in sorted(dirnames):
            full = os.path.join(dirpath, d)
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if _is_link(full):
                writer.add_link(rel, _readlink(full))
                continue
            low = d.lower()
            parent = rel_dir.rsplit("/", 1)[-1].lower() if rel_dir else ""
            if low in SKIP_DIRS:
                writer.skip(f"{low} (whole folder)", rel)
                continue
            if (parent, low) in SKIP_DIR_PAIRS:
                writer.skip("vendor/bundle (whole folder)", rel)
                continue
            keep.append(d)
        dirnames[:] = keep

        for name in sorted(filenames):
            writer.deadline.check()
            full = os.path.join(dirpath, name)
            rel = f"{rel_dir}/{name}" if rel_dir else name
            if _is_link(full):
                writer.add_link(rel, _readlink(full))
                continue
            try:
                st = os.lstat(full)
            except OSError:
                writer.skip("unreadable", rel)
                continue
            if not stat.S_ISREG(st.st_mode):
                writer.skip("special_file", rel)
                continue
            writer.count_unpacked(st.st_size)
            try:
                with open(full, "rb") as fh:
                    writer.add_file(rel, st.st_size, fh.read)
            except OSError:
                writer.skip("unreadable", rel)


def _readlink(p: str) -> str:
    try:
        return os.readlink(p).replace("\\", "/")
    except OSError:
        return "?"
