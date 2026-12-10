"""Path safety rules for entries coming out of untrusted archives.

Two separate jobs:
1. `normalize_member` — turn an archive member name into a clean repo path, or refuse it.
   Refused: absolute paths, drive letters, `..`, NUL bytes, empty names.
2. `storage_name` / `CollisionMap` — choose the on-disk name. The repo path stays as the
   truth in the inventory; the stored name only differs when the real name can't exist
   safely on Windows/macOS (reserved names like `CON`, case clashes like `A.py` vs `a.py`).
"""

from __future__ import annotations

import re

WINDOWS_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
    | {"COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"}
)
_WINDOWS_BAD_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')
_DRIVE = re.compile(r"^[A-Za-z]:")


class UnsafePath(ValueError):
    """The member name tries to escape the snapshot folder (or is otherwise unusable)."""


def normalize_member(name: str, strip_top: bool = False) -> str:
    """Return a clean relative repo path using forward slashes.

    `strip_top` drops the first component (GitHub tarballs wrap everything in `owner-repo-sha/`).
    Returns "" for the top folder itself. Raises UnsafePath for anything dangerous.
    """
    if "\x00" in name:
        raise UnsafePath("NUL byte in name")
    p = name.replace("\\", "/")
    if p.startswith("/") or _DRIVE.match(p):
        raise UnsafePath("absolute path")
    parts = [seg for seg in p.split("/") if seg not in ("", ".")]
    if any(seg == ".." for seg in parts):
        raise UnsafePath("'..' in path")
    if strip_top:
        parts = parts[1:]
    return "/".join(parts)


def top_folder(name: str) -> str:
    p = name.replace("\\", "/").lstrip("/")
    return p.split("/", 1)[0]


def _safe_segment(seg: str) -> str:
    """Make one path segment safe to create on Windows (and therefore everywhere)."""
    out = _WINDOWS_BAD_CHARS.sub("_", seg)
    # Windows silently strips trailing dots/spaces — "a." and "a" would be the same file.
    if out != out.rstrip(". "):
        out = out.rstrip(". ") + "_"
    stem = out.split(".", 1)[0]
    if stem.upper() in WINDOWS_RESERVED:
        out = "_" + out
    return out or "_"


def storage_name(path: str) -> str:
    """The on-disk relative path for a repo path (identical unless the name is unsafe on Windows)."""
    return "/".join(_safe_segment(seg) for seg in path.split("/"))


def link_escapes(link_path: str, target: str) -> bool:
    """Would a symlink at `link_path` pointing to `target` resolve outside the repo root?"""
    t = target.replace("\\", "/")
    if t.startswith("/") or _DRIVE.match(t):
        return True
    parts = link_path.split("/")[:-1]  # the folder holding the link
    for seg in t.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not parts:
                return True
            parts.pop()
        else:
            parts.append(seg)
    return False


class CollisionMap:
    """Hands out on-disk names that never collide on a case-insensitive filesystem.

    The first file to claim a name keeps it; later clashes get `~2`, `~3`, ... before the extension.
    Folders are tracked too, so `Src/a.py` and `src/b.py` land in the same folder instead of
    creating two folders that Windows would merge.
    """

    def __init__(self) -> None:
        self._taken: dict[str, str] = {}      # lower-case stored path -> stored path (files and dirs)
        self._dirs: dict[str, str] = {}       # lower-case dir path -> stored dir path (first spelling wins)

    def claim(self, path: str) -> str:
        stored = storage_name(path)
        parts = stored.split("/")
        # Reuse the first spelling of each parent folder.
        fixed: list[str] = []
        for seg in parts[:-1]:
            candidate = "/".join([*fixed, seg])
            key = candidate.lower()
            if key in self._dirs:
                fixed = self._dirs[key].split("/")
            else:
                if key in self._taken:  # a FILE already uses this name; the folder must differ
                    seg = seg + "~dir"
                    candidate = "/".join([*fixed, seg])
                    key = candidate.lower()
                self._dirs[key] = candidate
                self._taken[key] = candidate
                fixed = candidate.split("/")
        name = parts[-1]
        final = "/".join([*fixed, name])
        n = 2
        while final.lower() in self._taken:
            stem, dot, ext = name.partition(".") if not name.startswith(".") else (name, "", "")
            final = "/".join([*fixed, f"{stem}~{n}{dot}{ext}"])
            n += 1
        self._taken[final.lower()] = final
        return final
