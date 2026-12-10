"""Filesystem path helpers shared by every module that opens snapshot files."""

from __future__ import annotations

import os
import sys
from pathlib import Path

_WIN_PREFIX = "\\\\?\\"


def long_path(p: Path | str) -> str:
    """Path string that works past Windows' 260-character limit (unchanged on Linux/macOS).

    Real repos hit this: e.g. Angular component paths plus a cache folder easily exceed 260 chars,
    and without the `\\\\?\\` form those files can't be written or read at all.
    """
    s = os.path.abspath(p)
    if sys.platform != "win32" or s.startswith(_WIN_PREFIX):
        return s
    if s.startswith("\\\\"):  # UNC share: \\server\share -> \\?\UNC\server\share
        return _WIN_PREFIX + "UNC\\" + s[2:]
    return _WIN_PREFIX + s
