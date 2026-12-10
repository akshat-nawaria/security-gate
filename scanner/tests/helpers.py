"""Build hostile and normal archives in memory. Nothing in the test suite is downloaded."""

from __future__ import annotations

import io
import tarfile
import zipfile
from dataclasses import dataclass, field

TOP = "owner-repo-" + "a" * 40


@dataclass
class Entry:
    name: str
    data: bytes = b""
    kind: str = "file"  # file | dir | symlink | hardlink | device | fifo
    target: str = ""
    declared_size: int | None = None


@dataclass
class TarSpec:
    entries: list[Entry] = field(default_factory=list)
    commit_comment: str | None = "a" * 40
    top: str | None = TOP


def make_tar_gz(spec: TarSpec) -> bytes:
    buf = io.BytesIO()
    pax = {"comment": spec.commit_comment} if spec.commit_comment else {}
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers=pax) as tar:
        if spec.top:
            d = tarfile.TarInfo(spec.top + "/")
            d.type = tarfile.DIRTYPE
            tar.addfile(d)
        for e in spec.entries:
            name = f"{spec.top}/{e.name}" if spec.top and not e.name.startswith(("/", "..")) else e.name
            info = tarfile.TarInfo(name)
            if e.kind == "file":
                info.size = len(e.data)
                tar.addfile(info, io.BytesIO(e.data))
                continue
            info.type = {
                "dir": tarfile.DIRTYPE, "symlink": tarfile.SYMTYPE, "hardlink": tarfile.LNKTYPE,
                "device": tarfile.CHRTYPE, "fifo": tarfile.FIFOTYPE,
            }[e.kind]
            info.linkname = e.target
            tar.addfile(info)
    return buf.getvalue()


def make_zip(entries: list[Entry], top: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for e in entries:
            name = f"{top}/{e.name}" if top else e.name
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            if e.kind == "symlink":
                info.external_attr = (0o120777 << 16)
                zf.writestr(info, e.target)
            elif e.kind == "fifo":
                info.external_attr = (0o010644 << 16)
                zf.writestr(info, b"")
            else:
                info.external_attr = (0o100644 << 16)
                zf.writestr(info, e.data)
    return buf.getvalue()
