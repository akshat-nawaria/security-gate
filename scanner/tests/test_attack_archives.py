"""Hostile archives must be refused or neutralized, with the reason recorded."""

from __future__ import annotations

import io
import os
from pathlib import Path

import pytest
from helpers import TOP, Entry, TarSpec, make_tar_gz, make_zip

from scanner.ingest.archives import extract_tar_stream, extract_zip
from scanner.ingest.errors import ArchiveRejected, LimitExceeded
from scanner.ingest.writer import Deadline, SnapshotWriter
from scanner.shared.models import Limits, Snapshot, SourceRef

SRC = SourceRef(kind="zip", display="test")


def run_tar(tmp_path: Path, spec: TarSpec, limits: Limits | None = None, commit: str | None = "a" * 40) -> Snapshot:
    root = tmp_path / "snap"
    root.mkdir()
    writer = SnapshotWriter(root, limits or Limits(), Deadline(60))
    extract_tar_stream(io.BytesIO(make_tar_gz(spec)), writer, expect_commit=commit)
    return writer.finish("t", SRC)


def files_on_disk(root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}


def test_normal_tarball_strips_top_folder_and_labels(tmp_path: Path) -> None:
    snap = run_tar(tmp_path, TarSpec([
        Entry("src/app.py", b"import os\n"),
        Entry(".env", b"SECRET=1\n"),
        Entry("node_modules/x/index.js", b"x"),
        Entry("logo.png", b"\x89PNG"),
        Entry("bin/tool", b"\x7fELF\x00\x00"),
        Entry("package.json", b'{"dependencies": {"express": "4"}}'),
    ]))
    paths = {f.path: f for f in snap.files}
    assert set(paths) == {"src/app.py", ".env", "package.json"}
    assert paths[".env"].role == "secret_file"
    assert snap.skipped.by_reason == {"node_modules": 1, "media": 1, "binary": 1}
    assert snap.framework_hints == ["express"]
    assert files_on_disk(Path(snap.root)) == {"src/app.py", ".env", "package.json"}
    assert TOP not in str(files_on_disk(Path(snap.root)))


def test_hash_is_computed_while_writing(tmp_path: Path) -> None:
    import hashlib

    data = b"print('hello')\n" * 1000
    snap = run_tar(tmp_path, TarSpec([Entry("a.py", data)]))
    assert snap.files[0].sha256 == hashlib.sha256(data).hexdigest()
    assert snap.files[0].size == len(data)


def test_path_traversal_and_absolute_are_refused(tmp_path: Path) -> None:
    snap = run_tar(tmp_path, TarSpec([
        Entry("../../evil.txt", b"x"),           # escapes before the top folder
        Entry("/etc/evil", b"x"),                # absolute
        Entry("ok.py", b"x"),
    ]))
    assert [f.path for f in snap.files] == ["ok.py"]
    assert snap.skipped.by_reason["unsafe_path"] == 2
    assert not (tmp_path / "evil.txt").exists()
    assert not (tmp_path.parent / "evil.txt").exists()


def test_traversal_inside_top_folder_is_refused(tmp_path: Path) -> None:
    snap = run_tar(tmp_path, TarSpec([Entry("a/../../../evil.txt", b"x")]))
    assert snap.files == []
    assert snap.skipped.by_reason == {"unsafe_path": 1}


def test_links_are_recorded_never_created(tmp_path: Path) -> None:
    snap = run_tar(tmp_path, TarSpec([
        Entry("config/passwd", kind="symlink", target="/etc/passwd"),
        Entry("docs/readme-link", kind="symlink", target="../README.md"),
        Entry("hard", kind="hardlink", target=f"{TOP}/README.md"),
        Entry("README.md", b"# hi"),
    ]))
    links = {lk.path: lk for lk in snap.links}
    assert links["config/passwd"].link_escapes_repo is True
    assert links["docs/readme-link"].link_escapes_repo is False
    assert links["hard"].link_target == "README.md" and not links["hard"].link_escapes_repo
    on_disk = files_on_disk(Path(snap.root))
    assert on_disk == {"README.md"}
    assert not any(p.is_symlink() for p in Path(snap.root).rglob("*"))


def test_device_and_fifo_entries_are_dropped(tmp_path: Path) -> None:
    snap = run_tar(tmp_path, TarSpec([Entry("dev/null", kind="device"), Entry("pipe", kind="fifo")]))
    assert snap.files == []
    assert snap.skipped.by_reason == {"special_file": 2}


def test_windows_reserved_and_case_collisions_are_renamed(tmp_path: Path) -> None:
    snap = run_tar(tmp_path, TarSpec([
        Entry("CON.txt", b"a"),
        Entry("src/Config.py", b"b"),
        Entry("src/config.py", b"c"),
    ]))
    by_path = {f.path: f for f in snap.files}
    assert by_path["CON.txt"].stored_as == "_CON.txt"
    assert by_path["src/Config.py"].stored_as is None
    assert by_path["src/config.py"].stored_as == "src/config~2.py"
    assert snap.renamed == {"CON.txt": "_CON.txt", "src/config.py": "src/config~2.py"}
    root = Path(snap.root)
    assert (root / "src" / "config~2.py").read_bytes() == b"c"
    assert (root / "src" / "Config.py").read_bytes() == b"b"    # first one was not overwritten


def test_unpacked_size_limit_stops_the_scan(tmp_path: Path) -> None:
    limits = Limits(max_unpacked_bytes=50_000)
    spec = TarSpec([Entry(f"f{i}.txt", b"x" * 20_000) for i in range(5)])
    with pytest.raises(LimitExceeded, match="unpacked size"):
        run_tar(tmp_path, spec, limits)


def test_bomb_like_tar_is_stopped_even_if_entries_are_skipped(tmp_path: Path) -> None:
    # 5 MB of zeros compresses to a few KB; skipped entries still count toward the unpacked cap.
    limits = Limits(max_unpacked_bytes=2 * 1024 * 1024)
    spec = TarSpec([Entry("node_modules/huge.bin", b"\x00" * 5 * 1024 * 1024)])
    with pytest.raises(LimitExceeded):
        run_tar(tmp_path, spec, limits)


def test_file_count_limit(tmp_path: Path) -> None:
    limits = Limits(max_files=100)
    spec = TarSpec([Entry(f"f{i}.py", b"x") for i in range(150)])
    with pytest.raises(LimitExceeded, match="file count"):
        run_tar(tmp_path, spec, limits)


def test_oversized_source_file_is_skipped_not_fatal(tmp_path: Path) -> None:
    limits = Limits(max_file_bytes=1000)
    snap = run_tar(tmp_path, TarSpec([Entry("big.js", b"a" * 5000), Entry("ok.js", b"b")]), limits)
    assert [f.path for f in snap.files] == ["ok.js"]
    assert snap.skipped.by_reason == {"too_large": 1}


def test_commit_mismatch_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ArchiveRejected, match="expected"):
        run_tar(tmp_path, TarSpec([Entry("a.py", b"x")], commit_comment="b" * 40))


def test_garbage_download_is_rejected(tmp_path: Path) -> None:
    writer = SnapshotWriter(tmp_path, Limits(), Deadline(60))
    with pytest.raises(ArchiveRejected, match="not a valid"):
        extract_tar_stream(io.BytesIO(b"<html>rate limited</html>"), writer)


def test_invalid_utf8_is_flagged(tmp_path: Path) -> None:
    snap = run_tar(tmp_path, TarSpec([Entry("latin1.py", "café = 1\n".encode("latin-1"))]))
    assert snap.files[0].encoding == "unknown"


# ---------------------------------------------------------------- zip

def run_zip(tmp_path: Path, data: bytes, limits: Limits | None = None) -> Snapshot:
    z = tmp_path / "upload.zip"
    z.write_bytes(data)
    root = tmp_path / "snap"
    root.mkdir()
    writer = SnapshotWriter(root, limits or Limits(), Deadline(60))
    extract_zip(z, writer)
    return writer.finish("t", SRC)


def test_zip_single_top_folder_is_stripped(tmp_path: Path) -> None:
    snap = run_zip(tmp_path, make_zip([Entry("app/main.py", b"x"), Entry(".env", b"K=1")], top="myapp-main"))
    assert {f.path for f in snap.files} == {"app/main.py", ".env"}


def test_zip_without_single_top_folder_is_kept_as_is(tmp_path: Path) -> None:
    snap = run_zip(tmp_path, make_zip([Entry("main.py", b"x"), Entry("app/a.py", b"y")]))
    assert {f.path for f in snap.files} == {"main.py", "app/a.py"}


def test_zip_bomb_ratio_is_rejected(tmp_path: Path) -> None:
    bomb = make_zip([Entry("zeros.txt", b"0" * 20 * 1024 * 1024)])  # ~20 MB -> ~20 KB: ~1000x
    with pytest.raises(ArchiveRejected, match="zip bomb"):
        run_zip(tmp_path, bomb)


def test_zip_total_declared_size_limit(tmp_path: Path) -> None:
    data = make_zip([Entry(f"f{i}.txt", os.urandom(30_000)) for i in range(4)])
    with pytest.raises(LimitExceeded, match="unpacked size"):
        run_zip(tmp_path, data, Limits(max_unpacked_bytes=100_000))


def test_zip_traversal_symlink_and_special(tmp_path: Path) -> None:
    data = make_zip([
        Entry("../evil.py", b"x"),
        Entry("C:/Windows/evil.py", b"x"),
        Entry("link", kind="symlink", target="../../../etc/shadow"),
        Entry("pipe", kind="fifo"),
        Entry("ok.py", b"x"),
    ])
    snap = run_zip(tmp_path, data)
    assert [f.path for f in snap.files] == ["ok.py"]
    assert snap.skipped.by_reason == {"unsafe_path": 2, "special_file": 1}
    assert snap.links[0].link_escapes_repo is True
    assert files_on_disk(Path(snap.root)) == {"ok.py"}


def test_not_a_zip(tmp_path: Path) -> None:
    with pytest.raises(ArchiveRejected, match="not a valid zip"):
        run_zip(tmp_path, b"PK but not really")


def test_very_long_paths_are_written(tmp_path: Path) -> None:
    # Real repos (e.g. Angular apps) exceed Windows' 260-char limit once inside a cache folder.
    deep = "/".join(["a-really-long-component-folder-name"] * 8) + "/some-component.component.spec.ts"
    snap = run_tar(tmp_path, TarSpec([Entry(deep, b"x")]))
    assert [f.path for f in snap.files] == [deep]
    assert "unwritable_path" not in snap.skipped.by_reason
