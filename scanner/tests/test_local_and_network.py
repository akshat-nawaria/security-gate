"""Local folders (offline) and real GitHub repos (only with `pytest -m network`)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from scanner.ingest.cache import Cache
from scanner.ingest.errors import BadInput, LimitExceeded, NotFound
from scanner.ingest.pipeline import ingest
from scanner.shared.models import Limits


def make_project(root: Path) -> None:
    (root / "backend").mkdir()
    (root / "backend" / "main.py").write_text("from fastapi import FastAPI\n")
    (root / "backend" / "requirements.txt").write_text("fastapi\n")
    (root / "frontend" / "node_modules" / "react").mkdir(parents=True)
    (root / "frontend" / "node_modules" / "react" / "index.js").write_text("x")
    (root / "frontend" / "package.json").write_text('{"dependencies": {"react": "19"}}')
    (root / "frontend" / ".env").write_text("VITE_SECRET=1\n")
    (root / ".git").mkdir()
    (root / ".git" / "config").write_text("[core]\n")


def test_local_folder_is_inventoried_in_place_and_prunes_junk(tmp_path: Path) -> None:
    make_project(tmp_path)
    snap = ingest(str(tmp_path))
    assert snap.root == str(tmp_path.resolve())
    assert {f.path for f in snap.files} == {
        "backend/main.py", "backend/requirements.txt", "frontend/package.json", "frontend/.env"
    }
    assert snap.skipped.by_reason == {"node_modules (whole folder)": 1, ".git (whole folder)": 1}
    assert snap.project_roots == ["backend", "frontend"]
    assert snap.framework_hints == ["fastapi", "react"]


@pytest.mark.skipif(os.name == "nt", reason="creating symlinks on Windows needs admin/developer mode")
def test_local_symlinks_are_recorded_not_followed(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x")
    os.symlink("/etc", tmp_path / "etc-link")
    snap = ingest(str(tmp_path))
    assert [f.path for f in snap.files] == ["a.py"]
    assert snap.links[0].link_escapes_repo


def test_bad_inputs(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("hi")
    with pytest.raises(BadInput, match=r"not a \.zip"):
        ingest(str(tmp_path / "notes.txt"))
    with pytest.raises(BadInput, match="Can't find"):
        ingest(str(tmp_path / "missing-folder" / "x"))
    with pytest.raises(BadInput, match="--ref"):
        ingest(str(tmp_path), ref="main")


# ---------------------------------------------------------------- real GitHub (opt-in)

@pytest.mark.network
def test_real_nodegoat(tmp_path: Path) -> None:
    snap = ingest("https://github.com/OWASP/NodeGoat", cache=Cache(tmp_path))
    assert snap.source.commit_sha and len(snap.source.commit_sha) == 40
    assert "express" in snap.framework_hints
    assert any(f.path == "artifacts/cert/server.key" and f.role == "secret_file" for f in snap.files)
    assert snap.stats.seconds < 30
    again = ingest("OWASP/NodeGoat", cache=Cache(tmp_path))
    assert again.stats.cache_hit


@pytest.mark.network
def test_real_missing_repo_and_branch(tmp_path: Path) -> None:
    with pytest.raises(NotFound, match="private"):
        ingest("OWASP/this-repo-does-not-exist-12345", cache=Cache(tmp_path))
    with pytest.raises(NotFound, match="not found"):
        ingest("OWASP/NodeGoat", ref="no-such-branch-xyz", cache=Cache(tmp_path))


@pytest.mark.network
def test_real_repo_over_the_limit_fails_politely(tmp_path: Path) -> None:
    with pytest.raises(LimitExceeded, match="GitHub Actions"):
        ingest("OWASP/NodeGoat", cache=Cache(tmp_path), limits=Limits(max_download_bytes=200 * 1024))
