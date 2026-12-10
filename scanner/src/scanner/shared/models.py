"""Data shapes shared by every part of the scanner.

A Snapshot is the output of Feature 1: a folder of the files that matter, plus an inventory
describing each one. Every later feature reads a Snapshot instead of fetching code itself.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

SourceKind = Literal["github", "zip", "local"]

Role = Literal[
    "source",       # real application code
    "test",         # test code
    "fixture",      # test data / mocks (keys here are probably fake)
    "config",       # yaml/toml/json/ini, Dockerfiles, dotfiles, database rules, migrations
    "secret_file",  # .env, .env.production ... (NOT .env.example)
    "lockfile",     # exact package versions
    "manifest",     # package.json, pyproject.toml, requirements.txt ...
    "docs",         # markdown, licences, changelogs
    "generated",    # produced by tools (source maps, protobuf output, linguist-generated)
    "vendored",     # third-party code copied in (minified libs, vendor/, linguist-vendored)
    "ci",           # CI pipelines (.github/workflows ...)
    "other",        # anything else we keep but can't place
]


class Limits(BaseModel):
    """Hard limits. Hitting one stops ingestion with an honest error — never a silent partial result."""

    max_download_bytes: int = 200 * 1024 * 1024   # compressed bytes received
    max_unpacked_bytes: int = 500 * 1024 * 1024   # all decompressed bytes processed (kept or skipped)
    max_files: int = 20_000                       # kept files
    max_file_bytes: int = 2 * 1024 * 1024         # per source/config file
    max_lockfile_bytes: int = 20 * 1024 * 1024
    max_sourcemap_bytes: int = 5 * 1024 * 1024
    max_zip_ratio: int = 100                      # per-entry expansion ratio (zip bombs)
    total_seconds: float = 120.0
    connect_seconds: float = 10.0
    read_idle_seconds: float = 30.0


class SourceRef(BaseModel):
    kind: SourceKind
    display: str                         # what we show users, e.g. "OWASP/NodeGoat@c5cb68a"
    owner: str | None = None
    repo: str | None = None
    requested_ref: str | None = None     # what the user asked for ("main", a tag, a commit, or None)
    resolved_ref: str | None = None      # e.g. "refs/heads/master"
    commit_sha: str | None = None        # the exact version we scanned
    local_path: str | None = None
    zip_sha256: str | None = None


class FileEntry(BaseModel):
    path: str                            # repo path, forward slashes, relative to the repo root
    stored_as: str | None = None         # on-disk path if we had to rename it (case clash, CON.txt ...)
    size: int
    sha256: str
    language: str
    role: Role
    minified: bool = False
    encoding: Literal["utf-8", "unknown"] = "utf-8"  # "unknown" = not valid UTF-8; read with replacement
    link_target: str | None = None       # symlinks are recorded, never created
    link_escapes_repo: bool = False      # a link pointing outside the repo is itself suspicious


class SkipSummary(BaseModel):
    by_reason: dict[str, int] = Field(default_factory=dict)
    examples: dict[str, list[str]] = Field(default_factory=dict)  # up to 5 example paths per reason

    def add(self, reason: str, path: str) -> None:
        self.by_reason[reason] = self.by_reason.get(reason, 0) + 1
        examples = self.examples.setdefault(reason, [])
        if len(examples) < 5:
            examples.append(path)

    @property
    def total(self) -> int:
        return sum(self.by_reason.values())


class SnapshotStats(BaseModel):
    bytes_downloaded: int = 0
    bytes_unpacked: int = 0              # every decompressed byte we processed
    bytes_kept: int = 0
    files_kept: int = 0
    files_skipped: int = 0
    seconds: float = 0.0
    cache_hit: bool = False


class Snapshot(BaseModel):
    id: str                              # cache key, e.g. "github:owner/repo@<sha>"
    source: SourceRef
    root: str                            # folder holding the kept files (open them via shared.fs.long_path)
    files: list[FileEntry]
    links: list[FileEntry] = Field(default_factory=list)
    skipped: SkipSummary = Field(default_factory=SkipSummary)
    renamed: dict[str, str] = Field(default_factory=dict)  # repo path -> stored path
    project_roots: list[str] = Field(default_factory=list)
    framework_hints: list[str] = Field(default_factory=list)
    package_managers: list[str] = Field(default_factory=list)
    stats: SnapshotStats = Field(default_factory=SnapshotStats)
