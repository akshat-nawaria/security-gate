"""Dependency data shapes, shared by the pure parsers (engine), the network layer (intel) and the runner.

The list of `Dependency` objects is also what a later SBOM export and new-advisory alerts will read.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from scanner.shared.findings import Severity

Ecosystem = Literal["npm", "PyPI"]
DepSource = Literal["registry", "git", "url", "file", "workspace"]


class Dependency(BaseModel):
    ecosystem: Ecosystem
    name: str                       # normalised: npm lower-case, PyPI PEP 503
    version: str | None = None      # exact version if locked/pinned, else None
    spec: str | None = None         # declared range, e.g. "^4.17.0" or ">=2,<3"
    direct: bool = False
    dev: bool = False
    source: DepSource = "registry"
    path: str = ""                  # lockfile / manifest the entry came from
    line: int | None = None
    project: str = "."              # project root
    registry: str | None = None     # non-default registry URL, if configured (private)

    @property
    def key(self) -> tuple[str, str, str | None]:
        return (self.ecosystem, self.name, self.version)


class ParseResult(BaseModel):
    deps: list[Dependency] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class Advisory(BaseModel):
    """One (merged) OSV advisory as it applies to one package version."""

    id: str
    aliases: list[str] = Field(default_factory=list)
    summary: str = ""
    severity: Severity = "medium"
    scored_by: str = "unscored"     # "github" | "cvss3" | "unscored"
    cvss_vector: str | None = None
    cvss_score: float | None = None
    fixed: str | None = None        # smallest version that fixes it for OUR version (None = no fix yet)
    url: str = ""


class PackageMeta(BaseModel):
    """Registry facts about one package (gathered by scanner.intel, judged by scanner.engine)."""

    ecosystem: Ecosystem
    name: str
    exists: bool | None = None      # None = couldn't check
    created: str | None = None      # ISO time of the first release
    weekly_downloads: int | None = None
    versions: list[str] = Field(default_factory=list)
    install_script_versions: list[str] = Field(default_factory=list)
    deprecated_versions: list[str] = Field(default_factory=list)
    error: str | None = None
