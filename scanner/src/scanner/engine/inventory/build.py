"""Turn the raw facts collected while writing (path, size, hash, line count ...) into a labelled inventory.

Roles are assigned here, after every file has been seen, so a `.gitattributes` that appears late
in the archive still applies to files that came before it.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from scanner.engine.inventory.classify import is_minified, language_of, role_of
from scanner.engine.inventory.gitattributes import AttrRules
from scanner.engine.inventory.hints import framework_hints, package_managers, project_roots
from scanner.shared.models import FileEntry


@dataclass
class RawFile:
    path: str
    stored_as: str | None
    size: int
    sha256: str
    newlines: int
    utf8: bool


@dataclass
class RawLink:
    path: str
    target: str
    escapes: bool


@dataclass
class Inventory:
    files: list[FileEntry]
    links: list[FileEntry]
    project_roots: list[str]
    framework_hints: list[str]
    package_managers: list[str]


def build_inventory(
    raw_files: list[RawFile],
    raw_links: list[RawLink],
    gitattributes_text: str | None,
    manifest_texts: Mapping[str, str],
) -> Inventory:
    attrs = AttrRules.parse(gitattributes_text) if gitattributes_text else None
    files: list[FileEntry] = []
    for r in sorted(raw_files, key=lambda r: r.path):
        minified = is_minified(r.path, r.size, r.newlines)
        files.append(
            FileEntry(
                path=r.path,
                stored_as=r.stored_as if r.stored_as != r.path else None,
                size=r.size,
                sha256=r.sha256,
                language=language_of(r.path),
                role=role_of(r.path, minified, attrs),
                minified=minified,
                encoding="utf-8" if r.utf8 else "unknown",
            )
        )
    links = [
        FileEntry(
            path=lk.path, size=0, sha256="", language=language_of(lk.path), role=role_of(lk.path, False, attrs),
            link_target=lk.target, link_escapes_repo=lk.escapes,
        )
        for lk in sorted(raw_links, key=lambda lk: lk.path)
    ]
    return Inventory(
        files=files,
        links=links,
        project_roots=project_roots(files),
        framework_hints=framework_hints(manifest_texts),
        package_managers=package_managers(files),
    )
