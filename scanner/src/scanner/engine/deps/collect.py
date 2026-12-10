"""Turn a snapshot's package files into one de-duplicated dependency list.

Per project root (monorepos have several): lockfiles are the source of truth; the manifest next to them only says
which entries are direct / dev. A manifest is used AS the list only when its project has no lockfile, and not even
then if an ancestor folder's lockfile covers it (npm/yarn/pnpm/uv workspaces).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from scanner.engine.deps.parsers import npm, python
from scanner.shared.deps import Dependency, ParseResult

NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock")
PY_LOCKS = ("poetry.lock", "uv.lock", "pipfile.lock")


@dataclass
class Collected:
    deps: list[Dependency] = field(default_factory=list)        # de-duplicated
    occurrences: dict[tuple[str, str, str | None], list[Dependency]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)              # package files actually parsed
    extra_index_projects: set[str] = field(default_factory=set)  # pip --extra-index-url in use
    npm_scopes: dict[str, str] = field(default_factory=dict)    # "@corp" -> private registry URL
    npm_default_registry: str | None = None


def is_requirements(path: str) -> bool:
    """requirements.txt, requirements-dev.txt, and any .txt inside a `requirements/` folder (requirements/prod.txt)."""
    low = path.lower()
    base = low.rsplit("/", 1)[-1]
    return base.endswith(".txt") and (base.startswith("requirements") or "requirements/" in low)


def _folder(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else "."


def _project_of(path: str, roots: list[str]) -> str:
    """The deepest project root containing this file (requirements/dev.txt belongs to the project above it)."""
    folder = _folder(path)
    best = "."
    for r in roots:
        if r != "." and (folder == r or folder.startswith(r + "/")) and len(r) > len(best if best != "." else ""):
            best = r
    return best


def _read_npmrc(text: str, out: Collected) -> None:
    for line in text.splitlines():
        m = re.match(r"^\s*(@[\w.-]+):registry\s*=\s*(\S+)", line)
        if m and "registry.npmjs.org" not in m.group(2):
            out.npm_scopes[m.group(1).lower()] = m.group(2)
        m = re.match(r"^\s*registry\s*=\s*(\S+)", line)
        if m and "registry.npmjs.org" not in m.group(1) and "registry.yarnpkg.com" not in m.group(1):
            out.npm_default_registry = m.group(1)


def collect(texts: Mapping[str, str], roots: list[str]) -> Collected:
    """`texts`: repo path -> content for every lockfile, manifest, requirements file and .npmrc in the snapshot."""
    out = Collected()
    roots = sorted(set(roots) | {"."})
    by_project: dict[str, dict[str, str]] = {r: {} for r in roots}
    for path in texts:
        by_project[_project_of(path, roots)][path] = path.rsplit("/", 1)[-1].lower()
    for path in texts:
        if path.rsplit("/", 1)[-1].lower() == ".npmrc":
            _read_npmrc(texts[path], out)

    def read(p: str) -> str | None:
        return texts.get(p)

    npm_locked: dict[str, str] = {}   # project -> its lockfile text (to see which workspaces it covers)
    py_locked: dict[str, str] = {}
    results: list[ParseResult] = []
    for project in sorted(roots, key=lambda r: (r.count("/"), r)):  # parents first: workspaces are known early
        files = by_project[project]
        prefix = "" if project == "." else project + "/"

        def at_root(name: str, files: dict[str, str] = files, prefix: str = prefix) -> str | None:
            p = prefix + name
            return p if p in files else None

        results += _npm_project(project, at_root, read, npm_locked, out)
        results += _py_project(project, files, at_root, read, py_locked, out)
    for r in results:
        out.warnings += r.warnings
    _dedupe([d for r in results for d in r.deps], out)
    return out


def _covered(project: str, locked: dict[str, str]) -> bool:
    """Is this sub-project a workspace member of an ancestor's lockfile? (Its path appears in that lockfile:
    npm `"packages/web"`, pnpm importer `packages/web:`, yarn `@workspace:packages/web`, uv `editable = "..."`.)"""
    for p, text in locked.items():
        if p == project or not (p == "." or project.startswith(p + "/")):
            continue
        rel = project if p == "." else project[len(p) + 1:]
        if rel in text:
            return True
    return False


def _npm_project(project: str, at_root: Callable[[str], str | None], read: Callable[[str], str | None],
                 locked: dict[str, str], out: Collected) -> list[ParseResult]:
    manifest_path = at_root("package.json")
    manifest = npm.read_manifest(read(manifest_path) if manifest_path else None)
    results: list[ParseResult] = []
    for lock in NPM_LOCKS:
        p = at_root(lock)
        if p is None or (text := read(p)) is None:
            continue
        parser = {"pnpm-lock.yaml": npm.pnpm_lock, "yarn.lock": npm.yarn_lock}.get(lock, npm.package_lock)
        results.append(parser(text, p, project, manifest))
        out.files.append(p)
        locked[project] = text
        break  # one lockfile per project is the truth (a stale second one would double-count)
    if not results and manifest_path and not _covered(project, locked):
        text = read(manifest_path)
        if text is not None:
            results.append(npm.package_json(text, manifest_path, project))
            out.files.append(manifest_path)
    return results


def _py_project(project: str, files: dict[str, str], at_root: Callable[[str], str | None],
                read: Callable[[str], str | None], locked: dict[str, str], out: Collected) -> list[ParseResult]:
    pyproject_path, pipfile_path = at_root("pyproject.toml"), at_root("Pipfile")
    pyproject = python.read_pyproject(read(pyproject_path) if pyproject_path else None)
    pipfile = python.read_pipfile(read(pipfile_path) if pipfile_path else None)
    results: list[ParseResult] = []
    for lock, manifest in (("poetry.lock", pyproject), ("uv.lock", pyproject), ("Pipfile.lock", pipfile)):
        p = at_root(lock)
        if p is None or (text := read(p)) is None:
            continue
        parser = {"poetry.lock": python.poetry_lock, "uv.lock": python.uv_lock}.get(lock, python.pipfile_lock)
        results.append(parser(text, p, project, manifest))
        out.files.append(p)
        locked[project] = locked.get(project, "") + text
    # requirements*.txt anywhere in this project (requirements/base.txt too), unless pulled in by another one
    reqs = sorted(p for p in files if is_requirements(p))
    included: set[str] = set()
    req_results: list[tuple[str, ParseResult]] = []
    for p in reqs:
        text = read(p)
        if text is None:
            continue
        res, info = python.requirements(text, p, project, read)
        included.update(info.includes)
        if info.extra_index:
            out.extra_index_projects.add(project)
        req_results.append((p, res))
    for p, res in req_results:
        if p not in included:
            results.append(res)
            out.files.append(p)
    if req_results:
        locked.setdefault(project, "")
    if not results and not _covered(project, locked):
        for path, m in ((pyproject_path, pyproject), (pipfile_path, pipfile)):
            if path and (text := read(path)) is not None and (m.deps or not m.ok):
                results.append(python.manifest_deps(m, text, path, project))
                out.files.append(path)
    return results


def _dedupe(deps: list[Dependency], out: Collected) -> None:
    """One entry per (ecosystem, name, version). Prod beats dev, direct beats transitive; all locations are kept."""
    for d in deps:
        out.occurrences.setdefault(d.key, []).append(d)
    for items in out.occurrences.values():
        best = min(items, key=lambda d: (d.dev, not d.direct, d.line is None))
        merged = best.model_copy(update={
            "dev": all(i.dev for i in items),
            "direct": any(i.direct for i in items),
            "registry": next((i.registry for i in items if i.registry), None),
        })
        if merged.ecosystem == "npm" and merged.registry is None:
            scope = merged.name.split("/", 1)[0] if merged.name.startswith("@") else ""
            merged.registry = out.npm_scopes.get(scope) or out.npm_default_registry
        out.deps.append(merged)
