"""Python package lists: requirements*.txt, poetry.lock, uv.lock, Pipfile.lock, and (no lockfile) pyproject / Pipfile.

`packaging.requirements.Requirement` (the parser pip uses) reads each PEP 508 line, so extras, markers and
direct URLs are handled the way pip handles them.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement

from scanner.engine.deps.graph import dev_only
from scanner.engine.deps.pyversions import normalize_name, pinned_version, poetry_to_pep440
from scanner.shared.deps import Dependency, DepSource, ParseResult

PUBLIC_INDEXES = ("pypi.org", "pypi.python.org", "files.pythonhosted.org")
DEV_WORDS = ("dev", "test", "tests", "lint", "docs", "doc", "ci", "typing", "mypy", "check", "qa")


def as_dict(value: Any) -> dict[str, Any]:
    """Untrusted parsed data: a dict, or an empty one (never a crash on `None.get`)."""
    return value if isinstance(value, dict) else {}


def _dep(name: str, version: str | None, path: str, project: str, **kw: Any) -> Dependency:
    return Dependency(ecosystem="PyPI", name=normalize_name(name), version=version, path=path, project=project, **kw)


def is_private_index(url: str) -> bool:
    return not any(h in url for h in PUBLIC_INDEXES)


@dataclass
class PyManifest:
    """Direct dependencies declared in pyproject.toml / Pipfile: name -> (spec, is_dev)."""

    deps: dict[str, tuple[str, bool]] = field(default_factory=dict)
    private_index: str | None = None
    ok: bool = True

    @property
    def prod(self) -> set[str]:
        return {n for n, (_, dev) in self.deps.items() if not dev}

    @property
    def dev(self) -> set[str]:
        return {n for n, (_, dev) in self.deps.items() if dev}


# ---------------------------------------------------------------- requirements*.txt


@dataclass
class ReqFileInfo:
    index_url: str | None = None        # private --index-url (replaces PyPI)
    extra_index: bool = False           # --extra-index-url: dependency-confusion risk
    includes: list[str] = field(default_factory=list)


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Join `\\` continuations; keep the starting line number. Comments are stripped (but not `#egg=`)."""
    out: list[tuple[int, str]] = []
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        if not buf:
            start = i
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        if buf.strip():
            out.append((start, buf.strip()))
        buf = ""
    if buf.strip():
        out.append((start, buf.strip()))
    return out


def _via_direct(text: str) -> dict[str, bool] | None:
    """pip-compile output annotates every line with `# via ...`. A package pulled in by `-r file` is direct."""
    if "# via" not in text:
        return None
    result: dict[str, bool] = {}
    current: str | None = None
    for raw in text.splitlines():
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[.*?\])?\s*==", raw)
        if m:
            current = normalize_name(m.group(1))
            result[current] = False
            via = re.search(r"#\s*via\s+(.*)$", raw)
            if via and via.group(1).strip().startswith(("-r", "-c")):
                result[current] = True
            continue
        if current and re.match(r"^\s+#\s+(?:via\s+)?-r\s", raw):
            result[current] = True
    return result


def requirements(text: str, path: str, project: str, read: Callable[[str], str | None],
                 _seen: frozenset[str] = frozenset()) -> tuple[ParseResult, ReqFileInfo]:
    out, info = ParseResult(), ReqFileInfo()
    folder = path.rsplit("/", 1)[0] if "/" in path else ""
    base = path.rsplit("/", 1)[-1].lower()
    dev = any(w in re.split(r"[-_./]", path.lower()) for w in DEV_WORDS) or base.startswith(("dev", "test"))
    via = _via_direct(text)
    for line_no, line in _logical_lines(text):
        if line.startswith("-"):
            opt, _, arg = line.partition(" ")
            if "=" in opt and opt.startswith("--"):
                opt, arg = opt.split("=", 1)[0], opt.split("=", 1)[1] + " " + arg
            arg = arg.strip()
            if opt in ("-r", "--requirement"):
                target = _join(folder, arg)
                if target in _seen or target == path:
                    out.warnings.append(f"{path}: include loop via {arg}; skipped")
                    continue
                inc = read(target)
                if inc is None:
                    out.warnings.append(f"{path}: -r {arg} is not in the snapshot; skipped")
                    continue
                sub, sub_info = requirements(inc, target, project, read, _seen | {path})
                out.deps += sub.deps
                out.warnings += sub.warnings
                info.includes.append(target)
                info.extra_index |= sub_info.extra_index
                info.index_url = info.index_url or sub_info.index_url
            elif opt in ("-i", "--index-url"):
                if is_private_index(arg):
                    info.index_url = arg.split()[0]
            elif opt == "--extra-index-url":
                info.extra_index = True
            elif opt in ("-e", "--editable"):
                egg = re.search(r"#egg=([A-Za-z0-9._-]+)", arg)
                if egg:
                    src: DepSource = "git" if arg.startswith("git+") else "file"
                    out.deps.append(_dep(egg.group(1), None, path, project, direct=True, dev=dev, source=src,
                                         line=line_no))
            # -c (constraints), --hash, -f, --trusted-host, --pre ...: not dependencies
            continue
        line = re.sub(r"\s--hash[=\s]\S+", "", line).strip()
        if line.startswith(("git+", "hg+", "svn+", "bzr+")):
            egg = re.search(r"#egg=([A-Za-z0-9._-]+)", line)
            if egg:
                out.deps.append(_dep(egg.group(1), None, path, project, direct=True, dev=dev, source="git",
                                     line=line_no))
            continue
        if line.startswith((".", "/")) or (line.endswith((".whl", ".tar.gz", ".zip")) and " @ " not in line):
            continue  # a local path or archive: nothing to look up
        try:
            req = Requirement(line)
        except InvalidRequirement:
            out.warnings.append(f"{path}:{line_no}: can't parse {line[:60]!r}")
            continue
        name = normalize_name(req.name)
        if req.url:
            src = "git" if req.url.startswith("git+") else ("file" if req.url.startswith("file:") else "url")
            out.deps.append(_dep(name, None, path, project, direct=True, dev=dev, source=src, line=line_no))
            continue
        spec = str(req.specifier)
        out.deps.append(_dep(name, pinned_version(spec), path, project, spec=spec or None, line=line_no,
                             direct=True if via is None else via.get(name, True), dev=dev,
                             registry=info.index_url))
    return out, info


def _join(folder: str, rel: str) -> str:
    parts = [p for p in (folder.split("/") if folder else []) + rel.replace("\\", "/").split("/") if p not in ("", ".")]
    stack: list[str] = []
    for p in parts:
        if p == "..":
            if stack:
                stack.pop()
        else:
            stack.append(p)
    return "/".join(stack)


# ---------------------------------------------------------------- pyproject.toml / Pipfile (manifests)


def _toml(text: str, path: str, out: ParseResult) -> dict[str, Any] | None:
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        out.warnings.append(f"{path}: not valid TOML ({str(e)[:60]}); skipped")
        return None


def _pep508(spec: str) -> tuple[str, str] | None:
    try:
        r = Requirement(spec)
    except InvalidRequirement:
        return None
    return normalize_name(r.name), str(r.specifier)


def read_pyproject(text: str | None, path: str = "pyproject.toml") -> PyManifest:
    m = PyManifest()
    if text is None:
        m.ok = False
        return m
    data = _toml(text, path, ParseResult())
    if data is None:
        m.ok = False
        return m
    project = data.get("project", {}) if isinstance(data.get("project"), dict) else {}
    for spec in project.get("dependencies", []) or []:
        if isinstance(spec, str) and (p := _pep508(spec)):
            m.deps[p[0]] = (p[1], False)
    for group in (project.get("optional-dependencies", {}) or {}).values():
        for spec in group or []:
            if isinstance(spec, str) and (p := _pep508(spec)):
                m.deps.setdefault(p[0], (p[1], False))
    for group in (data.get("dependency-groups", {}) or {}).values():  # PEP 735: dev/test groups
        for spec in group or []:
            if isinstance(spec, str) and (p := _pep508(spec)):
                m.deps.setdefault(p[0], (p[1], True))
    tool = data.get("tool", {}) if isinstance(data.get("tool"), dict) else {}
    for spec in (tool.get("uv", {}) or {}).get("dev-dependencies", []) or []:
        if isinstance(spec, str) and (p := _pep508(spec)):
            m.deps.setdefault(p[0], (p[1], True))
    poetry = tool.get("poetry", {}) if isinstance(tool.get("poetry"), dict) else {}
    sections: list[tuple[Any, bool]] = [(poetry.get("dependencies"), False), (poetry.get("dev-dependencies"), True)]
    for gname, group in (poetry.get("group", {}) or {}).items():
        if isinstance(group, dict):
            sections.append((group.get("dependencies"), gname != "main"))
    for section, dev in sections:
        if not isinstance(section, dict):
            continue
        for name, spec in section.items():
            if str(name).lower() == "python":
                continue
            version = spec.get("version", "") if isinstance(spec, dict) else str(spec)
            if isinstance(spec, dict) and ("git" in spec or "path" in spec or "url" in spec):
                version = "@" + ("git" if "git" in spec else "file" if "path" in spec else "url")
            m.deps.setdefault(normalize_name(str(name)), (version if version.startswith("@")
                                                          else poetry_to_pep440(str(version)), dev))
    for src in list(poetry.get("source", []) or []) + list((tool.get("uv", {}) or {}).get("index", []) or []):
        if isinstance(src, dict) and isinstance(src.get("url"), str) and is_private_index(src["url"]):
            m.private_index = src["url"]
    return m


def read_pipfile(text: str | None, path: str = "Pipfile") -> PyManifest:
    m = PyManifest()
    if text is None:
        m.ok = False
        return m
    data = _toml(text, path, ParseResult())
    if data is None:
        m.ok = False
        return m
    for section, dev in (("packages", False), ("dev-packages", True)):
        sec = data.get(section)
        if not isinstance(sec, dict):
            continue
        for name, spec in sec.items():
            if isinstance(spec, dict):
                spec = "@git" if "git" in spec else ("@file" if "path" in spec else str(spec.get("version", "*")))
            m.deps[normalize_name(str(name))] = ("" if spec == "*" else str(spec), dev)
    for src in data.get("source", []) or []:
        if isinstance(src, dict) and isinstance(src.get("url"), str) and is_private_index(src["url"]):
            m.private_index = src["url"]
    return m


def manifest_deps(m: PyManifest, text: str, path: str, project: str) -> ParseResult:
    """A pyproject/Pipfile used as the dependency list (no lockfile): ranges, not exact versions."""
    out = ParseResult()
    if not m.ok:
        out.warnings.append(f"{path}: not valid TOML; skipped")
        return out
    for name, (spec, dev) in m.deps.items():
        source: DepSource = "registry"
        if spec.startswith("@"):
            source = "git" if spec == "@git" else ("url" if spec == "@url" else "file")
            spec = ""
        out.deps.append(_dep(name, pinned_version(spec) if spec else None, path, project, spec=spec or None,
                             direct=True, dev=dev, source=source, registry=m.private_index,
                             line=line_of_name(text, name)))
    return out


def line_of_name(text: str, name: str) -> int | None:
    """First line mentioning a package name, allowing any of the separators PEP 503 treats as equal."""
    pattern = "[-_.]+".join(re.escape(p) for p in name.split("-"))
    m = re.search(rf"(?i)(?<![A-Za-z0-9._-]){pattern}(?![A-Za-z0-9._-])", text)
    return text.count("\n", 0, m.start()) + 1 if m else None


# ---------------------------------------------------------------- lockfiles


def _from_graph(entries: dict[str, dict[str, Any]], edges: dict[str, list[str]], manifest: PyManifest,
                explicit_dev: dict[str, bool]) -> tuple[set[str], set[str]]:
    """(direct names, dev names). Explicit lock flags win; otherwise walk the graph from prod direct deps."""
    direct = manifest.prod | manifest.dev
    if explicit_dev:
        return direct, {n for n, d in explicit_dev.items() if d}
    if not manifest.ok or not manifest.prod:
        return direct, set(manifest.dev)
    return direct, dev_only(entries, manifest.prod & entries.keys(), edges)


def poetry_lock(text: str, path: str, project: str, manifest: PyManifest) -> ParseResult:
    out = ParseResult()
    data = _toml(text, path, out)
    if data is None:
        return out
    entries: dict[str, dict[str, Any]] = {}
    edges: dict[str, list[str]] = {}
    explicit_dev: dict[str, bool] = {}
    for pkg in data.get("package", []) or []:
        if not isinstance(pkg, dict) or "name" not in pkg:
            continue
        name = normalize_name(str(pkg["name"]))
        entries[name] = pkg
        deps = pkg.get("dependencies")
        edges[name] = [normalize_name(str(d)) for d in deps] if isinstance(deps, dict) else []
        if "category" in pkg:  # Poetry < 1.5
            explicit_dev[name] = pkg["category"] == "dev"
        elif isinstance(pkg.get("groups"), list):  # Poetry 2.x
            explicit_dev[name] = "main" not in pkg["groups"]
    direct, dev = _from_graph(entries, edges, manifest, explicit_dev)
    for name, pkg in entries.items():
        src = as_dict(pkg.get("source"))
        kind = str(src.get("type", ""))
        source: DepSource = {"git": "git", "url": "url", "directory": "file", "file": "file"}.get(kind, "registry")  # type: ignore[assignment]
        registry = str(src.get("url")) if kind == "legacy" and src.get("url") else manifest.private_index
        out.deps.append(_dep(name, str(pkg.get("version")) if source == "registry" else None, path, project,
                             direct=name in direct, dev=name in dev, source=source, registry=registry))
    return out


def uv_lock(text: str, path: str, project: str, manifest: PyManifest) -> ParseResult:
    out = ParseResult()
    data = _toml(text, path, out)
    if data is None:
        return out
    entries: dict[str, dict[str, Any]] = {}
    edges: dict[str, list[str]] = {}
    direct_prod: set[str] = set()
    direct_dev: set[str] = set()
    for pkg in data.get("package", []) or []:
        if not isinstance(pkg, dict) or "name" not in pkg:
            continue
        name = normalize_name(str(pkg["name"]))
        src = as_dict(pkg.get("source"))
        deps = [normalize_name(str(d["name"])) for d in pkg.get("dependencies", []) or [] if isinstance(d, dict)]
        for extra in (pkg.get("optional-dependencies", {}) or {}).values():
            deps += [normalize_name(str(d["name"])) for d in extra or [] if isinstance(d, dict)]
        if "editable" in src or "virtual" in src:  # the project itself (or a workspace member)
            direct_prod.update(deps)
            for group in (pkg.get("dev-dependencies", {}) or {}).values():
                direct_dev.update(normalize_name(str(d["name"])) for d in group or [] if isinstance(d, dict))
            continue
        entries[name] = pkg
        edges[name] = deps
    dev = dev_only(entries, direct_prod & entries.keys(), edges) if direct_prod else set(direct_dev)
    for name, pkg in entries.items():
        src = as_dict(pkg.get("source"))
        source: DepSource = "registry"
        registry = None
        if "git" in src:
            source = "git"
        elif "url" in src:
            source = "url"
        elif "path" in src or "directory" in src:
            source = "file"
        elif isinstance(src.get("registry"), str) and is_private_index(src["registry"]):
            registry = src["registry"]
        out.deps.append(_dep(name, str(pkg.get("version")) if source == "registry" else None, path, project,
                             direct=name in direct_prod or name in direct_dev, dev=name in dev, source=source,
                             registry=registry))
    return out


def pipfile_lock(text: str, path: str, project: str, manifest: PyManifest) -> ParseResult:
    out = ParseResult()
    try:
        data = json.loads(text)
    except ValueError:
        out.warnings.append(f"{path}: not valid JSON; skipped")
        return out
    if not isinstance(data, dict):
        out.warnings.append(f"{path}: unexpected format; skipped")
        return out
    sources = (as_dict(data.get("_meta")).get("sources") or [])
    private = next((s.get("url") for s in sources if isinstance(s, dict) and is_private_index(str(s.get("url", "")))),
                   None)
    for section, dev in (("default", False), ("develop", True)):
        sec = data.get(section)
        if not isinstance(sec, dict):
            continue
        for name, info in sec.items():
            if not isinstance(info, dict):
                continue
            n = normalize_name(str(name))
            source: DepSource = "git" if "git" in info else ("file" if "path" in info or "file" in info else "registry")
            version = str(info.get("version", "")).lstrip("=") or None
            out.deps.append(_dep(n, version if source == "registry" else None, path, project,
                                 direct=n in manifest.deps if manifest.ok else True, dev=dev, source=source,
                                 registry=private))
    return out
