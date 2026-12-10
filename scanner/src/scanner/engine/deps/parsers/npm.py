"""JavaScript package lists: package-lock.json (v1/v2/v3), yarn.lock (v1 and Berry), pnpm-lock.yaml, package.json.

Every parser takes text and returns ParseResult(deps, warnings). Bad input gives a warning, never an exception.
Names are lower-cased (the npm registry is case-insensitive for lookups and all new names are lower-case).
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

import yaml

from scanner.engine.deps.graph import dev_only
from scanner.shared.deps import Dependency, DepSource, ParseResult

try:  # the C loader is ~10x faster on big lockfiles; both are "safe" (no arbitrary objects)
    _Loader: Any = yaml.CSafeLoader
except AttributeError:  # pragma: no cover - depends on how PyYAML was built
    _Loader = yaml.SafeLoader

PUBLIC_REGISTRIES = ("registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com")


@dataclass
class Manifest:
    """What package.json says about direct dependencies."""

    prod: dict[str, str] = field(default_factory=dict)   # name -> declared range
    dev: dict[str, str] = field(default_factory=dict)
    workspaces: list[str] = field(default_factory=list)
    ok: bool = True

    @property
    def names(self) -> set[str]:
        return set(self.prod) | set(self.dev)


def as_dict(value: Any) -> dict[str, Any]:
    """Untrusted parsed data: a dict, or an empty one (never a crash on `None.get`)."""
    return value if isinstance(value, dict) else {}


def load_yaml(text: str) -> Any:
    return yaml.load(text, Loader=_Loader)  # noqa: S506 - _Loader is a SafeLoader


def read_manifest(text: str | None) -> Manifest:
    if text is None:
        return Manifest(ok=False)
    try:
        data = json.loads(text)
    except ValueError:
        return Manifest(ok=False)
    if not isinstance(data, dict):
        return Manifest(ok=False)

    def section(key: str) -> dict[str, str]:
        s = data.get(key)
        return {str(k).lower(): str(v) for k, v in s.items()} if isinstance(s, dict) else {}

    ws = data.get("workspaces")
    if isinstance(ws, dict):
        ws = ws.get("packages")
    return Manifest(
        prod={**section("dependencies"), **section("optionalDependencies")},
        dev=section("devDependencies"),
        workspaces=[str(w) for w in ws] if isinstance(ws, list) else [],
    )


def classify_spec(spec: str) -> tuple[DepSource, str | None]:
    """Where a declared dependency comes from, and (for aliases) the real package name."""
    s = spec.strip()
    if s.startswith("npm:"):
        real = s[4:]
        at = real.find("@", 1)
        return "registry", (real[:at] if at > 0 else real).lower()
    if s.startswith(("workspace:", "link:", "portal:")):
        return "workspace", None
    if s.startswith(("file:", "./", "../", "/", "~/")):
        return "file", None
    if s.startswith(("git+", "git:", "github:", "gitlab:", "bitbucket:")) or re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", s):
        return "git", None
    if s.startswith(("http:", "https:")):
        return "url", None
    return "registry", None


def _source_from_resolved(resolved: str, version: str) -> tuple[DepSource, str | None]:
    """(source, private registry host) from a lockfile's `resolved` URL."""
    if version.startswith(("file:", "link:")) or resolved.startswith("file:"):
        return "file", None
    if resolved.startswith(("git+", "git:", "github:")) or version.startswith(("git+", "github:")):
        return "git", None
    m = re.match(r"^https?://([^/]+)/", resolved)
    if m and not resolved.endswith(".tgz"):
        return "url", None
    if m and m.group(1) not in PUBLIC_REGISTRIES:
        return "registry", m.group(1)
    return "registry", None


def _dep(name: str, version: str | None, path: str, project: str, **kw: Any) -> Dependency:
    return Dependency(ecosystem="npm", name=name.lower(), version=version, path=path, project=project, **kw)


# ---------------------------------------------------------------- package-lock.json


def package_lock(text: str, path: str, project: str, manifest: Manifest) -> ParseResult:
    out = ParseResult()
    try:
        data = json.loads(text)
    except ValueError as e:
        out.warnings.append(f"{path}: not valid JSON ({e.__class__.__name__}); skipped")
        return out
    if not isinstance(data, dict):
        out.warnings.append(f"{path}: unexpected format; skipped")
        return out
    packages = data.get("packages")
    if isinstance(packages, dict):
        return _lock_v2(packages, path, project, manifest, out, _key_lines(text))
    deps = data.get("dependencies")
    if isinstance(deps, dict):
        return _lock_v1(deps, path, project, manifest, out)
    out.warnings.append(f"{path}: no packages found")
    return out


def _key_lines(text: str) -> dict[str, int]:
    """Line of every `"node_modules/..."` key, in one pass (so nested copies of a package get their own line)."""
    lines: dict[str, int] = {}
    line, pos = 1, 0
    for m in re.finditer(r'^\s*"(node_modules/[^"]+)"\s*:', text, re.M):
        line += text.count("\n", pos, m.start())
        pos = m.start()
        lines.setdefault(m.group(1), line)
    return lines


def _lock_v2(packages: dict[str, Any], path: str, project: str, manifest: Manifest, out: ParseResult,
             key_lines: dict[str, int]) -> ParseResult:
    direct_prod, direct_dev = set(manifest.prod), set(manifest.dev)
    for key, info in packages.items():
        if not isinstance(info, dict) or "node_modules/" in key:
            continue
        # "" = the root package, "packages/web" = a workspace member: their dependencies are the direct ones
        for section, target in (("dependencies", direct_prod), ("optionalDependencies", direct_prod),
                                ("devDependencies", direct_dev)):
            sec = info.get(section)
            if isinstance(sec, dict):
                target.update(str(k).lower() for k in sec)
    for key, info in packages.items():
        if "node_modules/" not in key or not isinstance(info, dict) or info.get("link"):
            continue  # root, workspace members and symlinks to them are the app itself
        name = str(info.get("name") or key.rsplit("node_modules/", 1)[1]).lower()
        version = str(info.get("version") or "")
        if not version:
            out.warnings.append(f"{path}: {name} has no version; skipped")
            continue
        source, registry = _source_from_resolved(str(info.get("resolved") or ""), version)
        top_level = key.count("node_modules/") == 1 and key.startswith("node_modules/")
        local_name = key.rsplit("node_modules/", 1)[1].lower()
        direct = top_level and (local_name in direct_prod or local_name in direct_dev)
        dev = bool(info.get("dev"))  # devOptional = needed in dev AND optionally in prod: treat as prod
        out.deps.append(_dep(name, version if source == "registry" else None, path, project, direct=direct, dev=dev,
                             source=source, registry=f"https://{registry}" if registry else None,
                             line=key_lines.get(key)))
    return out


def _lock_v1(deps: dict[str, Any], path: str, project: str, manifest: Manifest, out: ParseResult) -> ParseResult:
    stack: list[tuple[dict[str, Any], bool]] = [(deps, True)]
    while stack:  # explicit stack: v1 nests dependencies inside dependencies, possibly very deep
        level, top = stack.pop()
        for name, info in level.items():
            if not isinstance(info, dict):
                continue
            version = str(info.get("version") or "")
            source, registry = _source_from_resolved(str(info.get("resolved") or ""), version)
            real = name
            if version.startswith("npm:"):  # alias: "npm:real-name@1.2.3"
                real, _, version = version[4:].rpartition("@")
            low = name.lower()
            out.deps.append(_dep(real, version if source == "registry" else None, path, project,
                                 direct=top and low in manifest.names, dev=bool(info.get("dev")), source=source,
                                 registry=f"https://{registry}" if registry else None))
            nested = info.get("dependencies")
            if isinstance(nested, dict):
                stack.append((nested, False))
    return out


# ---------------------------------------------------------------- yarn.lock


def _split_spec(spec: str) -> tuple[str, str]:
    """`@babel/core@^7.0.0` -> ("@babel/core", "^7.0.0"); `x@npm:y@^1` -> ("x", "npm:y@^1")."""
    spec = spec.strip().strip('"')
    at = spec.find("@", 1)
    return (spec, "") if at < 0 else (spec[:at], spec[at + 1:])


def yarn_lock(text: str, path: str, project: str, manifest: Manifest) -> ParseResult:
    if "__metadata:" in text:
        return _yarn_berry(text, path, project, manifest)
    out = ParseResult()
    entries: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    in_deps = False
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith(" "):
            if not raw.rstrip().endswith(":"):
                out.warnings.append(f"{path}: unexpected line {raw[:40]!r}")
                cur = None
                continue
            specs = [s.strip().strip('"') for s in raw.rstrip()[:-1].split(",")]
            cur = {"specs": specs, "version": None, "resolved": "", "deps": []}
            entries.append(cur)
            in_deps = False
            continue
        if cur is None:
            continue
        line = raw.strip()
        indent = len(raw) - len(raw.lstrip())
        if indent <= 2:
            in_deps = line.rstrip(":") in ("dependencies", "optionalDependencies")
            if line.startswith("version "):
                cur["version"] = line[8:].strip().strip('"')
            elif line.startswith("resolved "):
                cur["resolved"] = line[9:].strip().strip('"')
        elif in_deps:
            parts = line.split(None, 1)
            if len(parts) == 2:
                cur["deps"].append(f"{parts[0].strip(chr(34))}@{parts[1].strip(chr(34))}")
    return _yarn_finish(entries, path, project, manifest, out)


def _yarn_berry(text: str, path: str, project: str, manifest: Manifest) -> ParseResult:
    out = ParseResult()
    try:
        data = load_yaml(text)
    except yaml.YAMLError as e:
        out.warnings.append(f"{path}: not valid YAML ({e.__class__.__name__}); skipped")
        return out
    if not isinstance(data, dict):
        out.warnings.append(f"{path}: unexpected format; skipped")
        return out
    entries: list[dict[str, Any]] = []
    for key, info in data.items():
        if key == "__metadata" or not isinstance(info, dict):
            continue
        resolution = str(info.get("resolution", ""))
        if "@workspace:" in resolution:
            continue
        deps = as_dict(info.get("dependencies"))
        entries.append({
            "specs": [s.strip() for s in str(key).split(",")],
            "version": str(info.get("version", "")) or None,
            "resolved": resolution,
            "deps": [f"{n}@{r if ':' in str(r) else 'npm:' + str(r)}" for n, r in deps.items()],
        })
    return _yarn_finish(entries, path, project, manifest, out)


def _yarn_finish(entries: list[dict[str, Any]], path: str, project: str, manifest: Manifest,
                 out: ParseResult) -> ParseResult:
    by_spec: dict[str, int] = {}
    by_name: dict[str, list[int]] = defaultdict(list)
    names: list[str] = []
    for i, e in enumerate(entries):
        name, rng = _split_spec(e["specs"][0])
        real = name
        if rng.startswith("npm:") and "@" in rng[5:]:  # alias "x@npm:real@^1"
            real = _split_spec(rng[4:])[0]
        names.append(real.lower())
        for s in e["specs"]:
            by_spec[s.strip('"')] = i
            n, r = _split_spec(s)
            by_spec[f"{n}@{r.removeprefix('npm:')}"] = i
        by_name[name.lower()].append(i)
    edges: dict[int, list[int]] = {}
    for i, e in enumerate(entries):
        targets: list[int] = []
        for d in e["deps"]:
            n, r = _split_spec(d)
            j = by_spec.get(d, by_spec.get(f"{n}@{r.removeprefix('npm:')}"))
            targets += [j] if j is not None else by_name.get(n.lower(), [])
        edges[i] = targets

    def roots(decl: dict[str, str]) -> list[int]:
        found: list[int] = []
        for n, r in decl.items():
            j = by_spec.get(f"{n}@{r}", by_spec.get(f"{n}@npm:{r}"))
            found += [j] if j is not None else by_name.get(n, [])
        return found

    prod_roots, dev_roots = roots(manifest.prod), roots(manifest.dev)
    dev_set = dev_only(range(len(entries)), prod_roots, edges) if manifest.ok else set()
    direct = set(prod_roots) | set(dev_roots)
    for i, e in enumerate(entries):
        version = e["version"]
        if not version:
            out.warnings.append(f"{path}: {e['specs'][0]} has no version; skipped")
            continue
        resolved = str(e["resolved"])
        source: DepSource = "registry"
        if "@git" in resolved or resolved.startswith("git") or "#commit=" in resolved:
            source = "git"
        elif "@file:" in resolved or "@link:" in resolved or "@portal:" in resolved:
            source = "file"
        elif "@https:" in resolved:
            source = "url"
        out.deps.append(_dep(names[i], version if source == "registry" else None, path, project,
                             direct=i in direct, dev=i in dev_set, source=source))
    return out


# ---------------------------------------------------------------- pnpm-lock.yaml

_PEERS = re.compile(r"\(.*\)$")


def _pnpm_key(key: str, major: int) -> tuple[str, str] | None:
    """Package key -> (name, version) for lockfile v5 (`/name/1.0.0_peer`) and v6/v9 (`/name@1.0.0(peer)`)."""
    k = _PEERS.sub("", key.lstrip("/"))
    if major < 6:  # peers in v5 look like "_react@17.0.2" (scopes written with "+"), never with "/"
        name, _, version = k.rpartition("/")
        version = version.split("_", 1)[0]
    else:
        at = k.rfind("@")
        if at <= 0:
            return None
        name, version = k[:at], k[at + 1:]
    return (name.lower(), version) if name and version else None


def _pnpm_version(v: Any) -> str:
    if isinstance(v, dict):
        v = v.get("version", "")
    return _PEERS.sub("", str(v)).split("_", 1)[0]


def pnpm_lock(text: str, path: str, project: str, manifest: Manifest) -> ParseResult:
    out = ParseResult()
    try:
        data = load_yaml(text)
    except yaml.YAMLError as e:
        out.warnings.append(f"{path}: not valid YAML ({e.__class__.__name__}); skipped")
        return out
    if not isinstance(data, dict):
        out.warnings.append(f"{path}: unexpected format; skipped")
        return out
    try:
        major = int(float(str(data.get("lockfileVersion", "5")).split(".")[0]))
    except ValueError:
        major = 5
    importers = data.get("importers")
    if not isinstance(importers, dict):  # single-project v5 lockfiles keep these at the top level
        importers = {".": data}
    direct: dict[tuple[str, str], bool] = {}   # (name, version) -> is dev
    for imp in importers.values():
        if not isinstance(imp, dict):
            continue
        for section, is_dev in (("dependencies", False), ("optionalDependencies", False), ("devDependencies", True)):
            sec = imp.get(section)
            if not isinstance(sec, dict):
                continue
            for n, v in sec.items():
                ver = _pnpm_version(v)
                if ver.startswith(("link:", "file:", "workspace:")):
                    continue
                key = (str(n).lower(), ver)
                direct[key] = direct.get(key, True) and is_dev
    packages = as_dict(data.get("packages"))
    snapshots = as_dict(data.get("snapshots")) or packages
    nodes: dict[tuple[str, str], dict[str, Any]] = {}
    for pkey, info in packages.items():
        parsed = _pnpm_key(str(pkey), major)
        if parsed is None:
            out.warnings.append(f"{path}: can't read package key {str(pkey)[:60]!r}")
            continue
        nodes[parsed] = info if isinstance(info, dict) else {}
    edges: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    for skey, info in snapshots.items():
        parsed = _pnpm_key(str(skey), major)
        if parsed is None or not isinstance(info, dict):
            continue
        for section in ("dependencies", "optionalDependencies"):
            sec = info.get(section)
            if isinstance(sec, dict):
                edges[parsed] += [(str(n).lower(), _pnpm_version(v)) for n, v in sec.items()]
    has_flags = any("dev" in info for info in nodes.values())
    computed_dev = set() if has_flags else dev_only(nodes, [k for k, d in direct.items() if not d], edges)
    for (name, version), info in nodes.items():
        resolution = as_dict(info.get("resolution"))
        source: DepSource = "registry"
        if "repo" in resolution or "commit" in resolution:
            source = "git"
        elif "directory" in resolution:
            source = "file"
        elif "tarball" in resolution and not str(resolution.get("tarball", "")).startswith("https://registry."):
            source = "url"
        dev = bool(info.get("dev")) if has_flags else (name, version) in computed_dev
        out.deps.append(_dep(name, version if source == "registry" else None, path, project,
                             direct=(name, version) in direct, dev=dev, source=source))
    return out


# ---------------------------------------------------------------- package.json without a lockfile


def package_json(text: str, path: str, project: str) -> ParseResult:
    out = ParseResult()
    m = read_manifest(text)
    if not m.ok:
        out.warnings.append(f"{path}: not valid JSON; skipped")
        return out
    for decl, dev in ((m.prod, False), (m.dev, True)):
        for name, spec in decl.items():
            source, alias = classify_spec(spec)
            real = alias or name
            rng = spec.split("@", 1)[1] if alias and "@" in spec[4:] else spec
            exact = rng if re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.]+)?", rng.strip()) else None
            out.deps.append(_dep(real, exact, path, project, spec=rng if source == "registry" else spec,
                                 direct=True, dev=dev, source=source, line=_line_of(text, name)))
    return out


def _line_of(text: str, name: str) -> int | None:
    i = text.find(f'"{name}"')
    return text.count("\n", 0, i) + 1 if i >= 0 else None
