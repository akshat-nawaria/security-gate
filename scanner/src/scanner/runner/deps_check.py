"""Dependencies check: read package files -> parse (engine) -> OSV + registries (intel) -> findings (engine)."""

from __future__ import annotations

import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import httpx

from scanner.engine.deps import osv, suspicious
from scanner.engine.deps.collect import Collected, collect, is_requirements
from scanner.engine.deps.parsers.python import line_of_name
from scanner.engine.inventory.classify import in_app_code
from scanner.engine.inventory.rules import is_lockfile
from scanner.intel.http import IntelUnavailable, make_client
from scanner.intel.osv_client import OsvClient
from scanner.intel.registry import RegistryClient
from scanner.runner.secrets_check import read_text
from scanner.shared.deps import Dependency, PackageMeta
from scanner.shared.findings import CheckResult, Finding
from scanner.shared.models import Snapshot

PACKAGE_FILES = frozenset({"package.json", "pyproject.toml", "pipfile", ".npmrc"})


def package_texts(snap: Snapshot) -> dict[str, str]:
    out: dict[str, str] = {}
    for f in snap.files:
        base = f.path.rsplit("/", 1)[-1].lower()
        if (base in PACKAGE_FILES or is_lockfile(base) or is_requirements(f.path)) and in_app_code(f.path):
            text = read_text(snap.root, f)
            if text is not None:
                out[f.path] = text
    return out


def _locate(texts: dict[str, str], dep: Dependency) -> Dependency:
    """Give a transitive dependency a line number in its lockfile (only for the few that become findings)."""
    if dep.line is not None or dep.path not in texts:
        return dep
    text = texts[dep.path]
    # npm keys, poetry/uv `name = "x"`, yarn headers, pnpm v9 keys (indented, maybe quoted), pnpm v5, requirements
    versioned = f"{dep.name}@{dep.version}" if dep.version else None
    needles = [f'"node_modules/{dep.name}"', f'name = "{dep.name}"']
    if versioned:
        needles += [f"\n  {versioned}", f"\n  '{versioned}", f"\n/{dep.name}/{dep.version}", f"\n  /{versioned}"]
    needles += [f"\n{dep.name}@", f'\n"{dep.name}@', f"\n  {dep.name}@", f"\n  '{dep.name}@", f'"{dep.name}"',
                f"\n{dep.name}=="]
    for needle in needles:
        i = text.find(needle)
        if i >= 0:
            return dep.model_copy(update={"line": text.count("\n", 0, i) + 1 + (1 if needle[0] == "\n" else 0)})
    return dep


def _declared(texts: dict[str, str], dep: Dependency) -> Dependency | None:
    """For a DIRECT dependency found in a lockfile: where it is declared (package.json, pyproject, requirements)."""
    if not dep.direct:
        return None
    prefix = "" if dep.project == "." else dep.project + "/"
    candidates = ["package.json"] if dep.ecosystem == "npm" else ["pyproject.toml", "Pipfile", "requirements.txt"]
    for name in candidates:
        path = prefix + name
        if path == dep.path or path not in texts:
            continue
        text = texts[path]
        if dep.ecosystem == "npm":
            i = text.find(f'"{dep.name}"')
            line = text.count("\n", 0, i) + 1 if i >= 0 else None
        else:
            line = line_of_name(text, dep.name)
        if line is not None:
            return dep.model_copy(update={"path": path, "line": line})
    return None


def _query_version(dep: Dependency) -> str | None:
    if dep.source != "registry":
        return None
    if dep.version:
        return dep.version
    return osv.lowest_allowed(dep.ecosystem, dep.spec) if dep.spec else None


def run_deps(snap: Snapshot, *, cache_root: Path | None, offline: bool = False,
             extra: dict[str, Any] | None = None) -> tuple[list[Finding], CheckResult]:
    started = time.perf_counter()
    extra = extra or {}
    texts = package_texts(snap)
    found = collect(texts, snap.project_roots)
    deps = found.deps
    stats = {
        "packages": len(deps), "direct": sum(d.direct for d in deps), "dev_only": sum(d.dev for d in deps),
        "package_files": len(found.files), "unpinned": sum(1 for d in deps if d.version is None and d.spec),
        "not_from_registry": sum(1 for d in deps if d.source != "registry"),
        "private_registry": sum(1 for d in deps if d.registry),
    }
    result = CheckResult(name="deps", status="ok", stats=stats, warnings=found.warnings[:20])
    if len(found.warnings) > 20:
        result.warnings.append(f"... and {len(found.warnings) - 20} more parse warnings")
    findings: list[Finding] = []
    direct = [d for d in deps if d.direct and d.source == "registry"]

    if offline or not deps:
        for d in direct:  # the typo check needs no network
            findings += suspicious.judge(_declared(texts, d) or _locate(texts, d), None)
        result.message = ("no package files found" if not deps else
                          f"offline: parsed {len(deps)} packages; known-vulnerability and registry lookups skipped")
        result.seconds = round(time.perf_counter() - started, 2)
        return findings, result

    transport: httpx.BaseTransport | None = extra.get("transport")
    sleep = extra.get("sleep", time.sleep)
    with make_client(transport) as client:
        osv_client = OsvClient(client, cache_root, sleep=sleep, workers=16)
        registry = RegistryClient(client, cache_root, sleep=sleep)
        try:
            findings += _vulnerabilities(deps, found, texts, osv_client, stats)
        except IntelUnavailable as e:
            result.status = "incomplete"
            result.message = str(e)
        result.warnings += osv_client.warnings
        findings += _registry_checks(direct, found, texts, registry, stats, result)
        stats["requests"] = osv_client.requests + registry.requests
    result.seconds = round(time.perf_counter() - started, 2)
    result.stats = stats  # (the model copied the dict at creation; the counts above were added later)
    return findings, result


def _vulnerabilities(deps: list[Dependency], found: Collected, texts: dict[str, str], client: OsvClient,
                     stats: dict[str, int]) -> list[Finding]:
    queries: dict[tuple[str, str, str], list[Dependency]] = defaultdict(list)
    for d in deps:
        v = _query_version(d)
        if v:
            queries[(d.ecosystem, d.name, v)].append(d)
    matches = client.query(list(queries))
    all_ids: dict[str, str] = {}
    for vulns in matches.values():
        all_ids.update(vulns)
    records = client.vulns(all_ids)
    stats["advisories"] = len(records)
    by_package: dict[tuple[str, str], list[osv.VersionHit]] = defaultdict(list)
    cwe_by_package: dict[tuple[str, str], list[str]] = defaultdict(list)
    for key, vulns in matches.items():
        if not vulns:
            continue
        eco, name, version = key
        for dep in queries[key]:
            advisories = [osv.advisory(records[v], dep, version) for v in vulns if v in records]
            if not advisories:
                continue
            occurrences = [_locate(texts, o) for o in found.occurrences.get(dep.key, [dep])]
            declared = _declared(texts, dep)
            if declared is not None:
                occurrences.insert(0, declared)  # point at the line the developer actually controls
            by_package[(eco, name)].append(osv.VersionHit(dep, version, osv.merge_aliases(advisories, eco),
                                                          occurrences))
            cwe_by_package[(eco, name)] += osv.cwes(records[v] for v in vulns if v in records)
    findings = [osv.package_finding(hits, cwe_by_package[k]) for k, hits in by_package.items()]
    stats["vulnerable_packages"] = len(findings)
    return findings


def _registry_checks(direct: list[Dependency], found: Collected, texts: dict[str, str], registry: RegistryClient,
                     stats: dict[str, int], result: CheckResult) -> list[Finding]:
    to_check: list[Dependency] = []
    for d in direct:
        if d.registry:
            continue  # private registry/scope: we can't verify it, and must not leak its name to the public one
        if d.name in suspicious.popular(d.ecosystem):
            continue  # exists and is reputable: no request needed
        to_check.append(d)
    metas: dict[tuple[str, str], PackageMeta] = {}
    if to_check:
        metas = registry.meta([(d.ecosystem, d.name) for d in to_check])
    stats["registry_checked"] = len(to_check)
    errors = [m for m in metas.values() if m.error]
    if errors:
        result.warnings.append(f"registry lookup failed for {len(errors)} package(s), e.g. {errors[0].name}: "
                               f"{errors[0].error}")
    findings: list[Finding] = []
    for d in direct:
        meta = metas.get((d.ecosystem, d.name))
        if meta is not None and meta.error:
            meta = None
        where = _declared(texts, d) or _locate(texts, d)  # point at the line the developer controls
        findings += suspicious.judge(where, meta, extra_index=d.project in found.extra_index_projects)
    return findings

