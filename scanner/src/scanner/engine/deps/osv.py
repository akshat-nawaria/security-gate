"""Turn OSV advisories into actionable findings. Pure: the caller fetched the JSON (scanner.intel.osv_client).

OSV record shape (https://ossf.github.io/osv-schema/): id, aliases, summary, severity[{type, score}],
affected[{package{ecosystem,name}, ranges[{type, events[{introduced|fixed|last_affected|limit}]}], versions[]}],
database_specific{severity (GitHub label), cwe_ids}.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from pydantic import JsonValue

from scanner.engine.deps import npm_semver, pyversions
from scanner.engine.deps.cvss import base_score, severity_of
from scanner.shared.deps import Advisory, Dependency
from scanner.shared.findings import (
    SEVERITIES,
    Confidence,
    Finding,
    Location,
    Severity,
    fingerprint,
    severity_rank,
    shift_severity,
)

OWASP_DEPS = ["A06:2021-Vulnerable and Outdated Components"]
GITHUB_LABELS: dict[str, Severity] = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium",
                                      "LOW": "low"}


# ---------------------------------------------------------------- versions per ecosystem


def cmp(eco: str, a: str, b: str) -> int | None:
    if a == "0":
        return -1 if b != "0" else 0
    if b == "0":
        return 1
    return npm_semver.compare(a, b) if eco == "npm" else pyversions.compare(a, b)


def satisfies(eco: str, version: str, spec: str) -> bool | None:
    return npm_semver.satisfies(version, spec) if eco == "npm" else pyversions.satisfies(version, spec)


def lowest_allowed(eco: str, spec: str) -> str | None:
    return npm_semver.lowest_allowed(spec) if eco == "npm" else pyversions.lowest_allowed(spec)


def _same_package(affected: Mapping[str, Any], dep: Dependency) -> bool:
    pkg = affected.get("package") or {}
    if str(pkg.get("ecosystem", "")).split(":")[0] != dep.ecosystem:
        return False
    name = str(pkg.get("name", ""))
    return (pyversions.normalize_name(name) if dep.ecosystem == "PyPI" else name.lower()) == dep.name


def fixed_version(affected: Iterable[Mapping[str, Any]], eco: str, version: str) -> tuple[bool, str | None]:
    """(our version is inside an affected range?, smallest fix above it). Walks introduced/fixed/last_affected."""
    inside, fixes = False, []
    for aff in affected:
        for rng in aff.get("ranges", []) or []:
            if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue  # GIT ranges are commit hashes
            start: str | None = None
            for ev in rng.get("events", []) or []:
                if "introduced" in ev:
                    start = str(ev["introduced"])
                elif start is not None and ("fixed" in ev or "last_affected" in ev):
                    end = str(ev.get("fixed") or ev.get("last_affected"))
                    lo, hi = cmp(eco, start, version), cmp(eco, version, end)
                    in_range = lo is not None and lo <= 0 and hi is not None and (hi < 0 or ("last_affected" in ev
                                                                                           and hi == 0))
                    if in_range:
                        inside = True
                        if "fixed" in ev:
                            fixes.append(end)
                    start = None
            if start is not None and (c := cmp(eco, start, version)) is not None and c <= 0:
                inside = True  # introduced, never fixed
        if version in (aff.get("versions") or []):
            inside = True
    if not fixes:
        return inside, None
    best = fixes[0]
    for f in fixes[1:]:
        if (c := cmp(eco, f, best)) is not None and c < 0:
            best = f
    return inside, best


def _severity(vuln: Mapping[str, Any], affected: list[Mapping[str, Any]]) -> tuple[Severity, str, str | None,
                                                                                    float | None]:
    """(severity, scored_by, cvss vector, cvss score). GitHub's reviewed label first, then CVSS 3.x."""
    vector = next((str(s.get("score")) for s in vuln.get("severity", []) or [] if s.get("type") == "CVSS_V3"), None)
    score = base_score(vector) if vector else None
    label = str((vuln.get("database_specific") or {}).get("severity", "")).upper()
    if label in GITHUB_LABELS:
        return GITHUB_LABELS[label], "github", vector, score
    if score is not None:
        return severity_of(score), "cvss3", vector, score
    for aff in affected:
        for key in ("ecosystem_specific", "database_specific"):
            lab = str((aff.get(key) or {}).get("severity", "")).upper()
            if lab in GITHUB_LABELS:
                return GITHUB_LABELS[lab], "github", vector, score
    return "medium", "unscored", vector, score


def advisory(vuln: Mapping[str, Any], dep: Dependency, version: str) -> Advisory:
    affected = [a for a in vuln.get("affected", []) or [] if _same_package(a, dep)]
    _inside, fix = fixed_version(affected, dep.ecosystem, version)
    sev, scored_by, vector, score = _severity(vuln, affected)
    vid = str(vuln.get("id", "?"))
    if vid.startswith("MAL-"):  # OpenSSF malicious-packages report: the version IS malware
        sev, scored_by = "critical", "malware"
    return Advisory(
        id=vid, aliases=sorted({str(a) for a in vuln.get("aliases", []) or []} - {vid}),
        summary=str(vuln.get("summary") or vuln.get("details", ""))[:200].strip(), severity=sev, scored_by=scored_by,
        cvss_vector=vector, cvss_score=score, fixed=fix, url=f"https://osv.dev/vulnerability/{vid}",
    )


def merge_aliases(advisories: list[Advisory], eco: str) -> list[Advisory]:
    """GHSA-x and PYSEC-y describing the same CVE become one entry (worst severity, highest fix)."""
    groups: list[list[Advisory]] = []
    for adv in advisories:
        ids = {adv.id, *adv.aliases}
        hits = [g for g in groups if any(ids & {a.id, *a.aliases} for a in g)]
        merged = [adv] + [a for g in hits for a in g]
        groups = [g for g in groups if g not in hits] + [merged]
    out: list[Advisory] = []
    for g in groups:
        g.sort(key=lambda a: (not a.id.startswith("GHSA-"), a.scored_by == "unscored", a.id))
        head = g[0]
        fixes = [a.fixed for a in g if a.fixed]
        fix = fixes[0] if fixes else None
        for f in fixes[1:]:
            if (c := cmp(eco, f, fix or f)) is not None and c > 0:
                fix = f
        out.append(head.model_copy(update={
            "aliases": sorted({x for a in g for x in (a.id, *a.aliases)} - {head.id}),
            "severity": max((a.severity for a in g), key=severity_rank),
            "fixed": fix,
        }))
    return sorted(out, key=lambda a: (-severity_rank(a.severity), a.id))


# ---------------------------------------------------------------- findings


@dataclass
class VersionHit:
    """One vulnerable version of a package, as found in the snapshot."""

    dep: Dependency                 # de-duplicated entry (direct/dev already merged)
    version: str                    # version checked: the locked one, or the lowest a range allows
    advisories: list[Advisory]      # merged (aliases folded)
    occurrences: list[Dependency] = field(default_factory=list)


def _version_severity(hit: VersionHit) -> tuple[Severity, str | None, list[str]]:
    """(severity, upgrade target, notes) for one version, before the dev-only adjustment."""
    eco, dep = hit.dep.ecosystem, hit.dep
    sev: Severity = max((a.severity for a in hit.advisories), key=severity_rank)
    fixable = [a for a in hit.advisories if a.fixed]
    target: str | None = None
    for a in fixable:
        if target is None or ((c := cmp(eco, a.fixed or "", target)) is not None and c > 0):
            target = a.fixed
    notes: list[str] = []
    if dep.version is None and dep.spec is not None:
        inside = bool(fixable) and len(fixable) == len(hit.advisories) and all(
            satisfies(eco, a.fixed or "", dep.spec) for a in fixable)
        if inside:
            sev = "low"
            notes.append(f"No lockfile: the range {dep.spec!r} also allows fixed versions, so a fresh install is "
                         f"probably safe, but nothing stops an old cache from installing {hit.version}. Commit a "
                         "lockfile.")
        else:
            notes.append(f"No lockfile: the oldest version the range {dep.spec!r} allows ({hit.version}) is "
                         "affected and the fix is outside the range, so every allowed version may be affected.")
    return sev, target, notes


def package_finding(hits: list[VersionHit], cwe: list[str] | None = None) -> Finding:
    """ONE finding per package, covering every vulnerable version of it in the snapshot (monorepos often have
    several): worst severity, and one upgrade target that fixes as much as possible everywhere."""
    first = hits[0].dep
    eco, name = first.ecosystem, first.name
    hits = sorted(hits, key=lambda h: (not h.dep.direct, h.version))
    severities, notes, targets = [], [], []
    for h in hits:
        sev_v, target_v, notes_v = _version_severity(h)
        severities.append(sev_v)
        notes += notes_v
        if target_v:
            targets.append(target_v)
    sev: Severity = max(severities, key=severity_rank)
    target: str | None = None
    for t in targets:
        if target is None or ((c := cmp(eco, t, target)) is not None and c > 0):
            target = t
    unique: dict[str, Advisory] = {}
    for h in hits:
        for a in h.advisories:
            unique.setdefault(a.id, a)
    advisories = sorted(unique.values(), key=lambda a: (-severity_rank(a.severity), a.id))
    direct = any(h.dep.direct for h in hits)
    dev = all(h.dep.dev for h in hits)
    malicious = any(a.id.startswith("MAL-") for a in advisories)
    tags: list[str] = ["malicious"] if malicious else []
    conf: Confidence = "medium" if all(h.dep.version is None for h in hits) else "high"
    if any(h.dep.version is None and h.dep.spec for h in hits):
        tags.append("unpinned")
    if dev and not malicious:
        sev = shift_severity(sev, -1, floor="low")
        tags.append("dev-only")
        notes.append("Only used in development/test tooling, so it is not shipped with the app.")
    if not direct:
        tags.append("transitive")
    n = len(advisories)
    versions = [h.version for h in hits]
    shown_versions = ", ".join(versions[:3]) + (f" +{len(versions) - 3} more" if len(versions) > 3 else "")
    title = (f"{name} {shown_versions}" if len(versions) == 1 else f"{name} ({len(versions)} versions: "
             f"{shown_versions})") + f": {n} known vulnerabilit{'y' if n == 1 else 'ies'}"
    if malicious:
        title = f"Known MALICIOUS package version: {name} {shown_versions}"
    evidence = ", ".join(f"{a.id} ({a.severity})" for a in advisories[:3]) + (f" +{n - 3} more" if n > 3 else "")
    fixable = sum(1 for a in advisories if a.fixed)
    if target:
        fix = f"Upgrade {name} to {target} or later (fixes {fixable} of {n})."
        if fixable < n:
            fix += f" {n - fixable} ha{'s' if n - fixable == 1 else 've'} no fixed release yet."
    else:
        fix = "No fixed version is published yet: consider replacing the package or mitigating the issue."
    if malicious:
        fix = f"Remove {name} {shown_versions} now, rotate any secrets on machines that installed it. " + fix
    if not direct:
        fix += (" It is pulled in by another package: upgrade that parent, or force the version (npm `overrides`, "
                "yarn `resolutions`, pnpm `overrides`, pip constraints).")
    occurrences = [o for h in hits for o in (h.occurrences or [h.dep])]
    main = next((o for o in occurrences if o.direct and o.line), occurrences[0])
    others = [Location(path=o.path, line=o.line) for o in occurrences if o is not main][:20]
    summary = advisories[0].summary or "Known vulnerability"
    explanation = summary + ("" if summary.endswith(".") else ".")
    if notes:
        explanation += " " + " ".join(dict.fromkeys(notes))
    details: dict[str, JsonValue] = {
        "ecosystem": eco, "package": name, "versions": list[JsonValue](versions), "direct": direct, "dev": dev,
        "fix_version": target,
        "advisories": [{"id": a.id, "aliases": list[JsonValue](a.aliases), "severity": a.severity,
                        "fixed": a.fixed, "cvss": a.cvss_score, "cvss_vector": a.cvss_vector, "url": a.url}
                       for a in advisories],
    }
    return Finding(
        check="deps", rule_id="deps.vulnerable_package", title=title, severity=sev, confidence=conf,
        location=Location(path=main.path, line=main.line), evidence=evidence,
        fingerprint=fingerprint("deps.vulnerable_package", eco, name),
        cwe=sorted(set(cwe or []))[:5], owasp=OWASP_DEPS, tags=tags, explanation=explanation, fix=fix,
        also_in=others, occurrences=max(1, len(occurrences)), details=details,
    )


def worst(severities: Iterable[str]) -> str:
    return max(severities, key=severity_rank, default=SEVERITIES[0])


def cwes(vulns: Iterable[Mapping[str, Any]]) -> list[str]:
    out: set[str] = set()
    for v in vulns:
        for c in (v.get("database_specific") or {}).get("cwe_ids", []) or []:
            out.add(str(c))
    return sorted(out)
