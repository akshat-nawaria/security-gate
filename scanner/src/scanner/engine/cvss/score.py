"""Feature 10: give every finding a CVSS 3.1 vector and a base score computed from it.

The formula is Feature 3's (`engine/deps/cvss.py`, tested against FIRST's examples); this module only picks the
vector: per rule and level (`engine/cvss/vectors.py`), with `PR` from the route's protection when the finding is
about a route; dependencies use their advisory's vector; secrets and supply-chain findings use a vector for their
severity class.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from scanner.engine.cvss.vectors import DEPS_BY_SEVERITY, PR_OF_AUTH, RULES, SECRETS_BY_SEVERITY
from scanner.engine.deps.cvss import base_score
from scanner.shared.findings import Finding

PREFIX = "CVSS:3.1/"


def _level(f: Finding) -> str:
    d = f.details
    for key in ("level", "op"):
        v = d.get(key)
        if isinstance(v, str) and v:
            return v
    return ""


def vector_for(f: Finding, route_auth: Mapping[str, str] | None = None) -> str | None:
    """The CVSS 3.1 vector for a finding (with the `CVSS:3.1/` prefix), or None for a rule we don't know."""
    rule = f.rule_id
    if rule.startswith("secrets."):
        return PREFIX + SECRETS_BY_SEVERITY[f.severity]
    if rule == "deps.vulnerable_package":
        best = _advisory_vector(f)
        return best or PREFIX + DEPS_BY_SEVERITY[f.severity]
    if rule.startswith("deps."):
        return PREFIX + DEPS_BY_SEVERITY[f.severity]
    table = RULES.get(rule)
    if table is None:
        return None
    vec = table.get(_level(f)) or table[""]
    if "PR:?" in vec:
        rid = f.details.get("route_id")
        auth = (route_auth or {}).get(rid, "") if isinstance(rid, str) else ""
        default = "L" if rule.startswith("access.") else "N"
        vec = vec.replace("PR:?", "PR:" + PR_OF_AUTH.get(auth, default))
    return PREFIX + vec


def _advisory_vector(f: Finding) -> str | None:
    advisories = f.details.get("advisories")
    best: tuple[float, str] | None = None
    if isinstance(advisories, list):
        for a in advisories:
            if isinstance(a, dict):
                v = a.get("cvss_vector")
                if isinstance(v, str) and v.startswith("CVSS:3"):
                    s = base_score(v)
                    if s is not None and (best is None or s > best[0]):
                        best = (s, v)
    return best[1] if best else None


def score_findings(findings: Iterable[Finding], route_auth: Mapping[str, str] | None = None) -> list[Finding]:
    """Copies of the findings with `cvss_vector` / `cvss_score` filled in (computed, never typed)."""
    out = []
    for f in findings:
        vec = vector_for(f, route_auth)
        score = base_score(vec) if vec else None
        out.append(f.model_copy(update={"cvss_vector": vec, "cvss_score": score}))
    return out
