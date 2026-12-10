"""ScanReport -> SARIF 2.1.0, the format GitHub code scanning (and most security tools) read.

Mapping:
- one SARIF rule per rule_id, with GitHub's `security-severity` (the highest CVSS seen for that rule) so the code
  scanning tab sorts and labels it;
- one result per finding, at its location (plus `relatedLocations` for "also in");
- level: critical / high -> error, medium -> warning, low / info -> note;
- `partialFingerprints` carries our own fingerprint, so GitHub tracks a finding across line moves.

Evidence is already masked by the engine. Nothing new is added here.
"""

from __future__ import annotations

from typing import Any

from scanner import PRODUCT_NAME, __version__
from scanner.shared.findings import Finding, Location, ScanReport

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# Without a CVSS score, GitHub still needs a number to sort by: the middle of each severity band.
_SEVERITY_SCORE = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5, "info": 0.0}


def _uri(path: str) -> str:
    """A relative URI: forward slashes, and the few characters a URI can't hold escaped."""
    out = path.replace("\\", "/").lstrip("/")
    for ch, esc in (("%", "%25"), (" ", "%20"), ("#", "%23"), ("?", "%3F")):
        out = out.replace(ch, esc)
    return out


def _location(loc: Location) -> dict[str, Any]:
    physical: dict[str, Any] = {"artifactLocation": {"uri": _uri(loc.path), "uriBaseId": "%SRCROOT%"}}
    if loc.line and loc.line > 0:
        physical["region"] = {"startLine": loc.line}
    return {"physicalLocation": physical}


def _message(f: Finding) -> str:
    parts = [f.title]
    if f.evidence:
        parts.append(f"Evidence: {f.evidence}")
    if f.fix:
        parts.append(f"Fix: {f.fix}")
    return "\n\n".join(parts)


def to_sarif(report: ScanReport) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in report.findings:
        score = f.cvss_score if f.cvss_score is not None else _SEVERITY_SCORE[f.severity]
        rule = rules.get(f.rule_id)
        if rule is None:
            tags = ["security", *f.cwe, *f.owasp]
            rule = {
                "id": f.rule_id,
                "name": f.rule_id.replace(".", "_"),
                "shortDescription": {"text": f.title.split(": ", 1)[0][:200]},
                "fullDescription": {"text": (f.explanation or f.title)[:1000]},
                "help": {"text": f.fix or f.explanation or f.title},
                "defaultConfiguration": {"level": LEVEL[f.severity]},
                "properties": {"tags": tags, "security-severity": f"{score:.1f}"},
            }
            rules[f.rule_id] = rule
        elif score > float(rule["properties"]["security-severity"]):
            rule["properties"]["security-severity"] = f"{score:.1f}"
        result: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": LEVEL[f.severity],
            "message": {"text": _message(f)},
            "locations": [_location(f.location)],
            "partialFingerprints": {"scannerFingerprint/v1": f.fingerprint},
            "properties": {"severity": f.severity, "confidence": f.confidence, "blocking": f.blocking,
                           "needsTriage": f.needs_triage, "cvssScore": f.cvss_score, "cvssVector": f.cvss_vector,
                           "policy": f.policy},
        }
        if f.also_in:
            result["relatedLocations"] = [{"id": i + 1, **_location(loc)} for i, loc in enumerate(f.also_in)]
        results.append(result)
    ordered = list(rules.values())
    index = {r["id"]: i for i, r in enumerate(ordered)}
    for res in results:
        res["ruleIndex"] = index[res["ruleId"]]
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": PRODUCT_NAME, "version": __version__, "rules": ordered}},
            "results": results,
            "properties": {"verdict": report.verdict, "failOn": report.fail_on, "source": report.source.display},
        }],
    }
