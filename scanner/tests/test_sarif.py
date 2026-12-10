"""SARIF 2.1.0 output (Feature 11): the structure GitHub code scanning requires."""

from __future__ import annotations

from scanner.report.sarif import LEVEL, to_sarif
from scanner.shared.findings import Finding, Location, ScanReport
from scanner.shared.models import SourceRef


def finding(rule: str, sev: str, path: str, line: int | None, score: float | None, fp: str, **kw: object) -> Finding:
    return Finding(check="routes", rule_id=rule, title=f"{rule}: something", severity=sev, confidence="high",  # type: ignore[arg-type]
                   location=Location(path=path, line=line), evidence="key ****abcd", fingerprint=fp,
                   cwe=["CWE-89"], owasp=["A03:2021"], cvss_score=score, fix="Do the safe thing.", **kw)  # type: ignore[arg-type]


def report(findings: list[Finding]) -> ScanReport:
    return ScanReport(version="0", source=SourceRef(kind="local", display="app"), snapshot_id="s",
                      started_at="2026-12-10T00:00:00+00:00", seconds=0.1, findings=findings, verdict="block")


def test_structure_levels_and_rule_index() -> None:
    fs = [finding("injection.sql", "high", "src/a b.js", 10, 9.8, "f1", blocking=True),
          finding("injection.sql", "high", "src\\c.js", 3, 7.2, "f2"),
          finding("config.cors", "medium", "server.js", None, None, "f3",
                  also_in=[Location(path="x.js", line=2)])]
    out = to_sarif(report(fs))
    assert out["version"] == "2.1.0" and out["$schema"].endswith("sarif-2.1.0.json")
    run = out["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["injection.sql", "config.cors"]
    assert rules[0]["properties"]["security-severity"] == "9.8"          # highest score seen for the rule
    assert rules[1]["properties"]["security-severity"] == "5.5"          # no CVSS: middle of the band
    res = run["results"]
    assert [r["ruleIndex"] for r in res] == [0, 0, 1]
    assert [r["level"] for r in res] == ["error", "error", "warning"]
    loc0 = res[0]["locations"][0]["physicalLocation"]
    assert loc0["artifactLocation"]["uri"] == "src/a%20b.js" and loc0["region"] == {"startLine": 10}
    assert res[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/c.js"
    assert "region" not in res[2]["locations"][0]["physicalLocation"]                    # no line: no region
    assert res[2]["relatedLocations"][0]["id"] == 1
    assert res[0]["partialFingerprints"] == {"scannerFingerprint/v1": "f1"}
    assert res[0]["properties"]["blocking"] is True
    assert "****abcd" in res[0]["message"]["text"]                                      # masked evidence only


def test_every_severity_has_a_level_and_empty_report() -> None:
    assert set(LEVEL) == {"critical", "high", "medium", "low", "info"}
    out = to_sarif(report([]))
    assert out["runs"][0]["results"] == [] and out["runs"][0]["tool"]["driver"]["rules"] == []


def test_cli_sarif_flag(tmp_path) -> None:
    import json

    from typer.testing import CliRunner

    from scanner.cli.main import app
    (tmp_path / "server.js").write_text(
        "const express = require('express');\nconst app = express();\n"
        "function requireLogin(req, res, next) {\n  if (!req.session.user) return res.status(401).end();\n  next();\n}\n"
        "app.get('/api/me', requireLogin, (req, res) => res.json(req.session.user));\n"
        "app.get('/api/admin/export', (req, res) => res.json(db.all()));\napp.listen(3000);\n", encoding="utf-8")
    r = CliRunner().invoke(app, ["scan", str(tmp_path), "--checks", "routes", "--sarif"])
    out = json.loads(r.output)
    assert r.exit_code == 1 and out["version"] == "2.1.0"
    assert "routes.no_auth" in {x["ruleId"] for x in out["runs"][0]["results"]}
