"""Feature 10: CVSS 3.1 for every finding, and the `.security-gate.yml` policy file."""

from __future__ import annotations

import datetime as dt
import json
import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

from scanner.cli.main import app
from scanner.engine.cvss.score import score_findings, vector_for
from scanner.engine.cvss.vectors import RULES
from scanner.engine.deps.cvss import base_score, severity_of
from scanner.engine.policy import apply_policy, apply_policy_with_stats
from scanner.engine.policyfile import PolicyError, load_policy
from scanner.shared.findings import Finding, Location, Severity, severity_rank

# ================================================================================================ formula
# FIRST, "CVSS v3.1 Examples" (vectors and published base scores)
FIRST_EXAMPLES = [
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),     # CVE-2014-6271 Shellshock
    ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),     # CVE-2013-1937 phpMyAdmin reflected XSS
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),     # CVE-2014-0160 Heartbleed
    ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),     # CVE-2012-1516 VMware guest-to-host
    ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),     # CVE-2012-0384 Cisco IOS
    ("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),     # CVE-2014-3566 POODLE
    ("AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N", 6.8),     # CVE-2008-1447 DNS cache poisoning
    ("AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8),     # CVE-2014-2005 Sophos disk encryption
    ("AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),     # CVE-2013-0375 MySQL stored XSS
    ("AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),     # CVE-2015-1098 Apple iWork
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", 5.8),     # CVE-2010-0467 Joomla directory traversal
    ("AV:A/AC:L/PR:N/UI:N/S:C/C:N/I:H/A:H", 9.3),     # CVE-2013-6014 Juniper proxy ARP
]


@pytest.mark.parametrize(("vector", "score"), FIRST_EXAMPLES)
def test_formula_matches_first_examples(vector: str, score: float) -> None:
    assert base_score("CVSS:3.1/" + vector) == score


# ================================================================================================ vectors
# Every rule the scanner emits (Features 4-9), with the severity the rule gives it (per level where it varies).
RULE_SEVERITY: dict[tuple[str, str], Severity] = {
    ("routes.no_auth", ""): "high", ("routes.admin_without_role", ""): "high",
    ("routes.unverified_token", ""): "critical", ("routes.webhook_unverified", ""): "high",
    ("routes.middleware_bypass", ""): "critical", ("routes.unconfirmed_guard", ""): "medium",
    ("access.idor", ""): "high", ("access.idor", "update"): "high", ("access.idor", "delete"): "high",
    ("access.idor_list", ""): "high", ("access.owner_from_request", ""): "high",
    ("injection.sql", ""): "high", ("injection.nosql", ""): "high", ("injection.command", ""): "critical",
    ("injection.code", ""): "critical", ("injection.path", ""): "high", ("injection.ssrf", ""): "high",
    ("injection.xxe", ""): "high", ("injection.redirect", ""): "medium",
    ("auth.weak_password_hash", ""): "high", ("auth.plaintext_password", ""): "high",
    ("auth.jwt_weak_secret", "weak"): "critical", ("auth.jwt_weak_secret", ""): "medium",
    ("auth.jwt_algorithm", ""): "critical", ("auth.cookie_flags", ""): "medium",
    ("auth.session_fixation", ""): "medium", ("auth.password_in_logs", ""): "high",
    ("auth.weak_random", "auth"): "high", ("auth.weak_random", ""): "medium", ("auth.no_rate_limit", ""): "low",
    ("auth.rate_limit_bypass", ""): "medium", ("auth.csrf", ""): "medium",
    ("config.cors", "credentials"): "high", ("config.cors", ""): "low", ("config.security_headers", ""): "low",
    ("config.debug_mode", ""): "medium", ("config.error_details", ""): "medium", ("config.dockerfile", "root"): "medium",
    ("config.dockerfile", "secret"): "high", ("config.dockerfile", ""): "low", ("config.exposed_files", ""): "high",
    ("config.directory_listing", ""): "medium", ("config.source_maps", ""): "low",
    ("db.rls_disabled", "personal"): "critical", ("db.rls_disabled", ""): "high",
    ("db.policy_open", "write"): "critical", ("db.policy_open", "read"): "high", ("db.policy_open", "insert"): "medium",
    ("db.firebase_open", "write"): "critical", ("db.firebase_open", "read"): "high",
    ("ai.output_exec", ""): "critical", ("ai.browser_key", ""): "high", ("ai.secret_in_prompt", ""): "high",
    ("ai.untrusted_tools", ""): "high", ("ai.tool_limit_in_prompt", "money"): "high",
    ("ai.tool_limit_in_prompt", ""): "medium", ("ai.output_html", ""): "high", ("ai.open_endpoint", ""): "medium",
    ("ai.prompt_injection", ""): "medium", ("ai.rules_backdoor", "hidden"): "high",
    ("ai.rules_backdoor", "comment"): "medium",
}


def test_every_rule_has_a_vector_and_only_known_rules_do() -> None:
    assert {r for r, _ in RULE_SEVERITY} == set(RULES)
    for (rule, level) in RULE_SEVERITY:
        assert level in RULES[rule] or "" in RULES[rule], (rule, level)


@pytest.mark.parametrize("pr", ["N", "L", "H"])
def test_cvss_band_within_one_level_of_rule_severity(pr: str) -> None:
    bad = []
    for (rule, level), sev in RULE_SEVERITY.items():
        vec = (RULES[rule].get(level) or RULES[rule][""]).replace("PR:?", f"PR:{pr}")
        if pr != "N" and "PR:?" not in (RULES[rule].get(level) or RULES[rule][""]):
            continue
        if rule.startswith("access.") and pr == "N":
            continue                                       # IDOR is about logged-in users
        score = base_score("CVSS:3.1/" + vec)
        assert score is not None, vec
        if abs(severity_rank(severity_of(score)) - severity_rank(sev)) > 1:
            bad.append((rule, level, pr, score, sev))
    assert not bad, bad


def _f(rule: str, severity: Severity = "high", path: str = "app.py", **details: object) -> Finding:
    return Finding(check=rule.split(".")[0], rule_id=rule, title=rule, severity=severity, confidence="high",
                   location=Location(path=path, line=1), fingerprint=f"fp-{rule}-{path}",
                   details=details)  # type: ignore[arg-type]


def test_route_context_sets_privileges() -> None:
    auth = {"r-open": "none", "r-login": "login", "r-admin": "role"}
    scores = {rid: score_findings([_f("injection.sql", route_id=rid)], auth)[0].cvss_score for rid in auth}
    assert scores == {"r-open": 9.8, "r-login": 8.8, "r-admin": 7.2}
    (idor,) = score_findings([_f("access.idor", route_id="r-login", op="delete")], auth)
    assert idor.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N" and idor.cvss_score == 8.1


def test_levels_secrets_and_deps() -> None:
    weak = score_findings([_f("auth.jwt_weak_secret", "critical", level="weak")])[0]
    strong = score_findings([_f("auth.jwt_weak_secret", "medium", level="strong")])[0]
    assert (weak.cvss_score, strong.cvss_score) == (9.1, 7.4)
    sec = score_findings([_f("secrets.stripe.secret_key", "critical")])[0]
    assert sec.cvss_score == 9.1
    adv = [{"id": "A", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
           {"id": "B", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, {"id": "C"}]
    dep = score_findings([_f("deps.vulnerable_package", "high", advisories=adv)])[0]
    assert dep.cvss_score == 9.8
    no_vec = score_findings([_f("deps.vulnerable_package", "medium", advisories=[{"id": "X"}])])[0]
    assert no_vec.cvss_vector is not None and no_vec.cvss_score == 5.0
    assert vector_for(_f("unknown.rule")) is None


# ================================================================================================ policy file
GOOD = """
version: 1
fail_on: medium
fail_on_cvss: 9.0
rules:
  config.security_headers: { disabled: true }
  injection.redirect: { severity: high }
  auth.*: { severity: low }
ignore_paths:
  - "scripts/**"
accept:
  - rule: config.dockerfile
    path: Dockerfile
    reason: "Runs in gVisor with no network (SEC-142)"
    expires: 2027-03-31
  - fingerprint: fp-injection.sql-old.py
    reason: "Old endpoint, removed next release"
    expires: 2026-11-30
"""


def test_good_policy_loads() -> None:
    p = load_policy(textwrap.dedent(GOOD))
    assert p.fail_on == "medium" and p.fail_on_cvss == 9.0 and len(p.accept) == 2
    assert p.setting_for("auth.cookie_flags").severity == "low"           # type: ignore[union-attr]
    assert p.setting_for("injection.redirect").severity == "high"         # type: ignore[union-attr]
    assert p.setting_for("injection.sql") is None


@pytest.mark.parametrize(("text", "problem"), [
    ("version: 1\nfial_on: high\n", "fial_on: unknown key"),
    ("version: 1\nrules:\n  config.cors: { diabled: true }\n", "diabled: unknown key"),
    ("version: 1\nrules:\n  cofnig.cors: { disabled: true }\n", "unknown rule id"),
    ("version: 1\nfail_on: urgent\n", "fail_on"),
    ("fail_on: high\n", "version"),
    ("version: 2\n", "version"),
    ("version: 1\naccept:\n  - rule: config.cors\n    reason: ok\n    expires: 2027-01-01\n", "reason must say why"),
    ("version: 1\naccept:\n  - rule: config.cors\n    expires: 2027-01-01\n", "reason"),
    ("version: 1\naccept:\n  - rule: config.cors\n    reason: long enough reason\n    expires: someday\n", "expires"),
    ("version: 1\naccept:\n  - reason: long enough reason\n    expires: 2027-01-01\n", "needs a fingerprint"),
    ("version: 1\nignore_paths: ['/etc/**']\n", "relative glob"),
    ("version: 1\nfail_on_cvss: 11\n", "fail_on_cvss"),
    ("- just\n- a list\n", "expected a mapping"),
    ("version: 1\nrules: [\n", "not valid YAML"),
])
def test_bad_policies_fail_closed(text: str, problem: str) -> None:
    with pytest.raises(PolicyError) as e:
        load_policy(text)
    assert problem in str(e.value), str(e.value)


def test_decision_order_and_notes() -> None:
    p = load_policy(textwrap.dedent(GOOD))
    today = dt.date(2026, 12, 10)
    findings = score_findings([
        _f("injection.sql", "high", "scripts/seed.py"),                   # ignored path
        _f("config.security_headers", "low", "server.js"),                # rule off
        _f("injection.redirect", "medium", "app.py", route_id="r"),       # re-rated to high -> blocks
        _f("config.dockerfile", "medium", "Dockerfile", level="root"),    # accepted until 2027-03-31
        _f("injection.sql", "high", "old.py"),                            # acceptance expired -> blocks
        _f("auth.cookie_flags", "medium", "lib/auth.js"),                 # re-rated low -> below medium
        _f("routes.unverified_token", "low", "mw.ts"),                    # low, but CVSS 9.1 >= 9.0 -> blocks
    ], {"r": "none"})
    out, verdict, stats = apply_policy_with_stats(findings, [], "medium", p, today)
    notes = {(f.rule_id, f.location.path): (f.blocking, f.policy) for f in out}
    assert notes[("injection.sql", "scripts/seed.py")] == (False, "ignored by policy (path matches 'scripts/**')")
    assert notes[("config.security_headers", "server.js")] == (False, "rule turned off by policy")
    assert notes[("injection.redirect", "app.py")][0] is True
    assert notes[("injection.redirect", "app.py")][1].startswith("severity set to high by policy (rule said medium)")
    assert notes[("config.dockerfile", "Dockerfile")] == (False, "accepted until 2027-03-31: Runs in gVisor with no "
                                                                 "network (SEC-142)")
    assert notes[("injection.sql", "old.py")][0] is True
    assert "acceptance expired on 2026-11-30" in notes[("injection.sql", "old.py")][1]
    assert notes[("auth.cookie_flags", "lib/auth.js")] == (False, "severity set to low by policy (rule said medium); "
                                                                   "below fail-on medium")
    assert notes[("routes.unverified_token", "mw.ts")] == (True, "blocks: CVSS 9.1 >= fail_on_cvss 9.0")
    assert verdict == "block"
    assert stats == {"ignored": 1, "disabled": 1, "overridden": 2, "accepted": 1, "expired": 1}


def test_acceptance_valid_on_its_expiry_day() -> None:
    p = load_policy("version: 1\naccept:\n  - rule: config.cors\n    reason: partner widget needs it\n"
                    "    expires: 2026-12-10\n")
    f = [_f("config.cors", "high", "server.js")]
    assert apply_policy(f, [], "high", p, dt.date(2026, 12, 10))[1] == "pass"
    assert apply_policy(f, [], "high", p, dt.date(2026, 12, 11))[1] == "block"


def test_no_policy_keeps_the_old_gate() -> None:
    out, verdict = apply_policy([_f("injection.sql"), _f("config.cors", "low")], [], "high")
    assert verdict == "block" and [f.policy for f in out] == ["blocks: high >= fail-on high", "below fail-on high"]


# ================================================================================================ CLI end to end
APP = """
const express = require('express');
const cors = require('cors');
const app = express();
app.use(cors({ origin: true, credentials: true }));
app.get('/search', (req, res) => res.json({ ok: true }));
app.listen(3000);
"""


def _repo(tmp: Path, policy: str | None) -> Path:
    root = tmp / "repo"
    root.mkdir(exist_ok=True)
    (root / "server.js").write_text(APP, encoding="utf-8")
    if policy is not None:
        (root / ".security-gate.yml").write_text(textwrap.dedent(policy), encoding="utf-8")
    return root


def _scan(root: Path, *extra: str) -> tuple[int, dict]:  # type: ignore[type-arg]
    r = CliRunner().invoke(app, ["scan", str(root), "--checks", "config", "--json", "--no-cache", *extra])
    return r.exit_code, (json.loads(r.output) if r.output.strip().startswith("{") else {"raw": r.output})


def test_cli_policy_file_used_and_cvss_on_every_finding(tmp_path: Path) -> None:
    root = _repo(tmp_path, "version: 1\nfail_on: critical\n")
    code, rep = _scan(root)
    assert code == 0 and rep["policy"]["path"] == ".security-gate.yml"
    assert rep["policy"]["fail_on"] == "critical" and rep["policy"]["fail_on_source"] == ".security-gate.yml"
    assert all(f["cvss_score"] is not None and f["cvss_vector"].startswith("CVSS:3.1/") for f in rep["findings"])
    assert all(f["policy"] for f in rep["findings"])


def test_cli_fail_on_flag_wins_over_the_file(tmp_path: Path) -> None:
    root = _repo(tmp_path, "version: 1\nfail_on: critical\n")
    code, rep = _scan(root, "--fail-on", "high")
    assert code == 1 and rep["fail_on"] == "high" and rep["policy"]["fail_on_source"] == "command line"


def test_cli_bad_policy_stops_the_scan(tmp_path: Path) -> None:
    root = _repo(tmp_path, "version: 1\nfail_onn: high\n")
    r = CliRunner().invoke(app, ["scan", str(root), "--checks", "config", "--no-cache"])
    assert r.exit_code == 2 and "fail_onn: unknown key" in r.output
    ok = CliRunner().invoke(app, ["scan", str(root), "--checks", "config", "--no-cache", "--no-policy"])
    assert ok.exit_code == 1


def test_cli_text_shows_policy_line_and_accepted_tag(tmp_path: Path) -> None:
    root = _repo(tmp_path, """
    version: 1
    accept:
      - rule: config.cors
        reason: "partner widget on another domain"
        expires: 2099-01-01
    """)
    r = CliRunner().invoke(app, ["scan", str(root), "--checks", "config", "--no-cache"])
    assert "Policy   .security-gate.yml: fail-on high (from default) | 1 accepted" in r.output
    assert "[accepted until 2099-01-01: partner widget on another domain]" in r.output
    assert "CVSS" in r.output and r.exit_code == 0
