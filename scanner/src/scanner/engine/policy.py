"""Which findings block a deploy, and the overall verdict. Pure, shared by every check.

Default policy: block on severity >= high, but never on a finding that still needs triage (e.g. a key inside test
fixtures) or one that is public by design. A requested check that could not finish makes the verdict "incomplete"
(fail closed: "PASS because the advisory database was unreachable" would be a lie).

Feature 10 adds the repo's `.security-gate.yml` (engine/policyfile.py) in front, in this order: path ignored ->
rule turned off -> severity override -> accepted risk (until its expiry date) -> the gate above, plus an optional
CVSS threshold. Every finding gets a one-line `policy` note saying why it does or doesn't block.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable
from typing import Literal, get_args

from pydantic import JsonValue

from scanner.engine.policyfile import Policy, path_matches
from scanner.shared.findings import CheckResult, Finding, Verdict, severity_rank

FailOn = Literal["critical", "high", "medium", "low", "never"]
FAIL_ON_VALUES: tuple[str, ...] = get_args(FailOn)


def is_blocking(f: Finding, fail_on: str) -> bool:
    if fail_on == "never" or f.needs_triage or "public-by-design" in f.tags:
        return False
    return severity_rank(f.severity) >= severity_rank(fail_on)


def _decide(f: Finding, fail_on: str, policy: Policy | None, today: dt.date,
            stats: dict[str, int]) -> Finding:
    upd: dict[str, object] = {}
    if policy is not None:
        ignored = next((p for p in policy.ignore_paths if path_matches(p, f.location.path)), None)
        if ignored is not None:
            stats["ignored"] += 1
            return f.model_copy(update={"blocking": False, "policy": f"ignored by policy (path matches '{ignored}')"})
        setting = policy.setting_for(f.rule_id)
        if setting is not None and setting.disabled:
            stats["disabled"] += 1
            return f.model_copy(update={"blocking": False, "policy": "rule turned off by policy"})
        note = ""
        if setting is not None and setting.severity is not None and setting.severity != f.severity:
            stats["overridden"] += 1
            note = f"severity set to {setting.severity} by policy (rule said {f.severity}); "
            upd["severity"] = setting.severity
            f = f.model_copy(update=upd)
        acc = next((a for a in policy.accept if a.matches(f)), None)
        if acc is not None:
            if acc.expires >= today:
                stats["accepted"] += 1
                return f.model_copy(update={"blocking": False,
                                            "policy": f"{note}accepted until {acc.expires.isoformat()}: {acc.reason}"})
            stats["expired"] += 1
            note += f"acceptance expired on {acc.expires.isoformat()} ({acc.reason}); "
        upd = {}
    else:
        note = ""
    cvss_limit = policy.fail_on_cvss if policy is not None else None
    if f.needs_triage:
        return f.model_copy(update={"blocking": False, "policy": note + "needs triage: never blocks on its own"})
    if "public-by-design" in f.tags:
        return f.model_copy(update={"blocking": False, "policy": note + "public by design"})
    if fail_on != "never" and severity_rank(f.severity) >= severity_rank(fail_on):
        return f.model_copy(update={"blocking": True, "policy": note + f"blocks: {f.severity} >= fail-on {fail_on}"})
    if cvss_limit is not None and f.cvss_score is not None and f.cvss_score >= cvss_limit:
        return f.model_copy(update={"blocking": True,
                                    "policy": note + f"blocks: CVSS {f.cvss_score} >= fail_on_cvss {cvss_limit}"})
    why = "fail-on never" if fail_on == "never" else f"below fail-on {fail_on}"
    return f.model_copy(update={"blocking": False, "policy": note + why})


def apply_policy(
    findings: Iterable[Finding], checks: Iterable[CheckResult], fail_on: str, policy: Policy | None = None,
    today: dt.date | None = None,
) -> tuple[list[Finding], Verdict]:
    out, verdict, _ = apply_policy_with_stats(findings, checks, fail_on, policy, today)
    return out, verdict


def apply_policy_with_stats(
    findings: Iterable[Finding], checks: Iterable[CheckResult], fail_on: str, policy: Policy | None = None,
    today: dt.date | None = None,
) -> tuple[list[Finding], Verdict, dict[str, JsonValue]]:
    if fail_on not in FAIL_ON_VALUES:
        raise ValueError(f"fail_on must be one of {', '.join(FAIL_ON_VALUES)}")
    stats: dict[str, int] = {"ignored": 0, "disabled": 0, "overridden": 0, "accepted": 0, "expired": 0}
    day = today or dt.date.today()
    out = [_decide(f, fail_on, policy, day, stats) for f in findings]
    out.sort(key=lambda f: (not f.blocking, -severity_rank(f.severity), f.needs_triage, f.location.path,
                            f.location.line or 0))
    verdict: Verdict
    if any(f.blocking for f in out):
        verdict = "block"
    elif any(c.status in ("incomplete", "error") for c in checks):
        verdict = "incomplete"
    else:
        verdict = "pass"
    return out, verdict, dict(stats)


EXIT_CODES: dict[Verdict, int] = {"pass": 0, "block": 1, "incomplete": 2}
