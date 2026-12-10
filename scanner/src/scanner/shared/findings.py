"""Findings and reports: the shapes every check (secrets, dependencies, and later routes, injection ...) produces.

Rule of the house: a Finding never holds a raw secret. Evidence is masked when the Finding is created,
and there is simply no field a raw value could go into.
"""

from __future__ import annotations

import hashlib
from typing import Literal

from pydantic import BaseModel, Field, JsonValue

from scanner.shared.models import SourceRef

Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low"]
CheckStatus = Literal["ok", "skipped", "incomplete", "error"]
Verdict = Literal["pass", "block", "incomplete"]

SEVERITIES: tuple[Severity, ...] = ("info", "low", "medium", "high", "critical")
_RANK: dict[str, int] = {s: i for i, s in enumerate(SEVERITIES)}


def severity_rank(sev: str) -> int:
    return _RANK[sev]


def shift_severity(sev: Severity, steps: int, floor: Severity = "info") -> Severity:
    """Move a severity up (+) or down (-) by whole levels, clamped to [floor, critical]."""
    i = max(_RANK[floor], min(len(SEVERITIES) - 1, _RANK[sev] + steps))
    return SEVERITIES[i]


def fingerprint(*parts: str | None) -> str:
    """Stable id for baselines: a hash of what identifies the issue (rule, path, package, secret hash ...),
    deliberately NOT the line number, so it survives code moving around."""
    return hashlib.sha256("\x1f".join(p or "" for p in parts).encode()).hexdigest()[:20]


class Location(BaseModel):
    path: str
    line: int | None = None
    column: int | None = None


class Finding(BaseModel):
    check: str                       # "secrets" | "deps"
    rule_id: str                     # e.g. "secrets.stripe.secret_key"
    title: str
    severity: Severity               # provisional: rule + context (CVSS arrives with a later feature)
    confidence: Confidence
    location: Location
    evidence: str = ""               # always masked
    fingerprint: str                 # stable id for baselines; survives line moves
    cwe: list[str] = Field(default_factory=list)
    owasp: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    needs_triage: bool = False       # a person / the AI should look before this blocks anything
    explanation: str = ""
    fix: str = ""
    also_in: list[Location] = Field(default_factory=list)  # same issue elsewhere (capped)
    occurrences: int = 1
    details: dict[str, JsonValue] = Field(default_factory=dict)
    blocking: bool = False           # set by the policy, never by a rule
    # Feature 10: CVSS 3.1 base vector and score (computed from the vector, never typed), and why the policy did or
    # didn't let this finding block ("accepted until 2027-03-31: ...", "below fail-on high", "blocks: high >= high")
    cvss_vector: str | None = None
    cvss_score: float | None = None
    policy: str = ""


class CheckResult(BaseModel):
    name: str
    status: CheckStatus
    message: str = ""
    seconds: float = 0.0
    stats: dict[str, int] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)


class ScanReport(BaseModel):
    tool: str = "scanner"
    version: str
    source: SourceRef
    snapshot_id: str
    started_at: str
    seconds: float
    files_scanned: int = 0
    checks: list[CheckResult] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    verdict: Verdict = "pass"
    fail_on: str = "high"
    # The App Model (routes + guards) when the routes check ran, as plain JSON (shared.appmodel.AppModel shape),
    # so later features and the AI reuse it instead of re-parsing the code.
    app_model: dict[str, JsonValue] | None = None
    # Feature 10: the policy file used (path, where fail_on came from, overrides / ignores / accepted / expired)
    policy: dict[str, JsonValue] | None = None
