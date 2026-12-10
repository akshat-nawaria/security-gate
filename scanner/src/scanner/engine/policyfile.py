"""Feature 10: the repo's own gate rules, `.security-gate.yml` (schema version 1).

  version: 1
  fail_on: high                      # critical | high | medium | low | never
  fail_on_cvss: 9.0                  # optional: also block findings scoring >= this
  rules:
    config.security_headers: { disabled: true }
    injection.redirect: { severity: high }
  ignore_paths: ["scripts/**"]
  accept:
    - rule: config.dockerfile
      path: Dockerfile
      reason: "Runs in gVisor with no network; SEC-142"
      expires: 2027-03-31

Fail closed: unknown keys, unknown rule ids, bad dates, a missing / too-short reason are errors (PolicyError). The
file is read with `yaml.safe_load` only.
"""

from __future__ import annotations

import datetime as dt
import re
from pathlib import PurePosixPath
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from scanner.shared.findings import Finding, Severity

POLICY_FILE = ".security-gate.yml"
MAX_BYTES = 256_000
MIN_REASON = 10
RULE_ID = re.compile(r"^(?:secrets|deps|routes|access|injection|auth|config)(?:\.[\w-]+)*(?:\.\*)?$|^\*$")
KNOWN_PREFIXES = ("secrets.", "deps.", "routes.", "access.", "injection.", "auth.", "config.")


class PolicyError(ValueError):
    """The policy file can't be used: the scan stops (exit 2) rather than run with half a policy."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RuleSetting(_Strict):
    severity: Severity | None = None
    disabled: bool = False


class Acceptance(_Strict):
    reason: str
    expires: dt.date
    rule: str | None = None
    path: str | None = None
    fingerprint: str | None = None

    @field_validator("reason")
    @classmethod
    def _reason(cls, v: str) -> str:
        if len(v.strip()) < MIN_REASON:
            raise ValueError(f"the reason must say why (at least {MIN_REASON} characters)")
        return v.strip()

    @model_validator(mode="after")
    def _target(self) -> Acceptance:
        if not self.rule and not self.fingerprint:
            raise ValueError("an acceptance needs a fingerprint, or a rule (and optionally a path)")
        if self.rule and not RULE_ID.match(self.rule):
            raise ValueError(f"unknown rule id {self.rule!r}")
        return self

    def matches(self, f: Finding) -> bool:
        if self.fingerprint and self.fingerprint != f.fingerprint:
            return False
        if self.rule and not rule_matches(self.rule, f.rule_id):
            return False
        return not (self.path and not path_matches(self.path, f.location.path))


class Policy(_Strict):
    version: Literal[1]
    fail_on: Literal["critical", "high", "medium", "low", "never"] | None = None
    fail_on_cvss: float | None = Field(default=None, ge=0.0, le=10.0)
    rules: dict[str, RuleSetting] = Field(default_factory=dict)
    ignore_paths: list[str] = Field(default_factory=list)
    accept: list[Acceptance] = Field(default_factory=list)

    @field_validator("rules")
    @classmethod
    def _rule_ids(cls, v: dict[str, RuleSetting]) -> dict[str, RuleSetting]:
        bad = [k for k in v if not RULE_ID.match(k)]
        if bad:
            raise ValueError(f"unknown rule id(s): {', '.join(bad)} (rule ids look like 'injection.sql' or "
                             "'config.*')")
        return v

    @field_validator("ignore_paths")
    @classmethod
    def _paths(cls, v: list[str]) -> list[str]:
        for p in v:
            if not p.strip() or p.startswith("/") or ".." in p.split("/"):
                raise ValueError(f"ignore path {p!r} must be a relative glob such as 'scripts/**'")
        return v

    def setting_for(self, rule_id: str) -> RuleSetting | None:
        """The most specific matching entry: an exact id beats `injection.*`, which beats `*`."""
        best: tuple[int, RuleSetting] | None = None
        for k, s in self.rules.items():
            if rule_matches(k, rule_id):
                rank = 2 if k == rule_id else 1 if k != "*" else 0
                if best is None or rank > best[0]:
                    best = (rank, s)
        return best[1] if best else None


def rule_matches(pattern: str, rule_id: str) -> bool:
    if pattern == "*":
        return True
    if pattern.endswith(".*"):
        return rule_id.startswith(pattern[:-1])
    return pattern == rule_id


def path_matches(pattern: str, path: str) -> bool:
    p = PurePosixPath(path)
    return p.full_match(pattern) or p.full_match(pattern.rstrip("/") + "/**")


def load_policy(text: str, source: str = POLICY_FILE) -> Policy:
    if len(text.encode("utf-8", errors="replace")) > MAX_BYTES:
        raise PolicyError(f"{source}: the file is larger than {MAX_BYTES // 1000} KB")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise PolicyError(f"{source}: not valid YAML ({e})") from e
    if not isinstance(data, dict):
        raise PolicyError(f"{source}: expected a mapping with at least 'version: 1'")
    try:
        return Policy.model_validate(data)
    except ValidationError as e:
        problems = []
        for err in e.errors():
            where = ".".join(str(x) for x in err["loc"]) or "(top level)"
            msg = "unknown key (not allowed)" if err["type"] == "extra_forbidden" else err["msg"]
            problems.append(f"{where}: {msg}")
        raise PolicyError(f"{source}: " + "; ".join(problems)) from e
