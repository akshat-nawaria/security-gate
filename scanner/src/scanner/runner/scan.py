"""Run the requested checks over a Snapshot and build one ScanReport."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from pydantic import JsonValue

from scanner import __version__
from scanner.engine.cvss.score import score_findings
from scanner.engine.policy import apply_policy_with_stats
from scanner.engine.policyfile import POLICY_FILE, Policy, PolicyError, load_policy
from scanner.ingest.cache import default_cache_root
from scanner.runner.ai_check import run_ai
from scanner.runner.database_check import run_database
from scanner.runner.deps_check import run_deps
from scanner.runner.keys import fingerprint_key
from scanner.runner.routes_check import build_model, run_auth, run_config, run_routes
from scanner.runner.secrets_check import run_secrets
from scanner.shared.findings import CheckResult, Finding, ScanReport
from scanner.shared.models import Snapshot

ALL_CHECKS = ("secrets", "deps", "routes", "auth", "config", "database", "ai")
_READABLE = frozenset({"source", "config", "secret_file", "lockfile", "manifest", "ci", "test", "fixture"})


@dataclass
class ScanOptions:
    checks: tuple[str, ...] = ALL_CHECKS
    fail_on: str | None = None            # None: the policy file's fail_on, else "high" (an explicit value wins)
    policy_path: Path | None = None       # default: <repo>/.security-gate.yml when it exists
    use_policy: bool = True
    offline: bool = False                 # deps: parse only, no OSV / registry calls
    cache_root: Path | None = None        # where the fingerprint key and the intel cache live
    extra: dict[str, object] = field(default_factory=dict)  # test hooks (e.g. an httpx transport)
    progress: Callable[[str], None] | None = None   # called with each step's name as it starts (the website)


def parse_checks(spec: str) -> tuple[str, ...]:
    names = tuple(dict.fromkeys(s.strip().lower() for s in spec.split(",") if s.strip()))
    unknown = [n for n in names if n not in ALL_CHECKS]
    if unknown or not names:
        raise ValueError(f"Unknown check(s): {', '.join(unknown) or '(none)'}. Choose from: {', '.join(ALL_CHECKS)}.")
    return names


def run_scan(snap: Snapshot, options: ScanOptions) -> ScanReport:
    started = time.perf_counter()
    started_at = datetime.now(UTC).isoformat(timespec="seconds")
    cache_root = options.cache_root or default_cache_root()
    findings: list[Finding] = []
    checks: list[CheckResult] = []

    def step(name: str) -> None:
        if options.progress is not None:
            options.progress(name)

    # fail closed: with nothing a check can read, the verdict is "incomplete", never "pass" (an empty zip, a repo of
    # images or only docs). Found by the deploy-day edge-case sweep, 10 Dec.
    if not any(f.role in _READABLE for f in snap.files):
        checks.append(CheckResult(
            name="input", status="incomplete",
            message="nothing to scan: no code, configuration or package files (empty, binary-only or docs-only)"))
    if "secrets" in options.checks:
        step("secrets")
        f, r = run_secrets(snap, fingerprint_key(cache_root))
        findings += f
        checks.append(r)
    if "deps" in options.checks:
        step("deps")
        f, r = run_deps(snap, cache_root=cache_root, offline=options.offline, extra=options.extra)
        findings += f
        checks.append(r)
    app_model = None
    model = None
    if {"routes", "auth", "config", "ai"} & set(options.checks):
        step("map")
        model = build_model(snap)
    if "routes" in options.checks:
        step("routes")
        f, r, model = run_routes(snap, model)
        findings += f
        checks.append(r)
        app_model = model.model_dump(mode="json") if model.routes else None
    if "auth" in options.checks:
        step("auth")
        f, r = run_auth(snap, model)
        findings += f
        checks.append(r)
    if "config" in options.checks:
        step("config")
        f, r = run_config(snap, model)
        findings += f
        checks.append(r)
    if "database" in options.checks:
        step("database")
        f, r = run_database(snap)
        findings += f
        checks.append(r)
    if "ai" in options.checks:
        step("ai")
        f, r = run_ai(snap, model)
        findings += f
        checks.append(r)
    step("verdict")
    route_auth = {r.id: r.auth for r in model.routes} if model is not None else {}
    findings = score_findings(findings, route_auth)                      # Feature 10: CVSS 3.1 for every finding
    policy, policy_path = load_repo_policy(snap, options)
    fail_on, source = (options.fail_on, "command line") if options.fail_on else \
        ((policy.fail_on, f"{policy_path}") if policy is not None and policy.fail_on else ("high", "default"))
    ordered, verdict, stats = apply_policy_with_stats(findings, checks, fail_on, policy)
    policy_info: dict[str, JsonValue] | None = None
    if policy is not None:
        policy_info = {"path": policy_path, "fail_on": fail_on, "fail_on_source": source,
                       "fail_on_cvss": policy.fail_on_cvss, "rules": len(policy.rules),
                       "ignore_paths": list[JsonValue](policy.ignore_paths), "acceptances": len(policy.accept),
                       **stats}
    else:
        policy_info = {"path": None, "fail_on": fail_on, "fail_on_source": source}
    return ScanReport(
        version=__version__, source=snap.source, snapshot_id=snap.id, started_at=started_at,
        seconds=round(time.perf_counter() - started, 2), files_scanned=len(snap.files), checks=checks,
        findings=ordered, verdict=verdict, fail_on=fail_on, app_model=app_model, policy=policy_info,
    )


def load_repo_policy(snap: Snapshot, options: ScanOptions) -> tuple[Policy | None, str | None]:
    """The policy file: --policy PATH, else `.security-gate.yml` at the repo root. Raises PolicyError when it
    exists but can't be used (fail closed)."""
    if not options.use_policy:
        return None, None
    if options.policy_path is not None:
        path = options.policy_path
        shown = str(path)
        if not path.is_file():
            raise PolicyError(f"policy file not found: {path}")
    else:
        path = Path(snap.root) / POLICY_FILE
        shown = POLICY_FILE
        if not path.is_file():
            return None, None
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise PolicyError(f"{shown}: can't be read ({e})") from e
    return load_policy(text, shown), shown
