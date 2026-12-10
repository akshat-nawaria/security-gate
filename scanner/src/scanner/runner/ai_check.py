"""Feature 13 runner: read app code and AI-assistant rules files from the snapshot -> AI-app findings."""

from __future__ import annotations

import time

from scanner.engine.checks.ai import PY, RULES_FILE, WEB, check_ai
from scanner.engine.inventory.classify import in_app_code
from scanner.runner.secrets_check import read_text
from scanner.shared.appmodel import AppModel
from scanner.shared.findings import CheckResult, Finding
from scanner.shared.models import Snapshot

MAX_CODE_BYTES = 300_000          # bigger files are bundled libraries (three.js), not app code
MAX_RULES_BYTES = 500_000
_VENDOR = ("node_modules/", "/node_modules/", "vendor/", "/vendor/", ".git/")


def ai_files(snap: Snapshot) -> dict[str, str]:
    """App source files (not tests, vendored or minified code) and AI rules files wherever they are."""
    out: dict[str, str] = {}
    for f in snap.files:
        p = f.path
        if any(v in p for v in _VENDOR) or p.startswith(_VENDOR):
            continue
        if RULES_FILE.search(p):
            if f.size <= MAX_RULES_BYTES and (t := read_text(snap.root, f)) is not None:
                out[p] = t
            continue
        if not p.endswith(PY + WEB) or f.minified or f.size > MAX_CODE_BYTES or not in_app_code(p):
            continue
        t = read_text(snap.root, f)
        if t is not None:
            out[p] = t
    return out


def run_ai(snap: Snapshot, model: AppModel | None) -> tuple[list[Finding], CheckResult]:
    started = time.perf_counter()
    files = ai_files(snap)
    errors: list[str] = []
    findings = check_ai(files, model.routes if model is not None else [], errors)
    rules = sum(1 for p in files if RULES_FILE.search(p))
    msg = f"{len(findings)} AI-app issue(s)" if files else "no source files to read"
    if errors:
        msg += f"; {len(errors)} file(s) couldn't be analysed"
    return findings, CheckResult(
        name="ai", status="ok", message=msg, seconds=round(time.perf_counter() - started, 2),
        stats={"files": len(files), "rules_files": rules, "findings": len(findings), "errors": len(errors)})
