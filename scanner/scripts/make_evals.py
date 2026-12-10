"""Measure the scanner against everything with a known answer and write web-ui/public/evals.json (the Evals page).

Run from scanner/ (network: GitHub for the answer-key repos, OSV/npm/PyPI for VulnCart's packages):
    .venv/Scripts/python.exe scripts/make_evals.py

Every number on the page comes from this run, never typed by hand. The expected values below are copied from files
written BEFORE the first scan of each app (vulncart/EXPECTED.md, verify-f12/EXPECTED.md, verify-f13/EXPECTED.md,
tests/data/answer_keys/*.json).
"""

from __future__ import annotations

import json
import sys
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from scanner import __version__
from scanner.engine.appmodel import paths
from scanner.ingest.cache import Cache
from scanner.ingest.pipeline import ingest, ingest_local
from scanner.runner.routes_check import build_model
from scanner.runner.scan import ScanOptions, run_scan
from scanner.shared.appmodel import AUTH_STRENGTH
from scanner.shared.models import Limits

SCANNER = Path(__file__).resolve().parents[1]
ROOT = SCANNER.parent
OUT = SCANNER / "web-ui" / "public" / "evals.json"

# (folder, app, checks, expected rule ids with counts) from the EXPECTED.md files, written before the first run
FRESH_APPS: list[tuple[str, str, tuple[str, ...], dict[str, int]]] = [
    ("verify-f12", "next-supabase-rls", ("database",), {"db.rls_disabled": 2, "db.policy_open": 3}),
    ("verify-f12", "firebase-shop", ("database",), {"db.firebase_open": 5}),
    ("verify-f12", "firebase-safe", ("database",), {}),
    ("verify-f12", "express-postgres", ("database",), {}),
    ("verify-f13", "fastapi-ai", ("ai",), {"ai.open_endpoint": 1, "ai.secret_in_prompt": 1,
                                           "ai.prompt_injection": 1, "ai.output_exec": 2}),
    ("verify-f13", "next-ai-chat", ("ai",), {"ai.tool_limit_in_prompt": 1, "ai.open_endpoint": 1,
                                             "ai.untrusted_tools": 1, "ai.output_exec": 1, "ai.output_html": 1,
                                             "ai.browser_key": 1, "ai.rules_backdoor": 2}),
]
VULNCART = {"v1": ("block", 18), "v2": ("pass", 0)}


def _key(method: str, path: str) -> str:
    return f"{method} {paths.canonical(path)}"


def answer_keys() -> list[dict[str, object]]:
    out = []
    for kf in sorted((SCANNER / "tests" / "data" / "answer_keys").glob("*.json")):
        key = json.loads(kf.read_text(encoding="utf-8"))
        snap = ingest(key["source"], key["ref"], use_cache=True, cache=Cache(None), token=None)
        model = build_model(snap)
        found: dict[str, str] = {}
        for r in model.routes:
            k = _key(r.methods[0], r.path)
            if k not in found or AUTH_STRENGTH[r.auth] > AUTH_STRENGTH[found[k]]:
                found[k] = r.auth
        misses = []
        for label, want in key["routes"].items():
            method, path = label.split(" ", 1)
            got = found.get(_key(method, path), "MISSING")
            if got != want:
                misses.append(f"{label}: labelled {want}, scanner said {got}")
        n = len(key["routes"])
        out.append({"repo": key["source"], "ref": key["ref"][:12], "routes": n, "correct": n - len(misses),
                    "misses": misses})
        print(f"  {key['source']}: {n - len(misses)}/{n}", flush=True)
    return out


def fresh_apps() -> list[dict[str, object]]:
    out = []
    for folder, app, checks, want in FRESH_APPS:
        r = run_scan(ingest_local(ROOT / folder / app, Limits()), ScanOptions(checks=checks, offline=True))
        got = Counter(f.rule_id for f in r.findings)
        out.append({"app": f"{folder}/{app}", "checks": list(checks), "expected": sum(want.values()),
                    "found": sum(got.values()), "match": dict(got) == want,
                    "missed": sorted(k for k in want if got[k] < want[k]),
                    "extra": sorted(k for k in got if got[k] > want.get(k, 0))})
        print(f"  {folder}/{app}: {dict(got)} (expected {want})", flush=True)
    return out


def vulncart() -> list[dict[str, object]]:
    out = []
    for v, (verdict, blocking) in VULNCART.items():
        r = run_scan(ingest_local(ROOT / "vulncart" / v, Limits()), ScanOptions())
        got_blocking = sum(1 for f in r.findings if f.blocking)
        out.append({"app": f"vulncart/{v}", "expected_verdict": verdict, "verdict": r.verdict,
                    "expected_blocking": blocking, "blocking": got_blocking, "findings": len(r.findings),
                    "match": r.verdict == verdict and got_blocking == blocking})
        print(f"  vulncart/{v}: {r.verdict} {got_blocking} blocking", flush=True)
    return out


def main() -> int:
    started = time.perf_counter()
    print("answer keys (hand-labelled routes in real repos)")
    keys = answer_keys()
    print("fresh apps (expected results written before the first run)")
    apps = fresh_apps()
    print("VulnCart")
    vc = vulncart()
    total_routes = sum(int(k["routes"]) for k in keys)          # type: ignore[call-overload]
    total_correct = sum(int(k["correct"]) for k in keys)        # type: ignore[call-overload]
    data = {
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"), "version": __version__,
        "summary": {"answer_key_routes": total_routes, "answer_key_correct": total_correct,
                    "fresh_apps": len(apps), "fresh_apps_matching": sum(1 for a in apps if a["match"]),
                    "vulncart_matching": sum(1 for v in vc if v["match"]), "vulncart": len(vc)},
        "answer_keys": keys, "fresh_apps": apps, "vulncart": vc,
        "seconds": round(time.perf_counter() - started, 1),
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {OUT} ({total_correct}/{total_routes} labelled routes, {data['seconds']} s)")
    return 0 if all(a["match"] for a in apps) and all(v["match"] for v in vc) else 1


if __name__ == "__main__":
    sys.exit(main())
