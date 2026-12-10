"""Hand-labelled answer keys from real repos (tests/data/answer_keys/*.json), at pinned commits.

Network: downloads each repo once (then the snapshot cache). Run with `pytest -m network`.
Target from the design: >= 95% of labelled routes get the right auth; every miss is printed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scanner.engine.appmodel import paths
from scanner.engine.checks.routes import check_app
from scanner.ingest.cache import Cache
from scanner.ingest.pipeline import ingest
from scanner.runner.routes_check import build_model
from scanner.shared.appmodel import AUTH_STRENGTH

KEYS = sorted((Path(__file__).parent / "data" / "answer_keys").glob("*.json"))


def _key(method: str, path: str) -> str:
    return f"{method} {paths.canonical(path)}"


@pytest.mark.network
@pytest.mark.parametrize("key_file", KEYS, ids=[k.stem for k in KEYS])
def test_answer_key(key_file: Path) -> None:
    key = json.loads(key_file.read_text(encoding="utf-8"))
    snap = ingest(key["source"], key["ref"], use_cache=True, cache=Cache(None), token=None)
    model = build_model(snap)

    found: dict[str, str] = {}
    for r in model.routes:          # the same path registered twice: Express runs both, the strongest guard counts
        k = _key(r.methods[0], r.path)
        if k not in found or AUTH_STRENGTH[r.auth] > AUTH_STRENGTH[found[k]]:
            found[k] = r.auth
    misses = []
    for label, want in key["routes"].items():
        method, path = label.split(" ", 1)
        got = found.get(_key(method, path), "MISSING")
        if got != want:
            misses.append(f"{label}: expected {want}, got {got}")
    accuracy = 1 - len(misses) / len(key["routes"])
    print(f"{key_file.stem}: {accuracy:.0%} of {len(key['routes'])} labelled routes correct; misses: {misses}")
    assert accuracy >= 0.95, "\n".join(misses)

    for label in key.get("conditional", []):
        method, path = label.split(" ", 1)
        assert any(r.conditional for r in model.routes if _key(r.methods[0], r.path) == _key(method, path)), label

    findings = check_app(model)
    flagged: dict[str, set[str]] = {}
    for f in findings:
        p, m = f.details.get("path"), f.details.get("method")
        if isinstance(p, str) and isinstance(m, str):
            flagged.setdefault(f.rule_id, set()).add(_key(m, p))
        listed = f.details.get("routes")        # app-wide findings list their routes as "GET /path"
        if isinstance(listed, list):
            for label in listed:
                if isinstance(label, str) and " " in label:
                    lm, lp = label.split(" ", 1)
                    flagged.setdefault(f.rule_id, set()).add(_key(lm, lp))
    for rule, labels in key.get("must_flag", {}).items():
        for label in labels:
            method, path = label.split(" ", 1)
            assert _key(method, path) in flagged.get(rule, set()), f"{rule} should flag {label}"
    for rule, labels in key.get("must_not_flag_routes", {}).items():   # safe controls next to the real bugs
        for label in labels:
            method, path = label.split(" ", 1)
            assert _key(method, path) not in flagged.get(rule, set()), f"{rule} should NOT flag {label}"
    # Feature 8+: findings about a file rather than a route ("auth.weak_password_hash": ["lib/server-auth.ts"])
    files: dict[str, set[str]] = {}
    for f in findings:
        for loc in (f.location, *f.also_in):
            files.setdefault(f.rule_id, set()).add(loc.path)
    for rule, wanted in key.get("must_flag_files", {}).items():
        for path in wanted:
            assert path in files.get(rule, set()), f"{rule} should flag {path} (got {sorted(files.get(rule, []))})"
    for rule, wanted in key.get("must_not_flag_files", {}).items():
        for path in wanted:
            assert path not in files.get(rule, set()), f"{rule} should NOT flag {path}"
    for rule in key.get("must_not_flag", []):
        assert not [f for f in findings if f.rule_id == rule], f"{rule} should not fire on {key['source']}"
    if key.get("no_blocking_findings"):
        assert all(f.needs_triage or f.severity not in ("critical", "high") for f in findings)
