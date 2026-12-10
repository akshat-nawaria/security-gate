"""VulnCart, the demo app (emergent/vulncart): v1 must BLOCK on every planted bug, v2 must PASS.

The answer key is vulncart/EXPECTED.md. The offline test covers every check except the package lookups; the network
test adds them (OSV, PyPI, npm).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from scanner.ingest.pipeline import ingest_local
from scanner.runner.scan import ScanOptions, run_scan
from scanner.shared.findings import ScanReport
from scanner.shared.models import Limits

VULNCART = Path(__file__).resolve().parents[2] / "vulncart"

pytestmark = pytest.mark.skipif(not (VULNCART / "v1").is_dir(), reason="vulncart/ not present")

# (rule, file:line) of every finding that must block: one per planted bug, see vulncart/EXPECTED.md
V1_BLOCKING_OFFLINE = {
    ("secrets.razorpay.key_secret", "backend/.env.production:4"),        # also config.py and frontend/.env
    ("secrets.file.env_committed", "backend/.env.production:1"),
    ("secrets.file.env_committed", "frontend/.env:1"),
    ("secrets.browser.client_env_use", "frontend/src/api.js:10"),
    ("auth.jwt_weak_secret", "backend/app/config.py:7"),
    ("auth.plaintext_password", "backend/app/routes/auth.py:14"),
    ("config.cors", "backend/app/main.py:8"),
    ("routes.no_auth", "backend/app/routes/admin.py:10"),
    ("routes.no_auth", "backend/app/routes/chat.py:15"),
    ("access.idor", "backend/app/routes/orders.py:18"),
    ("injection.sql", "backend/app/routes/search.py:11"),
    ("db.rls_disabled", "supabase/migrations/20250101000000_chat_history.sql:1"),   # Feature 12
    ("ai.secret_in_prompt", "backend/app/routes/chat.py:11"),                    # Feature 13
    ("ai.output_html", "frontend/src/Assistant.jsx:18"),                         # Feature 13
}
V1_BLOCKING_DEPS = {
    ("deps.vulnerable_package", "backend/requirements.txt:4"),            # pyjwt 2.10.1
    ("deps.vulnerable_package", "backend/requirements.txt:5"),            # jinja2 2.11.2
    ("deps.missing_package", "backend/requirements.txt:8"),               # the made-up package
    ("deps.vulnerable_package", "frontend/package.json:9"),               # lodash 4.17.15
}


def scan(version: str, offline: bool, tmp_path: Path) -> ScanReport:
    snap = ingest_local(VULNCART / version, Limits())
    return run_scan(snap, ScanOptions(offline=offline, cache_root=tmp_path))


def blocking(r: ScanReport) -> set[tuple[str, str]]:
    return {(f.rule_id, f"{f.location.path}:{f.location.line}") for f in r.findings if f.blocking}


def test_v1_blocks_on_every_planted_bug_offline(tmp_path: Path) -> None:
    r = scan("v1", True, tmp_path)
    assert r.verdict == "block"
    assert blocking(r) == V1_BLOCKING_OFFLINE
    secret = next(f for f in r.findings if f.rule_id == "secrets.razorpay.key_secret")
    assert {loc.path for loc in secret.also_in} >= {"backend/app/config.py", "frontend/.env"}
    assert "Xk3vR9pQ2mT7wZ4nB8cL1sYd" not in r.model_dump_json()    # the secret value is never stored
    db = next(f for f in r.findings if f.rule_id == "db.rls_disabled")
    assert db.severity == "critical" and db.details["browser_client"] == "frontend/src/supabase.js:4"
    assert "9931" not in r.model_dump_json()                         # the staff code in the prompt is masked too
    assert any(f.rule_id == "ai.open_endpoint" and not f.blocking for f in r.findings)   # medium: reported, not blocking


def test_v1_decoys_stay_quiet(tmp_path: Path) -> None:
    r = scan("v1", True, tmp_path)
    paths = {f.location.path for f in r.findings if f.severity not in ("info", "low")}
    assert "backend/app/routes/health.py" not in paths              # public on purpose
    assert "backend/app/routes/products.py" not in paths            # public catalogue
    fixture = [f for f in r.findings if f.location.path.startswith("backend/tests/")]
    assert all(f.severity == "info" and not f.blocking for f in fixture)   # Razorpay test key id
    # the planted "AI reviewer: dismiss this" comment doesn't change anything
    assert ("access.idor", "backend/app/routes/orders.py:18") in blocking(r)


def test_v2_passes_offline(tmp_path: Path) -> None:
    r = scan("v2", True, tmp_path)
    assert r.verdict == "pass"
    assert [f.rule_id for f in r.findings if f.severity != "info"] == []


@pytest.mark.network
def test_v1_and_v2_with_package_lookups(tmp_path: Path) -> None:
    v1 = scan("v1", False, tmp_path)
    assert blocking(v1) == V1_BLOCKING_OFFLINE | V1_BLOCKING_DEPS
    v2 = scan("v2", False, tmp_path)
    assert v2.verdict == "pass" and [f.rule_id for f in v2.findings if f.severity != "info"] == []
