"""Feature 11: the website's API (FastAPI test client; no network: deps run offline, GitHub is never called)."""

from __future__ import annotations

import io
import json
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from scanner.ingest.pipeline import ingest_local
from scanner.runner.scan import ScanOptions, run_scan
from scanner.web.app import SECURITY_HEADERS, client_ip, create_app
from scanner.web.jobs import WebLimits

V1 = {
    "package.json": '{"name": "demo", "dependencies": {"express": "4.21.2"}}',
    "server.js": (
        "const express = require('express');\n"
        "const db = require('./db');\n"
        "const app = express();\n"
        "app.get('/api/products/search', async (req, res) => {\n"
        "  const rows = await db.query(`SELECT * FROM products WHERE name LIKE '%${req.query.q}%'`);\n"
        "  res.json(rows);\n"
        "});\n"
        "app.get('/api/admin/export', async (req, res) => {\n"
        "  res.json(await db.query('SELECT * FROM users'));\n"
        "});\n"
        "app.listen(3000);\n"
    ),
}
V2 = {
    "package.json": V1["package.json"],
    "server.js": (
        "const express = require('express');\n"
        "const db = require('./db');\n"
        "const app = express();\n"
        "app.get('/api/products/search', async (req, res) => {\n"
        "  const rows = await db.query('SELECT * FROM products WHERE name LIKE $1', ['%' + req.query.q + '%']);\n"
        "  res.json(rows);\n"
        "});\n"
        "app.listen(3000);\n"
    ),
}


def write(folder: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = folder / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return folder


@pytest.fixture
def demo_dir(tmp_path: Path) -> Path:
    root = tmp_path / "vulncart"
    write(root / "v1", V1)
    write(root / "v2", V2)
    return root


class SignedIn(TestClient):
    """A browser on this site with an account: sends the same-site header and signs up on entry (Feature 15)."""

    def __enter__(self) -> SignedIn:
        c = super().__enter__()
        r = c.post("/api/auth/signup", json={"email": "tester@example.com", "password": "correct horse battery"})
        assert r.status_code == 200, r.text
        return self


SITE = {"X-Requested-With": "security-gate"}


def make_client(tmp_path: Path, demo_dir: Path, limits: WebLimits | None = None) -> TestClient:
    app = create_app(data_dir=tmp_path / "data", demo_dir=demo_dir, limits=limits, offline=True)
    return SignedIn(app, headers=SITE)


def wait(client: TestClient, sid: str, timeout: float = 60.0) -> dict:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        row = client.get(f"/api/scans/{sid}").json()
        if row["status"] in ("done", "error"):
            return row
        time.sleep(0.1)
    raise AssertionError(f"scan {sid} did not finish")


def test_health_info_and_headers(tmp_path: Path, demo_dir: Path) -> None:
    with make_client(tmp_path, demo_dir) as c:
        r = c.get("/healthz")
        assert r.status_code == 200 and r.json() == {"status": "ok"}
        for k, v in SECURITY_HEADERS.items():
            assert r.headers[k] == v
        info = c.get("/api/info").json()
        assert info["name"] and info["limits"]["repo_mb"] == 100 and info["ai"] in (True, False)
        assert [d["name"] for d in c.get("/api/demos").json()] == ["vulncart-v1", "vulncart-v2"]


def test_demo_scan_matches_cli_run(tmp_path: Path, demo_dir: Path) -> None:
    with make_client(tmp_path, demo_dir) as c:
        r = c.post("/api/scans", json={"demo": "vulncart-v1"})
        assert r.status_code == 202
        row = wait(c, r.json()["id"])
    assert row["status"] == "done", row["error"]
    assert row["kind"] == "demo" and row["label"] == "vulncart-v1"
    steps = {s["name"]: s["state"] for s in row["steps"]}
    assert steps["load"] == "done" and steps["verdict"] == "done" and all(v in ("done", "skipped") for v in steps.values())
    web = row["report"]
    cli = run_scan(ingest_local(demo_dir / "v1", WebLimits().ingest), ScanOptions(offline=True,
                                                                                    cache_root=tmp_path / "c2"))
    assert web["verdict"] == cli.verdict == "block"
    assert sorted(f["fingerprint"] for f in web["findings"]) == sorted(f.fingerprint for f in cli.findings)
    rules = {f["rule_id"] for f in web["findings"]}
    assert {"injection.sql", "routes.no_auth"} <= rules


def test_fixed_demo_passes(tmp_path: Path, demo_dir: Path) -> None:
    with make_client(tmp_path, demo_dir) as c:
        row = wait(c, c.post("/api/scans", json={"demo": "vulncart-v2"}).json()["id"])
    assert row["status"] == "done" and row["verdict"] == "pass", [f["rule_id"] for f in row["report"]["findings"]]


def test_downloads_json_and_sarif(tmp_path: Path, demo_dir: Path) -> None:
    with make_client(tmp_path, demo_dir) as c:
        sid = c.post("/api/scans", json={"demo": "vulncart-v1"}).json()["id"]
        wait(c, sid)
        j = c.get(f"/api/scans/{sid}/report.json")
        s = c.get(f"/api/scans/{sid}/report.sarif")
    assert j.status_code == 200 and "attachment" in j.headers["content-disposition"]
    assert json.loads(j.content)["verdict"] == "block"
    assert s.status_code == 200 and s.headers["content-type"].startswith("application/sarif+json")
    sarif = s.json()
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]


def test_zip_upload_scan(tmp_path: Path, demo_dir: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for rel, text in V1.items():
            z.writestr(f"app/{rel}", text)
    with make_client(tmp_path, demo_dir) as c:
        r = c.post("/api/scans/upload", files={"file": ("my app.zip", buf.getvalue(), "application/zip")})
        assert r.status_code == 202, r.text
        row = wait(c, r.json()["id"])
    assert row["status"] == "done" and row["kind"] == "zip" and row["label"] == "my app.zip"
    assert row["verdict"] == "block"
    assert not list((tmp_path / "data" / "uploads").iterdir())          # the upload is deleted after the scan


def test_upload_rejects_non_zip_and_oversize(tmp_path: Path, demo_dir: Path) -> None:
    with make_client(tmp_path, demo_dir, WebLimits(upload_bytes=1000)) as c:
        r = c.post("/api/scans/upload", files={"file": ("x.zip", b"not a zip at all", "application/zip")})
        assert r.status_code == 400
        r = c.post("/api/scans/upload", files={"file": ("x.zip", b"PK" + b"0" * 5000, "application/zip")})
        assert r.status_code == 413


@pytest.mark.parametrize("repo", [
    "../../etc", "C:/Windows", "/etc/passwd", ".", "scanner", "https://gitlab.com/a/b", "owner/re po", "",
    "owner/repo; rm -rf /",
])
def test_bad_repo_input_is_refused_and_never_read_from_disk(tmp_path: Path, demo_dir: Path, repo: str) -> None:
    with make_client(tmp_path, demo_dir) as c:
        r = c.post("/api/scans", json={"repo": repo})
    assert r.status_code == 400, r.text


def test_local_folder_that_exists_is_still_refused(tmp_path: Path, demo_dir: Path) -> None:
    # `owner/repo`-shaped text that is ALSO a real folder on our disk must go to GitHub, never to the local reader
    (tmp_path / "data").mkdir(exist_ok=True)
    folder = demo_dir / "v1"
    with make_client(tmp_path, demo_dir) as c:
        r = c.post("/api/scans", json={"repo": str(folder)})
    assert r.status_code == 400


def test_bad_ref_and_unknown_demo(tmp_path: Path, demo_dir: Path) -> None:
    with make_client(tmp_path, demo_dir) as c:
        assert c.post("/api/scans", json={"repo": "OWASP/NodeGoat", "ref": "--upload-pack=x"}).status_code == 400
        assert c.post("/api/scans", json={"demo": "../etc"}).status_code == 404
        assert c.post("/api/scans", json={"demo": "vulncart-v1", "repo": "a/b"}).status_code == 400
        assert c.post("/api/scans", json={}).status_code == 400


def test_rate_limit_per_ip(tmp_path: Path, demo_dir: Path) -> None:
    with make_client(tmp_path, demo_dir, WebLimits(per_ip=2)) as c:
        ids = [c.post("/api/scans", json={"demo": "vulncart-v2"}) for _ in range(3)]
        assert [r.status_code for r in ids] == [202, 202, 429]
        assert "try again" in ids[2].json()["detail"]
        for r in ids[:2]:
            wait(c, r.json()["id"])


def test_unknown_scan_ids(tmp_path: Path, demo_dir: Path) -> None:
    with make_client(tmp_path, demo_dir) as c:
        assert c.get("/api/scans/" + "a" * 32).status_code == 404
        assert c.get("/api/scans/..%2F..%2Fetc").status_code == 404
        assert c.get("/api/scans/x'; drop table scans;--").status_code == 404
        assert c.get("/api/nope").status_code == 404


def test_restart_marks_running_scans_interrupted(tmp_path: Path, demo_dir: Path) -> None:
    from scanner.web.jobs import Store
    store = Store(tmp_path / "data" / "scans.db")
    sid = store.create("demo", "x", ["load", "verdict"])
    store.step(sid, "load")
    with make_client(tmp_path, demo_dir) as c:
        row = c.get(f"/api/scans/{sid}").json()
    assert row["status"] == "error" and "restarted" in row["error"]


def test_ui_fallback_and_static_paths(tmp_path: Path, demo_dir: Path) -> None:
    with make_client(tmp_path, demo_dir) as c:
        r = c.get("/scan/abc")
        assert r.status_code in (200, 503)
        assert c.get("/../../pyproject.toml").status_code in (200, 404, 503)
        assert "[project]" not in c.get("/..%2f..%2fpyproject.toml").text


class _Req:
    def __init__(self, xff: str | None, host: str = "10.0.0.1") -> None:
        self.headers = {"x-forwarded-for": xff} if xff is not None else {}
        self.client = type("C", (), {"host": host})()


def test_client_ip_uses_the_proxy_hop_not_the_client_header() -> None:
    assert client_ip(_Req("6.6.6.6, 1.2.3.4"), 1) == "1.2.3.4"       # a client-written first entry is ignored
    assert client_ip(_Req("1.2.3.4"), 1) == "1.2.3.4"
    assert client_ip(_Req("6.6.6.6, 1.2.3.4"), 0) == "10.0.0.1"      # not behind a proxy: the socket address
    assert client_ip(_Req(None), 1) == "10.0.0.1"


def test_built_ui_is_served_when_present(tmp_path: Path) -> None:
    from scanner.web.app import STATIC
    if not (STATIC / "index.html").is_file():
        pytest.skip("web UI not built (run npm run build in web-ui/)")
    with TestClient(create_app(data_dir=tmp_path / "data", demo_dir=tmp_path)) as c:
        home = c.get("/")
        assert home.status_code == 200 and '<div id="root">' in home.text
        assert "content-security-policy" in home.headers
        deep = c.get("/scan/" + "a" * 32)                      # client-side route falls back to index.html
        assert deep.status_code == 200 and '<div id="root">' in deep.text
        asset = next((STATIC / "assets").glob("*.js")).name
        assert c.get(f"/assets/{asset}").status_code == 200
        assert not list(STATIC.rglob("*.map"))                  # we don't ship source maps (Feature 9 flags them)


@pytest.mark.parametrize("files", [{}, {"logo.png": b"\x89PNG\r\n\x1a\n" + bytes(64)}, {"README.md": b"# hi"}])
def test_nothing_to_scan_is_incomplete_not_pass(tmp_path: Path, files: dict[str, bytes]) -> None:
    """Edge-case sweep 10 Dec: an empty zip said PASS. A gate must never pass what it couldn't read."""
    from scanner.ingest.pipeline import ingest_local
    from scanner.runner.scan import ScanOptions, run_scan
    from scanner.shared.models import Limits

    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    r = run_scan(ingest_local(tmp_path, Limits()), ScanOptions(offline=True))
    assert r.verdict == "incomplete"
    assert any(c.name == "input" and c.status == "incomplete" for c in r.checks)


def test_global_scan_cap_holds_whatever_the_address(tmp_path: Path) -> None:
    """Deploy-day sweep: if the proxy lets a client choose its own address, the per-address limit is useless; the
    site-wide cap still bounds abuse."""
    from scanner.web.jobs import Busy, Scanner, WebLimits

    s = Scanner(tmp_path, {}, WebLimits(per_ip=100, global_per_window=3))
    for i in range(3):
        s.admit(f"10.0.0.{i}")
        s._release()
    with pytest.raises(Busy):
        s.admit("10.0.0.99")


def test_client_ip_header_set_by_the_host_wins() -> None:
    """Railway: X-Forwarded-For = '<visitor>, <railway edge>'; X-Real-IP = '<visitor>' (overwritten by Railway)."""
    from starlette.requests import Request as R

    from scanner.web.app import client_ip

    def r(h: dict[str, str]) -> R:
        return R({"type": "http", "headers": [(k.encode(), v.encode()) for k, v in h.items()],
                  "client": ("100.64.0.2", 1)})

    both = {"x-forwarded-for": "103.1.1.1, 79.127.228.17", "x-real-ip": "103.1.1.1"}
    assert client_ip(r(both), 1, "x-real-ip") == "103.1.1.1"
    assert client_ip(r(both), 1) == "79.127.228.17"                     # the old behaviour: the edge server
    assert client_ip(r({"x-forwarded-for": "5.5.5.5"}), 1, "x-real-ip") == "5.5.5.5"   # header missing: fall back
    assert client_ip(r({}), 0, "x-real-ip") == "100.64.0.2"
