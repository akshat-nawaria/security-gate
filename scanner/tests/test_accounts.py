"""Feature 15: accounts, sessions, the same-site header, owner checks and the dashboard API.

Design: features/15-dashboard-login.md. The scanner checks other apps for exactly these mistakes (weak hashing,
unsafe cookies, IDOR, no login limit), so the site itself is tested for them here.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from scanner.web.accounts import Accounts, AuthError, TooManyTries
from scanner.web.app import create_app
from tests.test_web import SITE, demo_dir, wait  # noqa: F401 (demo_dir is a fixture)

PW = "correct horse battery"


def app_for(tmp_path: Path, demo: Path, state: Path | None = None):  # type: ignore[no-untyped-def]
    if state is not None:
        import os
        os.environ["SCANNER_STATE_DIR"] = str(state)
    try:
        return create_app(data_dir=tmp_path / "data", demo_dir=demo, offline=True)
    finally:
        if state is not None:
            import os
            del os.environ["SCANNER_STATE_DIR"]


def browser(app, https: bool = False) -> TestClient:  # type: ignore[no-untyped-def]
    return TestClient(app, headers=SITE, base_url="https://testserver" if https else "http://testserver")


def sign_up(c: TestClient, email: str = "a@example.com", pw: str = PW) -> None:
    r = c.post("/api/auth/signup", json={"email": email, "password": pw})
    assert r.status_code == 200, r.text


# ---------------------------------------------------------------- accounts module
def test_passwords_are_hashed_with_salt_and_never_stored(tmp_path: Path) -> None:
    a = Accounts(tmp_path / "acc.db")
    a.sign_up("1.1.1.1", "Ann@Example.com ", PW)
    a.sign_up("1.1.1.1", "bob@example.com", PW)
    rows = sqlite3.connect(tmp_path / "acc.db").execute("SELECT email, salt, hash FROM users ORDER BY email").fetchall()
    assert [r[0] for r in rows] == ["ann@example.com", "bob@example.com"]   # trimmed, lower-case
    assert rows[0][1] != rows[1][1] and rows[0][2] != rows[1][2]          # per-user salt: same password, other hash
    raw = (tmp_path / "acc.db").read_bytes()
    assert PW.encode() not in raw


def test_wrong_password_and_unknown_email_get_the_same_answer(tmp_path: Path) -> None:
    a = Accounts(tmp_path / "acc.db")
    a.sign_up("ip", "ann@example.com", PW)
    with pytest.raises(AuthError) as wrong:
        a.check_password("ip", "ann@example.com", PW + "x")
    with pytest.raises(AuthError) as unknown:
        a.check_password("ip", "nobody@example.com", PW)
    assert str(wrong.value) == str(unknown.value) == "Email or password is wrong."
    assert a.check_password("ip", "  ANN@example.com", PW).email == "ann@example.com"


@pytest.mark.parametrize(("email", "pw", "msg"), [
    ("not-an-email", PW, "valid email"),
    ("a@b", PW, "valid email"),
    ("ann@example.com", "short", "at least 10"),
    ("ann@example.com", "x" * 201, "at most 200"),
    ("annannann1@example.com", "annannann1", "email address as your password"),
])
def test_sign_up_rejects_bad_input(tmp_path: Path, email: str, pw: str, msg: str) -> None:
    with pytest.raises(AuthError, match=msg):
        Accounts(tmp_path / "acc.db").sign_up("ip", email, pw)


def test_duplicate_email_is_refused(tmp_path: Path) -> None:
    a = Accounts(tmp_path / "acc.db")
    a.sign_up("ip", "ann@example.com", PW)
    with pytest.raises(AuthError, match="already exists"):
        a.sign_up("ip", "ANN@example.com", PW)


def test_login_attempts_are_limited_per_address(tmp_path: Path) -> None:
    a = Accounts(tmp_path / "acc.db", tries_per_window=3)
    for _ in range(3):
        with pytest.raises(AuthError):
            a.check_password("9.9.9.9", "x@example.com", "wrong password!")
    with pytest.raises(TooManyTries):
        a.check_password("9.9.9.9", "x@example.com", "wrong password!")
    with pytest.raises(AuthError):                      # another address is not affected
        a.check_password("8.8.8.8", "x@example.com", "wrong password!")


def test_sessions_store_only_a_hash_expire_and_end(tmp_path: Path) -> None:
    a = Accounts(tmp_path / "acc.db")
    user = a.sign_up("ip", "ann@example.com", PW)
    token = a.new_session(user)
    db = sqlite3.connect(tmp_path / "acc.db")
    assert token not in str(db.execute("SELECT * FROM sessions").fetchall())
    assert a.user_for(token) == user
    db.execute("UPDATE sessions SET expires = 0")
    db.commit()
    assert a.user_for(token) is None
    t2 = a.new_session(user)
    a.end_session(t2)
    assert a.user_for(t2) is None
    assert a.user_for(None) is None and a.user_for("x" * 500) is None and a.user_for("made-up") is None


# ---------------------------------------------------------------- through the website
def test_sign_up_log_in_log_out(tmp_path: Path, demo_dir: Path) -> None:  # noqa: F811
    with browser(app_for(tmp_path, demo_dir)) as c:
        assert c.get("/api/auth/me").json() == {"user": None}
        r = c.post("/api/auth/signup", json={"email": "Ann@example.com", "password": PW})
        assert r.status_code == 200 and r.json()["user"]["email"] == "ann@example.com"
        cookie = r.headers["set-cookie"].lower()
        assert "httponly" in cookie and "samesite=lax" in cookie and "max-age=604800" in cookie
        assert c.get("/api/auth/me").json()["user"]["email"] == "ann@example.com"
        old = c.cookies.get("sg_session")
        assert c.post("/api/auth/logout").json() == {"ok": True}
        assert c.get("/api/auth/me").json() == {"user": None}
        c.cookies.clear()
        c.cookies.set("sg_session", old)                  # a copied cookie is dead after log out
        assert c.get("/api/auth/me").json() == {"user": None}
        assert c.post("/api/auth/login", json={"email": "ann@example.com", "password": "nope nope nope"}).status_code == 401
        assert c.post("/api/auth/login", json={"email": "ann@example.com", "password": PW}).status_code == 200


def test_cookie_is_secure_over_https_and_rotates_at_login(tmp_path: Path, demo_dir: Path) -> None:  # noqa: F811
    with browser(app_for(tmp_path, demo_dir), https=True) as c:
        r = c.post("/api/auth/signup", json={"email": "ann@example.com", "password": PW})
        assert "secure" in r.headers["set-cookie"].lower()
        first = c.cookies.get("sg_session")
        c.post("/api/auth/login", json={"email": "ann@example.com", "password": PW})
        second = c.cookies.get("sg_session")
        assert first != second
        c.cookies.clear()
        c.cookies.set("sg_session", first)
        assert c.get("/api/auth/me").json() == {"user": None}  # the old token was ended at the new login


def test_posts_without_the_site_header_are_refused(tmp_path: Path, demo_dir: Path) -> None:  # noqa: F811
    with TestClient(app_for(tmp_path, demo_dir)) as c:   # no X-Requested-With: a form on another site
        for path, body in [("/api/auth/signup", {"email": "a@example.com", "password": PW}),
                           ("/api/auth/login", {"email": "a@example.com", "password": PW}),
                           ("/api/scans", {"demo": "vulncart-v1"}), ("/api/auth/logout", {})]:
            assert c.post(path, json=body).status_code == 403, path
        assert c.get("/api/info").status_code == 200       # reading is unaffected


def test_signed_out_visitor_can_run_the_demo_but_nothing_else(tmp_path: Path, demo_dir: Path) -> None:  # noqa: F811
    with browser(app_for(tmp_path, demo_dir)) as c:
        sid = c.post("/api/scans", json={"demo": "vulncart-v1"}).json()["id"]
        assert wait(c, sid)["verdict"] == "block"
        assert c.get(f"/api/scans/{sid}/report.json").status_code == 200  # an anonymous demo report is shareable
        assert c.post("/api/scans", json={"repo": "OWASP/NodeGoat"}).status_code == 401
        files = {"file": ("a.zip", b"PK\x05\x06" + bytes(18), "application/zip")}
        assert c.post("/api/scans/upload", files=files).status_code == 401
        assert c.get("/api/dashboard").status_code == 401
        assert c.get("/api/my/scans").status_code == 401


def test_a_users_scans_are_invisible_to_everyone_else(tmp_path: Path, demo_dir: Path) -> None:  # noqa: F811
    app = app_for(tmp_path, demo_dir)
    with browser(app) as ann:
        sign_up(ann, "ann@example.com")
        sid = ann.post("/api/scans", json={"demo": "vulncart-v1"}).json()["id"]
        row = wait(ann, sid)
        assert row["mine"] is True and "owner" not in row
        bob = browser(app)
        sign_up(bob, "bob@example.com")
        anon = browser(app)
        for c in (bob, anon):
            for path in (f"/api/scans/{sid}", f"/api/scans/{sid}/report.json", f"/api/scans/{sid}/report.sarif"):
                r = c.get(path)
                assert r.status_code == 404 and r.json()["detail"] == "No such scan.", path
            assert c.post(f"/api/scans/{sid}/findings/0/ai").status_code == 404
        assert bob.get("/api/my/scans").json() == []
        assert [x["id"] for x in ann.get("/api/my/scans").json()] == [sid]
        assert ann.get(f"/api/scans/{sid}/report.sarif").status_code == 200


def test_dashboard_numbers_pipeline_and_projects(tmp_path: Path, demo_dir: Path) -> None:  # noqa: F811
    with browser(app_for(tmp_path, demo_dir)) as c:
        sign_up(c)
        empty = c.get("/api/dashboard").json()
        assert empty["stats"] == {"scans": 0, "blocked": 0, "passed": 0, "open_blocking": 0}
        assert empty["active"] == [] and empty["recent"] == [] and empty["projects"] == []
        assert set(empty["activity"]) == {"running", "waiting", "workers"}
        for demo in ("vulncart-v1", "vulncart-v2", "vulncart-v1"):
            wait(c, c.post("/api/scans", json={"demo": demo}).json()["id"])
        d = c.get("/api/dashboard").json()
        assert d["stats"]["scans"] == 3 and d["stats"]["blocked"] == 2 and d["stats"]["passed"] == 1
        assert d["active"] == [] and len(d["recent"]) == 3
        recent = d["recent"][0]
        assert recent["verdict"] == "block" and recent["counts"]["blocking"] > 0 and "report" not in recent
        assert all(s["state"] in ("done", "skipped") for s in recent["steps"])
        by_name = {p["name"]: p for p in d["projects"]}
        assert by_name["vulncart-v1"]["scans"] == 2 and by_name["vulncart-v1"]["trend"] == "same"
        assert by_name["vulncart-v2"]["trend"] is None and by_name["vulncart-v2"]["blocking"] == 0
        assert d["stats"]["open_blocking"] == by_name["vulncart-v1"]["blocking"]


def test_accounts_and_history_survive_a_redeploy(tmp_path: Path, demo_dir: Path) -> None:  # noqa: F811
    """On Railway only the volume (SCANNER_STATE_DIR) survives a redeploy; the data dir starts empty."""
    state = tmp_path / "volume"
    with browser(app_for(tmp_path / "first", demo_dir, state)) as c:
        sign_up(c)
        sid = c.post("/api/scans", json={"demo": "vulncart-v2"}).json()["id"]
        wait(c, sid)
    with browser(app_for(tmp_path / "second", demo_dir, state)) as c:
        assert c.post("/api/auth/login", json={"email": "a@example.com", "password": PW}).status_code == 200
        assert [x["id"] for x in c.get("/api/my/scans").json()] == [sid]
        assert c.get(f"/api/scans/{sid}").json()["verdict"] == "pass"
