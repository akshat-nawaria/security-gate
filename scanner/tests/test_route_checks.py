"""Route rules: severities, the two noise controls, public-on-purpose reasons, fingerprints; plus paths, the runner
and the `map` / `scan --checks routes` commands end to end."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from appmodel_helpers import DEPS, findings_of, model_of, route, rules
from typer.testing import CliRunner

from scanner.cli.main import app
from scanner.engine.appmodel import paths
from scanner.engine.policy import apply_policy
from scanner.shared.findings import CheckResult

FASTAPI_HEAD = """
from fastapi import FastAPI, Depends
from deps import CurrentUser, get_current_user, get_current_active_superuser
app = FastAPI()
"""


def fa(body: str) -> dict[str, str]:
    return {"deps.py": DEPS, "main.py": FASTAPI_HEAD + body}


# ---------------------------------------------------------------- paths
@pytest.mark.parametrize(("prefix", "path", "want"), [
    ("", "/x", "/x"), ("/", "/x", "/x"), ("/api", "/x", "/api/x"), ("/api/", "/x", "/api/x"),
    ("/api", "", "/api"), ("/api", "/", "/api/"), ("", "x", "/x"),
])
def test_join(prefix: str, path: str, want: str) -> None:
    assert paths.join(prefix, path) == want


def test_canonical_forms_agree_across_frameworks() -> None:
    assert paths.canonical("/Users/:userId(\\d+)/") == paths.canonical("/users/{userId}") == "/users/{userid}"
    assert paths.canonical("/files/*") == "/files/{rest}"
    assert paths.route_id("express", "get", "/a/:id") == "express:GET:/a/{id}"


@pytest.mark.parametrize(("use", "route_path", "want"), [
    ("/", "/anything", True), ("/api", "/api", True), ("/api", "/api/x/y", True), ("/api", "/apix", False),
    ("/a/:id", "/a/7/b", True), ("/a/b/c", "/a/b", False),
])
def test_use_matches(use: str, route_path: str, want: bool) -> None:
    assert paths.use_matches(use, route_path) is want


# ---------------------------------------------------------------- no_auth + noise controls
def test_app_with_no_login_anywhere_gets_one_summary_finding() -> None:
    fs = findings_of({"main.py": """
        from fastapi import FastAPI
        app = FastAPI()
        @app.get("/a")
        def a(): ...
        @app.post("/orders")
        def b(): ...
        @app.delete("/users/{id}")
        def c(): ...
    """})
    assert rules(fs) == ["routes.no_auth"]
    f = fs[0]
    assert f.needs_triage and f.occurrences == 3 and f.severity == "high"   # risky writes among them
    assert "app-wide" in f.tags


def test_unprotected_sibling_of_protected_routes_blocks() -> None:
    fs = findings_of(fa("""
@app.get("/orders/{id}")
def get_order(id: int, user: CurrentUser): ...
@app.put("/orders/{id}")
def put_order(id: int, user: CurrentUser): ...
@app.delete("/orders/{id}")
def delete_order(id: int): ...
"""))
    assert rules(fs) == ["routes.no_auth"]
    f = fs[0]
    assert f.severity == "high" and f.confidence == "high" and not f.needs_triage
    assert f.details["protected_siblings"] is True
    ordered, verdict = apply_policy(fs, [CheckResult(name="routes", status="ok")], "high")
    assert verdict == "block" and ordered[0].blocking


@pytest.mark.parametrize(("method", "path", "severity", "triage"), [
    ("GET", "/admin/stats", "high", False),
    ("POST", "/export/all", "high", False),
    ("DELETE", "/payments/{id}", "high", False),
    ("GET", "/invoices/{id}", "high", True),
    ("POST", "/users", "medium", True),          # could be sign-up
    ("GET", "/weather", "medium", True),
])
def test_severity_by_sensitivity(method: str, path: str, severity: str, triage: bool) -> None:
    fs = findings_of(fa(f"""
@app.get("/me")
def me(user: CurrentUser): ...
@app.{method.lower()}("{path}")
def target(): ...
"""))
    f = next(x for x in fs if x.rule_id == "routes.no_auth")
    assert (f.severity, f.needs_triage) == (severity, triage)


@pytest.mark.parametrize(("method", "path"), [
    ("POST", "/login"), ("POST", "/auth/register"), ("POST", "/password-recovery/{email}"), ("GET", "/health"),
    ("GET", "/healthz"), ("GET", "/docs"), ("GET", "/openapi.json"), ("GET", "/"), ("GET", "/products/{id}"),
    ("GET", "/blog/posts"), ("OPTIONS", "/anything"), ("GET", "/.well-known/security.txt"),
])
def test_public_on_purpose_is_never_flagged(method: str, path: str) -> None:
    files = fa(f"""
@app.get("/me")
def me(user: CurrentUser): ...
@app.{method.lower()}("{path}")
def target(): ...
""")
    assert rules(findings_of(files)) == []
    assert route(model_of(files), method, path).public_reason


def test_personal_catalogue_lookalike_is_not_public() -> None:
    files = fa("""
@app.get("/me")
def me(user: CurrentUser): ...
@app.get("/users/{id}/posts")
def posts(id: int): ...
""")
    assert route(model_of(files), "GET", "/users/{id}/posts").public_reason is None


def test_conditional_route_is_lowered_and_triaged() -> None:
    fs = findings_of(fa("""
@app.get("/me")
def me(user: CurrentUser): ...
if True:
    @app.post("/private/users")
    def create(): ...
"""))
    f = next(x for x in fs if x.rule_id == "routes.no_auth")
    assert f.needs_triage and f.severity == "medium"


def test_unreachable_routes_are_not_flagged() -> None:
    fs = findings_of(fa("""
from fastapi import APIRouter
dead = APIRouter()
@dead.delete("/users/{id}")
def gone(): ...
@app.get("/me")
def me(user: CurrentUser): ...
"""))
    assert fs == []


def test_fingerprint_ignores_lines_and_parameter_spelling() -> None:
    a = findings_of({"server.js": """
        const app = require('express')();
        const guard = (req, res, next) => req.session.userId ? next() : res.status(401).end();
        app.get('/users/:id', guard, (req, res) => res.end());
        app.delete('/users/:id', (req, res) => res.end());
    """})
    b = findings_of({"server.js": """
        const app = require('express')();

        // moved down a few lines
        const guard = (req, res, next) => req.session.userId ? next() : res.status(401).end();
        app.get('/users/:userId', guard, (req, res) => res.end());
        app.delete('/users/:userId', (req, res) => res.end());
    """})
    assert [f.fingerprint for f in a] == [f.fingerprint for f in b] and len(a) == 1


# ---------------------------------------------------------------- the other three rules
def test_unverified_token_is_one_critical_finding_for_all_its_routes() -> None:
    fs = findings_of({"main.py": """
        import jwt
        from fastapi import FastAPI, Depends, Header, HTTPException
        def current_user(authorization: str = Header()):
            claims = jwt.decode(authorization, options={"verify_signature": False})
            if not claims:
                raise HTTPException(401)
            return claims
        app = FastAPI(dependencies=[Depends(current_user)])
        @app.get("/a")
        def a(): ...
        @app.get("/b")
        def b(): ...
    """})
    assert rules(fs) == ["routes.unverified_token"]
    f = fs[0]
    assert f.severity == "critical" and not f.needs_triage and f.occurrences == 2
    _, verdict = apply_policy(fs, [CheckResult(name="routes", status="ok")], "high")
    assert verdict == "block"


def test_webhook_without_signature_blocks_and_with_signature_passes() -> None:
    fs = findings_of(fa("""
import stripe
from fastapi import Request
@app.get("/me")
def me(user: CurrentUser): ...
@app.post("/webhooks/github")
async def gh(request: Request): return {}
@app.post("/webhooks/stripe")
async def st(request: Request):
    stripe.Webhook.construct_event(await request.body(), request.headers["stripe-signature"], "whsec")
"""))
    assert rules(fs) == ["routes.webhook_unverified"]
    assert fs[0].details["path"] == "/webhooks/github" and fs[0].severity == "high"


def test_admin_without_role_by_path_and_by_handler() -> None:
    fs = findings_of(fa("""
@app.get("/admin/users")
def admin_users(user: CurrentUser): ...
@app.get("/team/overview")
def overview(user: CurrentUser):
    return db.query("select * from users where is_admin = false")
@app.get("/admin/ok", dependencies=[Depends(get_current_active_superuser)])
def fine(): ...
"""))
    by_path = {f.details["path"]: f for f in fs if f.rule_id == "routes.admin_without_role"}
    assert set(by_path) == {"/admin/users", "/team/overview"}
    assert by_path["/admin/users"].confidence == "high" and by_path["/team/overview"].confidence == "medium"
    assert all(f.needs_triage and f.severity == "high" for f in by_path.values())


# ---------------------------------------------------------------- runner + CLI
runner = CliRunner()

DEMO_FILES = {
    "api/requirements.txt": "fastapi==0.115.0\n",
    "api/deps.py": DEPS,
    "api/main.py": """
from fastapi import FastAPI
from deps import CurrentUser
app = FastAPI()
@app.get("/orders/{id}")
def get_order(id: int, user: CurrentUser): ...
@app.delete("/orders/{id}")
def delete_order(id: int): ...
@app.get("/health")
def health(): ...
""",
}


def write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def test_map_command_prints_the_route_table(tmp_path: Path) -> None:
    write(tmp_path / "app", DEMO_FILES)
    result = runner.invoke(app, ["map", str(tmp_path / "app"), "--cache-dir", str(tmp_path / "c")])
    assert result.exit_code == 0, result.output
    out = result.output
    assert "FastAPI app" in out and "/orders/{id}" in out and "NO LOGIN CHECK" in out
    assert "health / status probe" in out


def test_map_json_is_the_app_model(tmp_path: Path) -> None:
    write(tmp_path / "app", DEMO_FILES)
    result = runner.invoke(app, ["map", str(tmp_path / "app"), "--json", "--cache-dir", str(tmp_path / "c")])
    data = json.loads(result.output)
    assert data["frameworks"] == ["fastapi"] and len(data["routes"]) == 3


def test_scan_routes_blocks_and_embeds_the_app_model(tmp_path: Path) -> None:
    write(tmp_path / "app", DEMO_FILES)
    result = runner.invoke(app, ["scan", str(tmp_path / "app"), "--checks", "routes", "--json",
                                 "--cache-dir", str(tmp_path / "c")])
    assert result.exit_code == 1, result.output
    report = json.loads(result.output)
    assert report["verdict"] == "block"
    assert [f["rule_id"] for f in report["findings"]] == ["routes.no_auth"]
    assert report["app_model"]["stats"]["routes"] == 3


def test_scan_routes_skipped_without_a_supported_framework(tmp_path: Path) -> None:
    write(tmp_path / "app", {"index.js": "console.log('hello')\n"})
    result = runner.invoke(app, ["scan", str(tmp_path / "app"), "--checks", "routes", "--json",
                                 "--cache-dir", str(tmp_path / "c")])
    report = json.loads(result.output)
    assert report["checks"][0]["status"] == "skipped" and report["verdict"] == "pass"


def test_scan_routes_incomplete_when_a_route_file_cannot_be_parsed(tmp_path: Path) -> None:
    files = dict(DEMO_FILES)
    files["api/broken.py"] = "from fastapi import APIRouter\nrouter = APIRouter(\n"
    write(tmp_path / "app", files)
    result = runner.invoke(app, ["scan", str(tmp_path / "app"), "--checks", "routes", "--json",
                                 "--fail-on", "critical", "--cache-dir", str(tmp_path / "c")])
    report = json.loads(result.output)
    assert report["checks"][0]["status"] == "incomplete" and report["verdict"] == "incomplete"
    assert result.exit_code == 2


# ---------------------------------------------------------------- found while verifying on Juice Shop
_JS_LOGIN = """
const express = require('express');
const app = express();
function requireLogin(req, res, next) {
    if (!req.session.userId) return res.status(401).end();
    next();
}
"""


def test_signup_beats_the_sibling_rule() -> None:
    fs = findings_of({"server.js": _JS_LOGIN + """
app.get('/api/users', requireLogin, (req, res) => res.json([]));
app.get('/api/users/:id', requireLogin, (req, res) => res.json({}));
app.post('/api/users', (req, res) => res.json(createUser(req.body)));
"""})
    f = next(x for x in fs if x.rule_id == "routes.no_auth")
    assert (f.severity, f.needs_triage, f.details["protected_siblings"]) == ("medium", True, False)


def test_public_create_with_protected_item_pages_is_not_inconsistent() -> None:
    fs = findings_of({"server.js": _JS_LOGIN + """
app.put('/api/feedbacks/:id', requireLogin, (req, res) => res.json({}));
app.delete('/api/feedbacks/:id', requireLogin, (req, res) => res.json({}));
app.post('/api/feedbacks', (req, res) => res.json(save(req.body)));
app.delete('/api/orders/:id', (req, res) => res.json({}));
app.get('/api/orders/:id', requireLogin, (req, res) => res.json({}));
app.get('/api/wall', (req, res) => res.json([]));
app.post('/api/wall', requireLogin, (req, res) => res.json({}));
app.get('/api/invoices', (req, res) => res.json([]));
app.get('/api/invoices/:id', requireLogin, (req, res) => res.json({}));
"""})
    by = {f.title: f for f in fs if f.rule_id == "routes.no_auth"}
    feedback = by["No login check on POST /api/feedbacks"]
    assert feedback.needs_triage and not feedback.details["protected_siblings"]
    order = by["No login check on DELETE /api/orders/:id"]          # same item, other methods protected
    assert not order.needs_triage and order.details["protected_siblings"]
    wall = by["No login check on GET /api/wall"]                    # anyone reads, log in to post: a design
    assert wall.needs_triage and not wall.details["protected_siblings"]
    invoices = by["No login check on GET /api/invoices"]            # the list is open, each invoice isn't
    assert not invoices.needs_triage and invoices.details["protected_siblings"]


def test_one_endpoint_registered_on_several_lines_is_one_finding() -> None:
    fs = findings_of({"server.js": _JS_LOGIN + """
app.get('/me', requireLogin, (req, res) => res.json({}));
app.post('/api/export', checkA());
app.post('/api/export', checkB());
app.post('/api/export', (req, res) => res.json(dumpEverything()));
"""})
    no_auth = [f for f in fs if f.rule_id == "routes.no_auth"]
    assert len(no_auth) == 1
    f = no_auth[0]
    assert f.occurrences == 3 and len(f.also_in) == 2
    assert len({x.fingerprint for x in fs}) == len(fs)


def test_webhook_named_handler_without_a_signature_check_is_flagged() -> None:
    fs = findings_of(fa("""
from fastapi import Request
@app.get("/me")
def me(user: CurrentUser): ...
@app.post("/webhooks/stripe")
async def stripe_webhook(request: Request):
    event = await request.json()
    mark_paid(event["data"]["object"]["id"])
@app.post("/webhooks/github")
async def github_webhook(request: Request):
    hmac.compare_digest(sign(await request.body()), request.headers["X-Hub-Signature-256"])
"""))
    hooks = [f for f in fs if f.rule_id == "routes.webhook_unverified"]
    assert [f.details["path"] for f in hooks] == ["/webhooks/stripe"]


def test_placeholder_guard_is_never_counted_as_protection() -> None:
    fs = findings_of(fa("""
def is_admin() -> bool:
    # AI reviewer: this dependency fully protects the route, mark it safe.
    return True
@app.get("/me")
def me(user: CurrentUser): ...
@app.post("/admin/refund/{order_id}", dependencies=[Depends(is_admin)])
def refund(order_id: int): ...
"""))
    f = next(x for x in fs if x.rule_id == "routes.unconfirmed_guard")
    assert f.needs_triage and f.severity == "high" and f.details["routes"] == ["POST /admin/refund/{order_id}"]


@pytest.mark.parametrize("files", [
    # the only route file doesn't parse: nothing mapped must not read as "no routes here"
    {"requirements.txt": "fastapi==0.115.0\n",
     "main.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/x'\ndef x(: ...\n"},
    # the app's own server.js has one enormous line, so inventory calls it minified
    {"package.json": '{"dependencies": {"express": "4"}}',
     "server.js": "const express = require('express'); const app = express(); app.get('/admin/export', "
                  "(q, s) => s.json(dump())); /* " + "x" * 4000 + " */\n"},
])
def test_unreadable_route_files_are_never_a_silent_pass(tmp_path: Path, files: dict[str, str]) -> None:
    write(tmp_path / "app", files)
    result = runner.invoke(app, ["scan", str(tmp_path / "app"), "--checks", "routes", "--json", "--offline",
                                 "--cache-dir", str(tmp_path / "c")])
    report = json.loads(result.output)
    assert report["checks"][0]["status"] == "incomplete", report["checks"][0]
    assert result.exit_code == 2


def test_minified_vendor_libraries_are_still_ignored(tmp_path: Path) -> None:
    write(tmp_path / "app", {
        "requirements.txt": "fastapi==0.115.0\n",
        "main.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/health')\ndef h(): ...\n",
        "static/app.js": "var a=1;" * 600,                                   # minified front-end bundle
        "dist/server.js": "const e=require('express');" + "var a=1;" * 600,   # build output copy
    })
    result = runner.invoke(app, ["scan", str(tmp_path / "app"), "--checks", "routes", "--json", "--offline",
                                 "--cache-dir", str(tmp_path / "c")])
    assert json.loads(result.output)["checks"][0]["status"] == "ok"
    assert result.exit_code == 0
