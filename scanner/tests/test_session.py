"""Feature 8: passwords, tokens and session cookies (login and session).

Each rule positive and negative, per language, on small real-looking files."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

from scanner.cli.main import app
from scanner.engine.appmodel.build import build_app_model
from scanner.engine.checks.routes import check_app, check_routes
from scanner.engine.checks.session import check_session
from scanner.engine.inventory.classify import language_of
from scanner.shared.appmodel import AppModel
from scanner.shared.findings import Finding


def build(files: dict[str, str]) -> AppModel:
    src = {p: textwrap.dedent(t).lstrip("\n") for p, t in files.items()}
    nxt = ["."] if any(p.startswith("app/") for p in src) else []
    return build_app_model([(p, language_of(p)) for p in src], src.get, ["."], next_roots=nxt,
                           configs={"tsconfig.json": '{"compilerOptions":{"paths":{"@/*":["./*"]}}}'})


def found(files: dict[str, str]) -> list[Finding]:
    return check_session(build(files))


def rules(files: dict[str, str]) -> list[str]:
    return sorted(f.rule_id.split(".", 1)[1] for f in found(files))


# ================================================================================================ JavaScript
JS_CASES: list[tuple[str, str, list[str]]] = [
    # --- password hashing
    ("md5_direct", """
     const crypto = require('crypto');
     function register(password) { return crypto.createHash('md5').update(password).digest('hex'); }
     """, ["weak_password_hash"]),
    ("sha256_cryptojs", """
     import CryptoJS from 'crypto-js';
     export const hashed = (password) => CryptoJS.SHA256(password).toString();
     """, ["weak_password_hash"]),
    ("md5_checksum_is_fine", """
     const crypto = require('crypto');
     function etag(body) { return crypto.createHash('md5').update(body).digest('hex'); }
     """, []),
    ("bcrypt_is_fine", """
     const bcrypt = require('bcrypt');
     async function register(password) { return bcrypt.hash(password, 12); }
     """, []),
    # --- plaintext
    ("plaintext_store", """
     const { User } = require('./models');
     async function signup(req, res) {
       const { email, password } = req.body;
       await User.create({ email, password });
       res.sendStatus(201);
     }
     """, ["plaintext_password"]),
    ("hashed_store_is_fine", """
     const bcrypt = require('bcrypt');
     const { User } = require('./models');
     async function signup(req, res) {
       let { email, password } = req.body;
       password = await bcrypt.hash(password, 12);
       await User.create({ email, password });
       res.sendStatus(201);
     }
     """, []),
    ("plaintext_compare_without_limit", """
     async function login(req, res) {
       const user = await db.users.findOne({ email: req.body.email });
       if (user.password !== req.body.password) return res.sendStatus(401);
       res.json({ ok: true });
     }
     """, ["no_rate_limit", "plaintext_password"]),
    # --- JWT
    ("jwt_word_secret", """
     const jwt = require('jsonwebtoken');
     const JWT_SECRET = process.env.JWT_SECRET || 'secret';
     module.exports.issue = (user) => jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '1h' });
     """, ["jwt_weak_secret"]),
    ("jwt_env_only_is_fine", """
     const jwt = require('jsonwebtoken');
     module.exports.issue = (user) => jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: '1h' });
     """, []),
    ("jwt_public_key_without_algorithms", """
     const jwt = require('jsonwebtoken');
     const publicKey = require('fs').readFileSync('jwt.pub', 'utf8');
     module.exports.check = (t) => jwt.verify(t, publicKey);
     """, ["jwt_algorithm"]),
    ("jwt_public_key_with_algorithms_is_fine", """
     const jwt = require('jsonwebtoken');
     const publicKey = require('fs').readFileSync('jwt.pub', 'utf8');
     module.exports.check = (t) => jwt.verify(t, publicKey, { algorithms: ['RS256'] });
     """, []),
    ("jwt_none_allowed", """
     const jwt = require('jsonwebtoken');
     module.exports.check = (t) => jwt.verify(t, process.env.KEY, { algorithms: ['HS256', 'none'] });
     """, ["jwt_algorithm"]),
    ("alg_from_token_header", """
     export function verifyPartner(token: string, key: string) {
       const [h] = token.split('.');
       const alg = JSON.parse(atob(h)).alg;
       if (alg === "RS256") return rsaVerify(token, key);
       else if (alg === "HS256") return hmacVerify(token, key);
     }
     """, ["jwt_algorithm"]),
    # --- cookies
    ("express_cookie_no_flags", """
     function login(req, res) { res.cookie('token', makeToken()); res.end(); }
     """, ["cookie_flags"]),
    ("express_cookie_good", """
     function login(req, res) {
       res.cookie('token', makeToken(), { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax' });
       res.end();
     }
     """, []),
    ("theme_cookie_is_not_session", "function f(req, res) { res.cookie('theme', 'dark'); res.end(); }\n", []),
    ("next_cookie_no_httponly", """
     import { cookies } from "next/headers";
     export async function setSession(token: string) {
       (await cookies()).set("session", token, { secure: true, sameSite: "lax" });
     }
     """, ["cookie_flags"]),
    # --- logs
    ("password_logged", """
     function login(req, res) {
       const { email, password } = req.body;
       console.log(`login ${email} with ${password}`);
       res.end();
     }
     """, ["password_in_logs"]),
    ("password_object_logged", """
     const logger = require('./logger');
     function login(req, res) { const { email, password } = req.body; logger.warn({ email, password }, 'login'); }
     """, ["password_in_logs"]),
    ("body_logged_on_login", """
     function login(req, res) { console.log(req.body); const ok = check(req.body.email, req.body.password); }
     """, ["password_in_logs"]),
    ("password_word_in_message_is_fine", """
     function reset(req, res) { console.log('password reset requested for', req.body.email); res.end(); }
     """, []),
    ("redacted_is_fine", """
     function login(req, res) { console.log({ email: req.body.email, password: '[redacted]' }); }
     """, []),
    # --- randomness
    ("math_random_reset_token", """
     function forgot(email) { const resetToken = Math.random().toString(36).slice(2); return save(email, resetToken); }
     """, ["weak_random"]),
    ("math_random_ui_is_fine", "export const width = () => `${Math.floor(Math.random() * 40) + 50}%`;\n", []),
    ("crypto_random_is_fine", """
     const crypto = require('crypto');
     function forgot() { const resetToken = crypto.randomBytes(32).toString('hex'); return resetToken; }
     """, []),
    ("lcg_gift_card", """
     function next(s) { return (Math.imul(s, 1103515245) + 12345) & 0x7fffffff; }
     export function generateGiftCardCode(seed) { let s = seed; s = next(s); return String(s); }
     """, ["weak_random"]),
    ("hash_of_time", """
     const md5 = (s) => s;
     function forgot(email) { const timestamp = Date.now(); const token = md5(email + timestamp); return token; }
     """, ["weak_random"]),
    # --- rate limits
    ("limiter_on_forwarded_header", """
     const rateLimit = require('express-rate-limit');
     const limiter = rateLimit({ windowMs: 60000, max: 5, keyGenerator: (req) => req.headers['x-forwarded-for'] });
     """, ["rate_limit_bypass"]),
]


@pytest.mark.parametrize(("name", "code", "want"), JS_CASES, ids=[c[0] for c in JS_CASES])
def test_js_patterns(name: str, code: str, want: list[str]) -> None:
    assert rules({"lib/auth.js" if "import " not in code else "lib/auth.ts": code}) == want, name


def test_hash_helper_used_for_passwords_elsewhere() -> None:
    files = {
        "lib/server-auth.ts": """
        import crypto from "crypto";
        export function hashMD5(text: string) { return crypto.createHash("md5").update(text).digest("hex"); }
        """,
        "app/api/login/route.ts": """
        import { hashMD5 } from "@/lib/server-auth";
        export async function POST(request: Request) {
          const { email, password } = await request.json();
          const hashed = hashMD5(password);
          return Response.json({ hashed });
        }
        """}
    (f,) = [f for f in found(files) if f.rule_id == "auth.weak_password_hash"]
    assert f.location.path == "lib/server-auth.ts" and f.severity == "high" and "route.ts" in f.evidence


def test_jwt_secret_is_masked_and_critical() -> None:
    (f,) = found({"lib/jwt.js": JS_CASES[7][1]})
    assert f.severity == "critical" and "secret" not in f.evidence.lower().replace("****", "")
    assert f.cwe == ["CWE-321", "CWE-798"]


def test_strong_literal_jwt_key_is_medium() -> None:
    code = ("const jwt = require('jsonwebtoken');\n"
            "module.exports.issue = (u) => jwt.sign({ id: u }, 'n7Kq2xV9pL4mR8sT1wY6zB3cF5hJ0dGaQe');\n")
    (f,) = found({"lib/jwt.js": code})
    assert f.rule_id == "auth.jwt_weak_secret" and f.severity == "medium"


def test_session_fixation_and_regenerate() -> None:
    bad = """
    function SessionHandler() {
      this.login = (req, res) => {
        check(req.body, (err, user) => {
          // fix: req.session.regenerate(() => { ... })
          req.session.userId = user._id;
          res.redirect('/');
        });
      };
      this.signup = (req, res) => {
        req.session.regenerate(() => { req.session.userId = 'x'; res.redirect('/'); });
      };
    }
    """
    fs_ = found({"routes/session.js": bad})
    assert [(f.rule_id, f.location.line) for f in fs_] == [("auth.session_fixation", 5)]


def test_commented_out_fix_is_not_a_fix() -> None:
    code = """
    const users = db.collection('users');
    function addUser(userName, password, cb) {
      const user = {
        userName,
        password // received from the request
        /* fix: password: bcrypt.hashSync(password, bcrypt.genSaltSync()) */
      };
      users.insert(user, cb);
    }
    """
    assert rules({"data/user-dao.js": code}) == ["plaintext_password"]


def test_model_setter_that_hashes_means_not_plaintext() -> None:
    files = {
        "models/user.js": """
        const { Model } = require('sequelize');
        class User extends Model {}
        User.init({ password: { type: 'STRING', set (clear) { this.setDataValue('password', hash(clear)) } } });
        module.exports = { User };
        """,
        "routes/signup.js": """
        const { User } = require('../models/user');
        async function signup(req, res) { await User.create({ email: req.body.email, password: req.body.password }); }
        """}
    assert rules(files) == []


def test_frontend_code_is_not_checked_for_storage() -> None:
    code = "export function save(model) { return this.userService.save({ password: model.password }); }\n"
    assert rules({"frontend/src/app/register.component.ts": code}) == []


def test_express_session_csrf_and_secure_flag() -> None:
    server = """
    const express = require('express');
    const session = require('express-session');
    const app = express();
    app.use(session({ secret: process.env.S, resave: false, saveUninitialized: false }));
    app.post('/transfer', (req, res) => res.send('ok'));
    app.listen(3000);
    """
    assert rules({"server.js": server}) == ["cookie_flags", "csrf"]
    safe = server.replace("saveUninitialized: false }", "saveUninitialized: false, cookie: { secure: true, "
                                                        "sameSite: 'lax' } }")
    assert rules({"server.js": safe}) == []
    with_csurf = server.replace("const app = express();", "const csrf = require('csurf');\nconst app = express();")
    assert rules({"server.js": with_csurf}) == ["cookie_flags"]


def test_no_rate_limit_low_and_triage() -> None:
    code = """
    const bcrypt = require('bcrypt');
    async function login(req, res) {
      const user = await Users.findOne({ email: String(req.body.email) });
      if (!user || !(await bcrypt.compare(req.body.password, user.password))) return res.sendStatus(401);
      res.json({ ok: true });
    }
    """
    (f,) = found({"routes/login.js": code})
    assert f.rule_id == "auth.no_rate_limit" and f.severity == "low" and f.needs_triage
    limited = "const rateLimit = require('express-rate-limit');\n" + code
    assert rules({"routes/login.js": limited}) == []


# ================================================================================================ Python
PY_CASES: list[tuple[str, str, list[str]]] = [
    ("md5_password", "import hashlib\n\ndef hash_pw(password: str) -> str:\n"
                     "    return hashlib.md5(password.encode()).hexdigest()\n", ["weak_password_hash"]),
    ("sha256_file_is_fine", "import hashlib\n\ndef digest(data: bytes) -> str:\n"
                            "    return hashlib.sha256(data).hexdigest()\n", []),
    ("jwt_literal", "import jwt\n\nSECRET_KEY = 'changeme'\n\ndef make(sub):\n"
                    "    return jwt.encode({'sub': sub}, SECRET_KEY, algorithm='HS256')\n", ["jwt_weak_secret"]),
    ("jwt_env_fallback", "import os\nimport jwt\n\ndef make(sub):\n"
                         "    return jwt.encode({'sub': sub}, os.getenv('JWT_KEY', 'dev-secret'), algorithm='HS256')\n",
     ["jwt_weak_secret"]),
    ("jwt_settings_is_fine", "import jwt\nfrom app.config import settings\n\ndef make(sub):\n"
                             "    return jwt.encode({'sub': sub}, settings.SECRET_KEY, algorithm='HS256')\n", []),
    ("jwt_none", "import jwt\n\ndef read(t, k):\n    return jwt.decode(t, k, algorithms=['HS256', 'none'])\n",
     ["jwt_algorithm"]),
    ("cookie_defaults", "def login(response, token):\n    response.set_cookie('session', token)\n", ["cookie_flags"]),
    ("cookie_good", "def login(response, token):\n"
                    "    response.set_cookie('session', token, httponly=True, secure=True, samesite='lax')\n", []),
    ("log_password", "import logging\nlogger = logging.getLogger(__name__)\n\ndef login(username, password):\n"
                     "    logger.info(f'login {username} {password}')\n", ["password_in_logs"]),
    ("random_otp", "import random\n\ndef send():\n    otp = ''.join(random.choices('0123456789', k=6))\n"
                   "    return otp\n", ["weak_random"]),
    ("secrets_otp_is_fine", "import secrets\n\ndef send():\n    otp = f'{secrets.randbelow(10**6):06d}'\n"
                            "    return otp\n", []),
]


@pytest.mark.parametrize(("name", "code", "want"), PY_CASES, ids=[c[0] for c in PY_CASES])
def test_python_patterns(name: str, code: str, want: list[str]) -> None:
    assert rules({"app/auth.py": code}) == want, name


def test_python_plaintext_only_for_table_models() -> None:
    models = ("from sqlmodel import SQLModel, Field\n\nclass User(SQLModel, table=True):\n"
              "    id: int | None = Field(default=None, primary_key=True)\n    password: str\n\n"
              "class UserCreate(SQLModel):\n    password: str\n")
    code = ("from app.models import User, UserCreate\n\ndef signup(body: UserCreate, session):\n"
            "    session.add(User(password=body.password))\n\ndef dto(body):\n"
            "    return UserCreate(password=body.password)\n")
    fs_ = found({"app/models.py": models, "app/crud.py": code})
    assert [(f.rule_id, f.location.line) for f in fs_] == [("auth.plaintext_password", 4)]


# ================================================================================================ wiring / output
DEMO = {"server.js": """
const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
const JWT_SECRET = process.env.JWT_SECRET || 'secret';
app.get('/me', (req, res) => res.json(jwt.verify(req.headers.authorization, JWT_SECRET)));
app.post('/login', (req, res) => { res.cookie('token', jwt.sign({ id: 1 }, JWT_SECRET)); res.end(); });
app.listen(3000);
"""}


def test_route_rules_unchanged_and_check_app_adds_session() -> None:
    m = build(DEMO)
    assert not [f for f in check_routes(m) if f.rule_id.startswith("auth.")]
    assert {f.rule_id for f in check_app(m) if f.rule_id.startswith("auth.")} == {"auth.jwt_weak_secret",
                                                                                 "auth.cookie_flags"}


def _write(root: Path, files: dict[str, str]) -> None:
    for p, t in files.items():
        (root / p).parent.mkdir(parents=True, exist_ok=True)
        (root / p).write_text(textwrap.dedent(t), encoding="utf-8")


def test_scan_auth_check_and_map_section(tmp_path: Path) -> None:
    _write(tmp_path / "a", DEMO)
    r = CliRunner().invoke(app, ["scan", str(tmp_path / "a"), "--checks", "auth", "--json"])
    rep = json.loads(r.output)
    assert r.exit_code == 1 and rep["checks"][0]["name"] == "auth"
    assert {f["check"] for f in rep["findings"]} == {"auth"}
    only_routes = CliRunner().invoke(app, ["scan", str(tmp_path / "a"), "--checks", "routes", "--json"])
    assert not [f for f in json.loads(only_routes.output)["findings"] if f["rule_id"].startswith("auth.")]
    mp = CliRunner().invoke(app, ["map", str(tmp_path / "a")])
    assert "Login & session (2):" in mp.output and "JWT signing key in the code" in mp.output
    js = json.loads(CliRunner().invoke(app, ["map", str(tmp_path / "a"), "--json"]).output)
    assert {i["rule"] for i in js["auth_issues"]} == {"jwt_weak_secret", "cookie_flags"}
    assert "'secret'" not in mp.output and "secret'" not in json.dumps(js["auth_issues"])


def test_inventory_regression_security_py_is_source() -> None:
    """Feature 1 classified any file named security / history / license as docs, so app/security.py (password
    hashing and JWT helpers) was never read by any check. Fixed in the Feature 8 build; docs stay docs."""
    from scanner.engine.inventory.classify import role_of as classify_role
    assert classify_role("app/security.py") == "source"
    assert classify_role("src/lib/history.ts") == "source"
    assert classify_role("SECURITY.md") == "docs"
    assert classify_role("LICENSE") == "docs"
    assert classify_role("CHANGES.txt") == "docs"
