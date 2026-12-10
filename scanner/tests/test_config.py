"""Feature 9: configuration (CORS, security headers, debug mode, error details, Dockerfiles, exposed files)."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

from scanner.cli.main import app
from scanner.engine.appmodel.build import build_app_model
from scanner.engine.checks.config import check_config
from scanner.engine.config.files import dockerfile_issues, public_file_issues, strip_js_comments
from scanner.engine.inventory.classify import language_of
from scanner.shared.appmodel import AppModel
from scanner.shared.findings import Finding


def build(files: dict[str, str], configs: dict[str, str] | None = None, paths: list[str] | None = None) -> AppModel:
    src = {p: textwrap.dedent(t).lstrip("\n") for p, t in files.items()}
    nxt = ["."] if any(p.startswith("app/") for p in src) else []
    cfg = {p: textwrap.dedent(t).lstrip("\n") for p, t in (configs or {}).items()}
    return build_app_model([(p, language_of(p)) for p in src], src.get, ["."], next_roots=nxt,
                           configs={"tsconfig.json": '{"compilerOptions":{"paths":{"@/*":["./*"]}}}'},
                           config_texts=cfg, all_paths=paths or list(src) + list(cfg))


def found(files: dict[str, str], configs: dict[str, str] | None = None,
          paths: list[str] | None = None) -> list[Finding]:
    return check_config(build(files, configs, paths))


def rules(files: dict[str, str], configs: dict[str, str] | None = None) -> list[str]:
    return sorted(f"{f.rule_id.split('.', 1)[1]}:{f.severity}" for f in found(files, configs))


EXPRESS = """
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const app = express();
{body}
app.get('/', (req, res) => res.render('home'));
app.listen(3000);
"""


def ex(body: str) -> dict[str, str]:
    return {"server.js": EXPRESS.replace("{body}", textwrap.dedent(body))}


EXPRESS_CASES = [
    ("helmet_is_enough", "app.use(helmet());", []),
    ("cors_reflect_with_credentials", "app.use(helmet());\napp.use(cors({ origin: true, credentials: true }));",
     ["cors:high"]),
    ("cors_function_allow_all", "app.use(helmet());\napp.use(cors({ origin: (o, cb) => cb(null, true), credentials: true }));",
     ["cors:high"]),
    ("cors_allowlist_is_fine", "app.use(helmet());\napp.use(cors({ origin: ['https://app.example.com'], credentials: true }));",
     []),
    ("cors_default_is_low", "app.use(helmet());\napp.use(cors());", ["cors:low"]),
    ("manual_reflect_headers", """
     app.use(helmet());
     app.use((req, res, next) => {
       res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
       res.setHeader('Access-Control-Allow-Credentials', 'true');
       next();
     });
     """, ["cors:high"]),
    ("no_helmet", "", ["security_headers:low"]),
    ("helmet_commented_out", "/* app.use(helmet()); */\n// app.use(helmet.frameguard());", ["security_headers:low"]),
    ("helmet_partly", "app.use(helmet.noSniff());\napp.use(helmet.frameguard());", ["security_headers:low"]),
    ("errorhandler_always", "app.use(helmet());\nconst errorhandler = require('errorhandler');\napp.use(errorhandler());",
     ["debug_mode:medium"]),
    ("errorhandler_dev_only", "app.use(helmet());\nconst errorhandler = require('errorhandler');\n"
                              "if (process.env.NODE_ENV === 'development') {\n  app.use(errorhandler());\n}", []),
    ("stack_in_response", "app.use(helmet());\napp.use((err, req, res, next) => res.status(500).json({ error: err.stack }));",
     ["error_details:medium"]),
    ("stack_only_logged", "app.use(helmet());\napp.use((err, req, res, next) => { console.error(err.stack); "
                          "res.status(500).json({ error: 'Something went wrong' }); });", []),
    ("serve_index", "app.use(helmet());\nconst serveIndex = require('serve-index');\n"
                    "app.use('/ftp', serveIndex('ftp', { icons: true }));", ["directory_listing:medium"]),
    ("static_project_root", "app.use(helmet());\napp.use(express.static(__dirname));", ["exposed_files:high"]),
    ("static_public_is_fine", "app.use(helmet());\napp.use(express.static('public'));", []),
]


@pytest.mark.parametrize(("name", "body", "want"), EXPRESS_CASES, ids=[c[0] for c in EXPRESS_CASES])
def test_express_patterns(name: str, body: str, want: list[str]) -> None:
    assert rules(ex(body)) == want, name


def test_json_api_without_pages_skips_headers() -> None:
    code = "const express = require('express');\nconst app = express();\napp.get('/x', (q, r) => r.json({}));\n"
    assert rules({"api.js": code}) == []


def test_helper_building_diagnostics_is_sent() -> None:
    route = """
    import { NextResponse } from "next/server";
    async function getSystemDiagnostics() {
      return { nodeVersion: process.version, environment: process.env.NODE_ENV };
    }
    export async function POST(request: Request) {
      const diagnostics = await getSystemDiagnostics();
      return NextResponse.json({ error: "bad", diagnostics }, { status: 400 });
    }
    """
    fs_ = found({"app/api/export/route.ts": route}, {"next.config.ts": "export default { async headers() { return "
                 "[{ source: '/(.*)', headers: [{ key: 'X-Frame-Options', value: 'DENY' }] }] } };\n"})
    assert [(f.rule_id, f.location.line) for f in fs_] == [("config.error_details", 3)]


def test_next_rewrites_to_dot_paths_and_missing_headers() -> None:
    nc = """
    const nextConfig = {
      async rewrites() {
        return [
          { source: "/.git/:path*", destination: "/api/vcs/:path*" },
          { source: "/.mcp.json", destination: "/api/mcp-config" },
          { source: "/blog/:slug", destination: "/posts/:slug" },
        ];
      },
      productionBrowserSourceMaps: true,
    };
    export default nextConfig;
    """
    route = "export async function GET() { return Response.json({ ok: true }); }\n"
    got = sorted((f.rule_id, f.severity, f.location.line) for f in found({"app/api/x/route.ts": route},
                                                                         {"next.config.ts": nc}))
    assert got == [("config.debug_mode", "low", 9), ("config.exposed_files", "high", 4),
                   ("config.exposed_files", "high", 5), ("config.security_headers", "low", None)]


def test_next_middleware_headers_count() -> None:
    mw = """
    import { NextResponse } from "next/server";
    export function middleware() {
      const res = NextResponse.next();
      res.headers.set("Content-Security-Policy", "default-src 'self'");
      return res;
    }
    """
    route = "export async function GET() { return Response.json({ ok: true }); }\n"
    assert rules({"app/api/x/route.ts": route, "middleware.ts": mw}, {"next.config.js": "module.exports = {};\n"}) == []


# ================================================================================================ FastAPI
PY = """
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
import uvicorn

{body}

@app.get("/")
def root():
    return {{"ok": True}}
"""

PY_CASES = [
    ("cors_star_with_credentials", "app = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origins=['*'], "
                                   "allow_credentials=True)", ["cors:high"]),
    ("cors_regex_any", "app = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origin_regex='.*', "
                       "allow_credentials=True)", ["cors:high"]),
    ("cors_star_no_credentials", "app = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origins=['*'])",
     ["cors:low"]),
    ("cors_list_is_fine", "app = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origins=['https://a.example'], "
                          "allow_credentials=True)", []),
    ("debug_true", "app = FastAPI(debug=True)", ["debug_mode:medium"]),
    ("uvicorn_reload", "app = FastAPI()\nif __name__ == '__main__':\n    uvicorn.run(app, reload=True)",
     ["debug_mode:medium"]),
    ("static_root", "app = FastAPI()\napp.mount('/', StaticFiles(directory='.'), name='root')",
     ["exposed_files:high"]),
    ("static_dir_is_fine", "app = FastAPI()\napp.mount('/s', StaticFiles(directory='static'), name='s')", []),
]


@pytest.mark.parametrize(("name", "body", "want"), PY_CASES, ids=[c[0] for c in PY_CASES])
def test_fastapi_patterns(name: str, body: str, want: list[str]) -> None:
    assert rules({"app/main.py": PY.replace("{body}", body).replace("{{", "{").replace("}}", "}")}) == want, name


def test_fastapi_traceback_in_response() -> None:
    code = ("import traceback\nfrom fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/x')\ndef x():\n"
            "    try:\n        return 1 / 0\n    except Exception:\n        return {'error': traceback.format_exc()}\n")
    assert rules({"app/main.py": code}) == ["error_details:medium"]


# ================================================================================================ Dockerfiles
def _docker(text: str, path: str = "Dockerfile") -> list[tuple[str, int | None]]:
    return [(i.level, i.location.line) for i in dockerfile_issues(path, textwrap.dedent(text).lstrip("\n"))]


def test_dockerfile_root_and_user() -> None:
    assert _docker("FROM python:3.14\nCOPY . /app\nCMD [\"python\", \"app.py\"]\n") == [("root", 1)]
    assert _docker("FROM python:3.14\nRUN adduser app\nUSER app\n") == []
    assert _docker("FROM node:22-alpine\nUSER root\n") == [("root", 2)]
    assert _docker("FROM gcr.io/distroless/nodejs22-debian12:nonroot\n") == []


def test_dockerfile_multistage_only_last_stage_counts() -> None:
    text = """
    FROM node:22 AS build
    RUN npm ci
    FROM node:22-alpine
    COPY --from=build /app /app
    USER node
    """
    assert _docker(text) == []


def test_dockerfile_latest_and_arg_pins() -> None:
    assert ("latest", 1) in _docker("FROM node\nUSER node\n")
    assert ("latest", 1) in _docker("FROM node:latest\nUSER node\n")
    assert _docker("ARG V=22\nFROM node:${V}-alpine\nUSER node\n") == []
    assert _docker("FROM node:22@sha256:abc\nUSER node\n") == []


def test_dockerfile_secrets() -> None:
    got = _docker("FROM node:22\nCOPY .env /app/.env\nENV STRIPE_SECRET_KEY=sk_live_abcdef123456\n"
                  "ENV DATABASE_URL=file:/app/data/dev.db\nCOPY .env.example /app/\nUSER node\n")
    assert got == [("secret", 2), ("secret", 3)]


def test_test_images_are_skipped() -> None:
    assert _docker("FROM node\n", "frontend/Dockerfile.playwright") == []
    assert _docker("FROM node\n", "tests/Dockerfile") == []


def test_dockerfile_secret_is_masked() -> None:
    (i,) = [x for x in dockerfile_issues("Dockerfile", "FROM node:22\nUSER node\nENV API_TOKEN=abcdef123456789\n")]
    assert "abcdef123456789" not in i.evidence


# ================================================================================================ files
def test_public_folder_files() -> None:
    issues = public_file_issues(["public/app.js", "public/app.js.map", "static/js/main.js.map", "public/.env",
                                 "public/backup.sql", "src/app.js.map", "public/robots.txt"])
    got = sorted((i.rule, i.location.path) for i in issues)
    assert got == [("exposed_files", "public/.env"), ("exposed_files", "public/backup.sql"),
                   ("source_maps", "public/app.js.map")]


def test_comment_stripping_keeps_urls() -> None:
    code = "const u = 'https://x.example/a'; // app.use(helmet())\n/* serveIndex('x') */ ok();\n"
    out = strip_js_comments(code)
    assert "https://x.example/a" in out and "helmet" not in out and "serveIndex" not in out
    assert out.count("\n") == code.count("\n")


# ================================================================================================ CLI
def test_scan_config_check_and_map(tmp_path: Path) -> None:
    root = tmp_path / "a"
    root.mkdir()
    (root / "server.js").write_text(EXPRESS.replace("{body}", "app.use(cors({ origin: true, credentials: true }));"),
                                    encoding="utf-8")
    (root / "Dockerfile").write_text("FROM node:22\nCOPY . /app\nCMD [\"node\", \"server.js\"]\n", encoding="utf-8")
    r = CliRunner().invoke(app, ["scan", str(root), "--checks", "config", "--json"])
    rep = json.loads(r.output)
    assert r.exit_code == 1 and [c["name"] for c in rep["checks"]] == ["config"]
    assert {f["rule_id"] for f in rep["findings"]} == {"config.cors", "config.dockerfile", "config.security_headers"}
    mp = CliRunner().invoke(app, ["map", str(root)])
    assert "Configuration (3):" in mp.output and "CORS lets other websites read responses" in mp.output


# --- Windows line endings (regression: `\r` in evidence overwrote the start of table rows on a real terminal) ---

CRLF_SERVER = (
    "const express = require('express');\r\n"
    "const errorhandler = require('errorhandler');\r\n"
    "const app = express();\r\n"
    "app.get('/health', (req, res) => {\r\n"
    "  res.json({ ok: true, node: process.version });\r\n"
    "});\r\n"
    "app.use((err, req, res, next) => {\r\n"
    "  res.status(500).json({ message: err.message, stack: err.stack });\r\n"
    "});\r\n"
    "app.use(errorhandler());\r\n"
    "app.listen(3000);\r\n"
)


def test_crlf_evidence_is_the_whole_source_line() -> None:
    fs = found({"server.js": CRLF_SERVER})
    ev = {f.rule_id: [] for f in fs}
    for f in fs:
        ev[f.rule_id].append(f.evidence)
    assert all("\r" not in e and "\n" not in e for f in fs for e in [f.evidence])
    assert "res.json({ ok: true, node: process.version });" in ev["config.error_details"]
    assert "res.status(500).json({ message: err.message, stack: err.stack });" in ev["config.error_details"]
    assert ev["config.debug_mode"] == ["app.use(errorhandler());"]


def test_one_line_removes_cursor_moving_characters() -> None:
    from scanner.cli.main import one_line
    assert one_line("res) => {\r   res.json(x);\r });") == "res) => { res.json(x); });"
    assert one_line("a\tb\nc\x1b[2Kd") == "a b c [2Kd"
    assert one_line("plain text  stays") == "plain text  stays"


def test_scan_table_has_no_carriage_returns_on_crlf_files(tmp_path: Path) -> None:
    root = tmp_path / "app"
    root.mkdir()
    (root / "server.js").write_bytes(CRLF_SERVER.encode())
    (root / "package.json").write_bytes(b'{"dependencies":{"express":"4.21.0","errorhandler":"1.5.1"}}\r\n')
    r = CliRunner().invoke(app, ["scan", str(root), "--checks", "config"])
    assert "\r" not in r.output
    rows = [ln for ln in r.output.splitlines() if " config  " in ln and not ln.strip().startswith(("config", "Source"))]
    assert rows and all(ln.lstrip(" !?").split()[0] in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") for ln in rows)
    m = CliRunner().invoke(app, ["map", str(root)])
    assert "\r" not in m.output
