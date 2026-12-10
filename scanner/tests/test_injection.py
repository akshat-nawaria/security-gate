"""Feature 7: request values reaching dangerous calls (injection).

Each sink kind with the unsafe forms (raw, template, concatenation, helper, ternary) and the protections that work
and don't work for it, per framework (Express, Next.js routes / actions / pages / client code, FastAPI)."""

from __future__ import annotations

import json
import textwrap

import pytest
from typer.testing import CliRunner

from scanner.cli.main import app
from scanner.engine.appmodel.build import build_app_model
from scanner.engine.checks.routes import check_routes
from scanner.engine.inventory.classify import language_of
from scanner.shared.appmodel import AppModel
from scanner.shared.findings import Finding


def build(files: dict[str, str]) -> AppModel:
    src = {p: textwrap.dedent(t).lstrip("\n") for p, t in files.items()}
    nxt = ["."] if any(p.startswith("app/") for p in src) else []
    return build_app_model([(p, language_of(p)) for p in src], src.get, ["."], next_roots=nxt,
                           configs={"tsconfig.json": '{"compilerOptions":{"paths":{"@/*":["./*"]}}}'})


def inj(m: AppModel) -> list[Finding]:
    return [f for f in check_routes(m) if f.rule_id.startswith("injection.")]


def kinds(m: AppModel) -> list[str]:
    return sorted(f.rule_id.split(".", 1)[1] for f in inj(m))


# ================================================================================================ Express patterns
EXPRESS_HEAD = """
const express = require('express');
const { exec, execFile, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const axios = require('axios');
const libxmljs = require('libxmljs');
const db = require('./db');
const Users = require('./models/users');
const API_BASE = process.env.API_BASE;
const ALLOWED_HOSTS = ['api.example.com'];
const app = express();
app.use(express.json());
"""


def express(body: str, method: str = "get", extra: str = "") -> AppModel:
    code = EXPRESS_HEAD + extra + f"\napp.{method}('/x', async (req, res) => {{\n{textwrap.indent(body, '  ')}\n}});\n" \
        "app.listen(3000);\n"
    return build({"server.js": code})


EXPRESS_CASES = [
    # --- SQL
    ("sql_concat", "db.query('SELECT * FROM t WHERE id = ' + req.query.id);", ["sql"]),
    ("sql_template", "db.query(`SELECT * FROM t WHERE name = '${req.query.q}'`);", ["sql"]),
    ("sql_params", "db.query('SELECT * FROM t WHERE id = ?', [req.query.id]);", []),
    ("sql_number", "db.query('SELECT * FROM t WHERE id = ' + Number(req.query.id));", []),
    ("sql_parseint", "const id = parseInt(req.query.id, 10);\ndb.query(`SELECT * FROM t WHERE id = ${id}`);", []),
    ("sql_through_vars", "const q = req.query.q.trim().toLowerCase();\nconst s = `SELECT * FROM t WHERE n = '${q}'`;\n"
                         "db.query(s);", ["sql"]),
    ("sql_ternary", "const v = req.query.a ? req.query.a : 'x';\ndb.query(`SELECT ${v}`);", ["sql"]),
    ("sql_allowlist_refuses", "const s = req.query.sort;\nif (!['name', 'date'].includes(s)) return res.status(400).end();"
                              "\ndb.query(`SELECT * FROM t ORDER BY ${s}`);", []),
    ("sql_denylist_is_not_protection", "const q = req.query.q;\nif (isBad(q)) return res.status(400).end();\n"
                                       "db.query(`SELECT * FROM t WHERE n = '${q}'`);", ["sql"]),
    ("sql_quote_doubling", "const q = req.query.q;\ndb.query(`SELECT * FROM t WHERE n = '${q.replace(/'/g, \"''\")}'`);",
     []),
    ("sql_check_that_only_logs", "const q = req.query.q;\nif (q.includes(\"'\")) { console.log('odd'); }\n"
                                 "db.query(`SELECT * FROM t WHERE n = '${q}'`);", ["sql"]),
    ("sql_header", "db.query(`INSERT INTO logs VALUES ('${req.headers['user-agent']}')`);", ["sql"]),
    ("sql_cookie", "db.query(`SELECT * FROM s WHERE token = '${req.cookies.sid}'`);", ["sql"]),
    ("sql_equality_refuses", "const t = req.query.t;\nif (t !== 'a' && t !== 'b') return res.sendStatus(400);\n"
                             "db.query(`SELECT * FROM ${t}`);", []),
    ("sql_regex_allowlist", "const t = req.query.t;\nif (!/^[a-z0-9_]+$/.test(t)) return res.sendStatus(400);\n"
                            "db.query(`SELECT * FROM ${t}`);", []),
    # --- NoSQL
    ("nosql_operator_object", "const u = await Users.findOne({ name: req.body.name });\nres.json(u);", ["nosql"]),
    ("nosql_string_cast", "const u = await Users.findOne({ name: String(req.body.name) });\nres.json(u);", []),
    ("nosql_path_param_is_a_string", "const u = await Users.findOne({ _id: req.params.id });\nres.json(u);", []),
    ("nosql_typeof_refuses", "const { name } = req.body;\nif (typeof name !== 'string') return res.sendStatus(400);\n"
                             "res.json(await Users.findOne({ name }));", []),
    ("nosql_eq_wrapper", "res.json(await Users.findOne({ name: { $eq: req.body.name } }));", []),
    ("nosql_whole_filter", "res.json(await Users.find(req.query));", ["nosql"]),
    ("nosql_where_string", "res.json(await Users.find({ $where: 'this.age > ' + req.query.age }));", ["nosql"]),
    ("nosql_where_number", "res.json(await Users.find({ $where: 'this.age > ' + Number(req.query.age) }));", []),
    # --- command
    ("cmd_exec", "exec('ls ' + req.query.dir, (e, out) => res.send(out));", ["command"]),
    ("cmd_execfile_args", "execFile('ls', [req.query.dir], (e, out) => res.send(out));", []),
    ("cmd_execfile_program", "execFile(req.query.prog, [], (e, out) => res.send(out));", ["command"]),
    ("cmd_spawn_shell", "spawn('ls', [req.query.dir], { shell: true });", ["command"]),
    ("cmd_number", "exec('sleep ' + Number(req.query.n));", []),
    # --- code
    ("code_eval", "res.json(eval(req.body.expr));", ["code"]),
    ("code_new_function", "const f = new Function('return ' + req.body.f);\nres.json(f());", ["code"]),
    ("code_server_value", "const a = Math.floor(Math.random() * 10);\nres.json(eval('1 + ' + a));", []),
    # --- path
    ("path_join", "fs.readFile(path.join(__dirname, 'files', req.query.name), (e, d) => res.send(d));", ["path"]),
    ("path_basename", "fs.readFile(path.join(__dirname, 'files', path.basename(req.query.name)), (e, d) => res.send(d));",
     []),
    ("path_dotdot_refused", "const n = req.query.name;\nif (n.includes('..')) return res.status(400).end();\n"
                            "fs.readFile(path.join(__dirname, n), (e, d) => res.send(d));", []),
    ("path_dotdot_check_wrong_way", "const n = req.query.name;\nif (!n.includes('..')) return res.status(400).end();\n"
                                    "fs.readFile(path.join(__dirname, n), (e, d) => res.send(d));", ["path"]),
    ("path_sendfile_root", "res.sendFile(req.query.f, { root: 'public' });", []),
    ("path_sendfile_resolve", "res.sendFile(path.resolve('public/' + req.query.f));", ["path"]),
    ("path_fixed", "fs.readFile('/etc/app.conf', (e, d) => res.send(d));", []),
    ("path_positive_check", "const f = req.params.file;\nif (!f.includes('/')) { res.sendFile(path.resolve('ftp/', f)); }"
                            "\nelse { res.status(403).end(); }", []),
    # --- SSRF
    ("ssrf_axios", "const r = await axios.get(req.query.url);\nres.send(r.data);", ["ssrf"]),
    ("ssrf_fixed_host", "const r = await axios.get(`https://api.example.com/items/${req.query.id}`);\nres.send(r.data);",
     []),
    ("ssrf_fixed_base_var", "const r = await fetch(`${API_BASE}/items/${req.query.id}`);\nres.send(await r.text());", []),
    ("ssrf_scheme_only_check", "const u = req.query.url;\nif (!u.startsWith('https://')) return res.sendStatus(400);\n"
                               "res.send(await (await fetch(u)).text());", ["ssrf"]),
    ("ssrf_host_allowlist", "const u = new URL(req.query.url);\nif (!ALLOWED_HOSTS.includes(u.hostname)) "
                            "return res.sendStatus(400);\nres.send(await (await fetch(u)).text());", []),
    ("ssrf_host_injection_without_slash", "const r = await fetch(`https://api.example.com${req.query.p}`);\n"
                                          "res.send(await r.text());", ["ssrf"]),
    # --- redirect
    ("redirect_raw", "res.redirect(req.query.next);", ["redirect"]),
    ("redirect_fixed_prefix", "res.redirect('/profile/' + req.query.tab);", []),
    ("redirect_slash_only_prefix", "res.redirect('/' + req.query.p);", ["redirect"]),
    ("redirect_good_check", "const n = req.query.next;\nif (n.startsWith('/') && !n.startsWith('//')) "
                            "return res.redirect(n);\nres.redirect('/');", []),
    ("redirect_status_first", "res.redirect(302, req.query.next);", ["redirect"]),
    # --- XXE
    ("xxe_noent", "const doc = libxmljs.parseXmlString(req.body.xml, { noent: true });\nres.send(doc.toString());",
     ["xxe"]),
    ("xxe_off", "const doc = libxmljs.parseXmlString(req.body.xml, { noent: false });\nres.send(doc.toString());", []),
]


@pytest.mark.parametrize(("name", "body", "want"), EXPRESS_CASES, ids=[c[0] for c in EXPRESS_CASES])
def test_express_patterns(name: str, body: str, want: list[str]) -> None:
    assert kinds(express(body)) == want, name


def test_redirect_on_post_is_not_reported() -> None:
    assert kinds(express("res.redirect(req.body.next);", method="post")) == []


def test_weak_redirect_allowlist_needs_triage() -> None:
    extra = "const ALLOW = ['https://github.com/me'];\n" \
            "function isRedirectAllowed(u) { let ok = false; for (const a of ALLOW) { ok = ok || u.includes(a) } " \
            "return ok }\n"
    m = express("const to = req.query.to;\nif (isRedirectAllowed(to)) { res.redirect(to) } else { res.sendStatus(406) }",
                extra=extra)
    (f,) = inj(m)
    assert f.rule_id == "injection.redirect" and f.needs_triage and f.severity == "medium"
    assert "includes()" in f.explanation


def test_strict_allowlist_helper_counts() -> None:
    extra = "const HOSTS = ['github.com'];\n" \
            "function isRedirectAllowed(u) { return HOSTS.includes(new URL(u).hostname) }\n"
    m = express("const to = req.query.to;\nif (!isRedirectAllowed(to)) return res.sendStatus(406);\nres.redirect(to);",
                extra=extra)
    assert kinds(m) == []


def test_helper_followed_with_argument_mapping() -> None:
    extra = "function runSql(text) { return db.query(text); }\nfunction safe(text) { return db.query('SELECT 1'); }\n"
    m = express("runSql(`SELECT * FROM t WHERE n = '${req.query.q}'`);\nsafe(req.query.q);", extra=extra)
    (f,) = inj(m)
    assert f.rule_id == "injection.sql" and f.details["via"] == "runSql"


def test_helper_return_value_keeps_taint() -> None:
    extra = "function clean(s) { return s.trim(); }\n"
    assert kinds(express("db.query(`SELECT '${clean(req.query.q)}'`);", extra=extra)) == ["sql"]


def test_helper_that_converts_to_number_protects() -> None:
    extra = "function toId(s) { return parseInt(s, 10); }\n"
    assert kinds(express("db.query(`SELECT * FROM t WHERE id = ${toId(req.query.id)}`);", extra=extra)) == []


def test_unreadable_escape_helper_needs_triage() -> None:
    m = build({"server.js": EXPRESS_HEAD + "const { escapeSql } = require('some-lib');\n"
               "app.get('/x', (req, res) => { db.query(`SELECT '${escapeSql(req.query.q)}'`); });\n"})
    (f,) = inj(m)
    assert f.needs_triage and f.severity == "medium" and "escapeSql" in f.explanation


def test_destructured_request_param() -> None:
    code = EXPRESS_HEAD + "function search() { return ({ query }, res) => { db.query('SELECT ' + query.q); }; }\n" \
        "app.get('/s', search());\n"
    assert kinds(build({"server.js": code})) == ["sql"]


def test_xxe_helper_with_entities_on() -> None:
    xml = """
    export async function parseXml(data) {
      const option = libxml2.ParseOption.XML_PARSE_NOENT;
      return libxml2.XmlDocument.fromString(data, { option });
    }
    """
    server = EXPRESS_HEAD + "const { parseXml } = require('./xml');\n" \
        "function handleXml({ file }, res, next) { parseXml(file.buffer.toString()).then(x => next()); }\n" \
        "function done(req, res) { res.send('ok'); }\n" \
        "app.post('/upload', handleXml, done);\n"
    m = build({"server.js": server, "xml.js": xml})
    (f,) = inj(m)
    assert f.rule_id == "injection.xxe" and f.details["sources"][0]["source"] == "upload"   # type: ignore[index]


def test_middleware_in_chain_is_read() -> None:
    server = EXPRESS_HEAD + "function load(req, res, next) { db.query('SELECT ' + req.query.q); next(); }\n" \
        "app.get('/m', load, (req, res) => res.send('ok'));\n"
    assert kinds(build({"server.js": server})) == ["sql"]


def test_callback_style_dao_helper() -> None:
    dao = """
    function ItemsDAO(db) {
      const col = db.collection('items');
      this.byThreshold = (userId, threshold, cb) => {
        col.find({ $where: `this.userId == ${userId} && this.v > ${threshold}` }).toArray(cb);
      };
    }
    module.exports = { ItemsDAO };
    """
    server = EXPRESS_HEAD + "const { ItemsDAO } = require('./dao');\nconst items = new ItemsDAO(db);\n" \
        "app.get('/items/:userId', (req, res) => { const { userId } = req.params;\n" \
        "  items.byThreshold(parseInt(userId), req.query.threshold, (e, r) => res.json(r)); });\n"
    m = build({"server.js": server, "dao.js": dao})
    fs_ = inj(m)
    assert [f.rule_id for f in fs_] == ["injection.nosql"]
    assert {s["name"] for s in fs_[0].details["sources"]} == {"threshold"}  # type: ignore[index,union-attr]


# ================================================================================================ Next.js
def test_next_query_into_raw_sql_and_tagged_template() -> None:
    m = build({"app/api/search/route.ts": """
    import { prisma } from "@/lib/prisma";
    export async function GET(request: Request) {
      const { searchParams } = new URL(request.url);
      const q = searchParams.get("q") ?? "";
      const bad = await prisma.$queryRawUnsafe(`SELECT * FROM p WHERE name LIKE '%${q}%'`);
      const good = await prisma.$queryRaw`SELECT * FROM p WHERE name LIKE ${"%" + q + "%"}`;
      return Response.json({ bad, good });
    }
    """})
    (f,) = inj(m)
    assert f.rule_id == "injection.sql" and f.location.line == 5 and f.severity == "high" and not f.needs_triage
    assert f.details["sources"] == [{"source": "query", "name": "q", "line": 3}]


def test_next_header_source_and_server_generated_value() -> None:
    m = build({"app/api/track/route.ts": """
    import { prisma } from "@/lib/prisma";
    export async function POST(request: Request) {
      const ip = request.headers.get("x-forwarded-for") || "unknown";
      const id = crypto.randomUUID();
      await prisma.$executeRawUnsafe(`INSERT INTO v (id, ip) VALUES ('${id}', '${ip}')`);
      await prisma.$queryRawUnsafe(`SELECT * FROM v WHERE id = '${id}'`);
      return Response.json({});
    }
    """})
    (f,) = inj(m)
    assert f.location.line == 5 and f.details["sources"][0]["source"] == "header"  # type: ignore[index]


def test_next_zod_types_decide() -> None:
    files = {
        "lib/schemas.ts": """
        import { z } from "zod";
        export const searchSchema = z.object({ q: z.string().max(100), sort: z.enum(["name", "price"]) });
        """,
        "lib/validation.ts": """
        export function parseQuery(params, schema) {
          const result = schema.safeParse(Object.fromEntries(params));
          if (!result.success) return { success: false };
          return { success: true, data: result.data };
        }
        """,
        "app/api/p/route.ts": """
        import { prisma } from "@/lib/prisma";
        import { parseQuery } from "@/lib/validation";
        import { searchSchema } from "@/lib/schemas";
        export async function GET(request: Request) {
          const { searchParams } = new URL(request.url);
          const parsed = parseQuery(searchParams, searchSchema);
          if (!parsed.success) return Response.json({}, { status: 400 });
          const { q, sort } = parsed.data;
          await prisma.$queryRawUnsafe(`SELECT * FROM p ORDER BY ${sort}`);
          await prisma.$queryRawUnsafe(`SELECT * FROM p WHERE n = '${q}'`);
          return Response.json({});
        }
        """}
    (f,) = inj(build(files))
    assert f.location.line == 10 and f.details["sources"][0]["name"] == "q"  # type: ignore[index]


def test_next_body_via_parse_helper_taking_the_request() -> None:
    files = {
        "lib/body.ts": """
        export async function parseBody(request, schema) {
          const raw = await request.text();
          const result = schema.safeParse(JSON.parse(raw));
          return { success: result.success, data: result.data };
        }
        """,
        "app/api/support/route.ts": """
        import { parseBody } from "@/lib/body";
        import { z } from "zod";
        const schema = z.object({ url: z.string() });
        export async function POST(request: Request) {
          const parsed = await parseBody(request, schema);
          const r = await fetch(parsed.data.url);
          return Response.json({ text: await r.text() });
        }
        """}
    (f,) = inj(build(files))
    assert f.rule_id == "injection.ssrf" and f.details["sources"][0]["source"] == "body"  # type: ignore[index]


def test_next_cookie_into_file_read() -> None:
    m = build({"app/api/theme/route.ts": """
    import { cookies } from "next/headers";
    import { readFile } from "fs/promises";
    export async function GET() {
      const theme = (await cookies()).get("theme")?.value ?? "light";
      return new Response(await readFile(`./themes/${theme}.css`));
    }
    """})
    assert kinds(m) == ["path"]


def test_next_redirects_same_site_and_open() -> None:
    m = build({"app/auth/callback/route.ts": """
    import { NextResponse } from "next/server";
    export async function GET(request: Request) {
      const url = new URL(request.url);
      const next = url.searchParams.get("next");
      if (!next) return NextResponse.redirect(`${url.origin}/account`);
      if (next === "home") return NextResponse.redirect(new URL("/login", request.url));
      return NextResponse.redirect(next);
    }
    """})
    (f,) = inj(m)
    assert f.rule_id == "injection.redirect" and f.location.line == 7 and f.severity == "medium"


def test_next_server_action_command_and_no_redirect() -> None:
    m = build({"app/actions.ts": """
    'use server'
    import { exec } from "child_process";
    import { redirect } from "next/navigation";
    export async function convert(name: string) {
      exec(`convert ${name} out.png`);
    }
    export async function goTo(path: string) {
      redirect(path);
    }
    """})
    (f,) = inj(m)
    assert f.rule_id == "injection.command" and f.severity == "critical"
    assert f.details["sources"][0]["source"] == "action_arg"  # type: ignore[index]


def test_next_page_redirect_from_search_params() -> None:
    m = build({"app/go/page.tsx": """
    import { redirect } from "next/navigation";
    export default async function Page({ searchParams }: { searchParams: Promise<{ to?: string }> }) {
      const { to } = await searchParams;
      redirect(to ?? "/");
    }
    """})
    assert kinds(m) == ["redirect"]


def test_admin_only_route_keeps_severity_and_says_so() -> None:
    files = {
        "lib/auth.ts": """
        export function withAdminAuth(handler) {
          return async (request, ctx) => {
            const user = await getUser(request);
            if (!user || user.role !== "ADMIN") return Response.json({}, { status: 403 });
            return handler(request, ctx, user);
          };
        }
        """,
        "app/api/admin/reviews/route.ts": """
        import Database from "better-sqlite3";
        import { withAdminAuth } from "@/lib/auth";
        export const GET = withAdminAuth(async (request: Request) => {
          const author = new URL(request.url).searchParams.get("author");
          const db = new Database("x.db");
          db.exec(`SELECT * FROM reviews WHERE author = '${author}'`);
          return Response.json({});
        });
        """}
    (f,) = inj(build(files))
    assert f.severity == "high" and f.details["admin_only"] is True and "Only admins" in f.explanation
    assert "admin-only route" in f.title


def test_client_side_redirect_narrow() -> None:
    bad = """
    "use client";
    import { useSearchParams, useRouter } from "next/navigation";
    export default function LoginForm() {
      const searchParams = useSearchParams();
      const redirect = searchParams.get("redirect");
      const onDone = () => { if (redirect) { window.location.href = redirect; } };
      return null;
    }
    """
    good = """
    "use client";
    import { useSearchParams, useRouter } from "next/navigation";
    export default function Other() {
      const router = useRouter();
      const next = useSearchParams().get("next") ?? "/";
      const go = () => { if (next.startsWith("/") && !next.startsWith("//")) router.push(next); };
      const home = () => router.push(`/profile/${next}`);
      return null;
    }
    """
    m = build({"app/login/LoginForm.tsx": bad, "app/other/Other.tsx": good})
    fs_ = inj(m)
    assert [(f.rule_id, f.location.path, f.location.line) for f in fs_] == [
        ("injection.redirect", "app/login/LoginForm.tsx", 6)]
    assert fs_[0].details["client_side"] is True and fs_[0].severity == "medium"


# ================================================================================================ FastAPI
FASTAPI_HEAD = """
import os
import subprocess
from enum import Enum
from typing import Literal
import httpx
import yaml
from fastapi import FastAPI, Header
from fastapi.responses import FileResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy import text
from app.deps import SessionDep, cursor

app = FastAPI()
BASE = "/srv/files"


class Color(str, Enum):
    red = "red"


class Note(BaseModel):
    title: str
    count: int

"""

PY_CASES = [
    ("sql_fstring_text", "@app.get('/s')\ndef s(q: str, session: SessionDep):\n"
                         "    return session.execute(text(f\"SELECT * FROM t WHERE n = '{q}'\")).all()", ["sql"]),
    ("sql_int_param", "@app.get('/s/{item_id}')\ndef s(item_id: int, session: SessionDep):\n"
                      "    return session.execute(text(f'SELECT * FROM t WHERE id = {item_id}')).all()", []),
    ("sql_bound", "@app.get('/s')\ndef s(q: str, session: SessionDep):\n"
                  "    return session.execute(text('SELECT * FROM t WHERE n = :q'), {'q': q}).all()", []),
    ("sql_percent", "@app.get('/s')\ndef s(q: str):\n    cursor.execute(\"SELECT * FROM t WHERE n = '%s'\" % q)", ["sql"]),
    ("sql_driver_params", "@app.get('/s')\ndef s(q: str):\n    cursor.execute('SELECT * FROM t WHERE n = %s', (q,))", []),
    ("sql_literal", "@app.get('/s')\ndef s(sort: Literal['a', 'b'], session: SessionDep):\n"
                    "    return session.execute(text(f'SELECT * FROM t ORDER BY {sort}')).all()", []),
    ("sql_enum", "@app.get('/s')\ndef s(c: Color, session: SessionDep):\n"
                 "    return session.execute(text(f'SELECT * FROM t WHERE c = {c}')).all()", []),
    ("sql_header", "@app.get('/s')\ndef s(session: SessionDep, x_real_ip: str = Header()):\n"
                   "    session.execute(text(f\"INSERT INTO v VALUES ('{x_real_ip}')\"))", ["sql"]),
    ("sql_body_string_field", "@app.post('/n')\ndef n(note: Note, session: SessionDep):\n"
                              "    session.execute(text(f\"INSERT INTO n VALUES ('{note.title}')\"))", ["sql"]),
    ("sql_body_int_field", "@app.post('/n')\ndef n(note: Note, session: SessionDep):\n"
                           "    session.execute(text(f'DELETE FROM n WHERE c = {note.count}'))", []),
    ("sql_allowlist", "@app.get('/s')\ndef s(sort: str, session: SessionDep):\n"
                      "    if sort not in ('name', 'date'):\n        raise ValueError('bad')\n"
                      "    return session.execute(text(f'SELECT * FROM t ORDER BY {sort}')).all()", []),
    ("cmd_shell", "@app.get('/c')\ndef c(d: str):\n    return subprocess.run(f'ls {d}', shell=True).returncode", ["command"]),
    ("cmd_list", "@app.get('/c')\ndef c(d: str):\n    return subprocess.run(['ls', d]).returncode", []),
    ("cmd_os_system", "@app.get('/c')\ndef c(d: str):\n    os.system('ls ' + d)", ["command"]),
    ("code_eval", "@app.get('/e')\ndef e(expr: str):\n    return eval(expr)", ["code"]),
    ("code_yaml_unsafe", "@app.post('/y')\nasync def y(request: Request):\n    return yaml.load(await request.body())",
     ["code"]),
    ("code_yaml_safe", "@app.post('/y')\nasync def y(request: Request):\n"
                       "    return yaml.load(await request.body(), Loader=yaml.SafeLoader)", []),
    ("path_open", "@app.get('/f')\ndef f(name: str):\n    return open(os.path.join(BASE, name)).read()", ["path"]),
    ("path_basename", "@app.get('/f')\ndef f(name: str):\n"
                      "    return open(os.path.join(BASE, os.path.basename(name))).read()", []),
    ("path_fileresponse", "@app.get('/f/{name}')\ndef f(name: str):\n    return FileResponse(f'{BASE}/{name}')", ["path"]),
    ("path_dotdot_refused", "@app.get('/f')\ndef f(name: str):\n    if '..' in name:\n        raise ValueError()\n"
                            "    return FileResponse(os.path.join(BASE, name))", []),
    ("ssrf_free_host", "@app.get('/p')\nasync def p(url: str):\n    return httpx.get(url).text", ["ssrf"]),
    ("ssrf_fixed_host", "@app.get('/p')\nasync def p(item: str):\n"
                        "    return httpx.get(f'https://api.example.com/items/{item}').text", []),
    ("redirect_open", "@app.get('/go')\ndef go(next: str):\n    return RedirectResponse(next)", ["redirect"]),
    ("redirect_fixed", "@app.get('/go')\ndef go(tab: str):\n    return RedirectResponse(f'/settings/{tab}')", []),
    ("redirect_post_not_reported", "@app.post('/go')\ndef go(next: str):\n    return RedirectResponse(next)", []),
]


@pytest.mark.parametrize(("name", "body", "want"), PY_CASES, ids=[c[0] for c in PY_CASES])
def test_fastapi_patterns(name: str, body: str, want: list[str]) -> None:
    code = FASTAPI_HEAD.replace("from fastapi import FastAPI, Header", "from fastapi import FastAPI, Header, Request") \
        + body + "\n"
    m = build({"app/main.py": code, "app/deps.py": "SessionDep = object\ncursor = None\n"})
    assert kinds(m) == want, name


def test_fastapi_helper_followed() -> None:
    code = FASTAPI_HEAD + "def run_sql(session, sql):\n    return session.execute(text(sql)).all()\n\n\n" \
        "@app.get('/s')\ndef s(q: str, session: SessionDep):\n    return run_sql(session, f\"SELECT '{q}'\")\n"
    (f,) = inj(build({"app/main.py": code, "app/deps.py": "SessionDep = object\ncursor = None\n"}))
    assert f.rule_id == "injection.sql" and f.details["via"] == "run_sql"


# ================================================================================================ output
LEAKY = {"server.js": EXPRESS_HEAD + "app.get('/search', (req, res) => db.query('SELECT ' + req.query.q));\n"
         "app.get('/go', (req, res) => res.redirect(req.query.to));\napp.listen(3000);\n"}


def test_finding_fields() -> None:
    by = {f.rule_id: f for f in inj(build(LEAKY))}
    sql = by["injection.sql"]
    assert sql.cwe == ["CWE-89"] and sql.owasp == ["A03:2021-Injection"] and "Proof plan" in sql.explanation
    assert sql.title == "GET /search: anyone can run their own SQL"
    assert "replacements" in sql.fix or "tagged" in sql.fix
    assert by["injection.redirect"].cwe == ["CWE-601"] and by["injection.redirect"].severity == "medium"


def test_map_input_column_and_json(tmp_path: object) -> None:
    from pathlib import Path
    root = Path(str(tmp_path))
    for p, t in LEAKY.items():
        (root / p).write_text(textwrap.dedent(t), encoding="utf-8")
    r = CliRunner().invoke(app, ["map", str(root)])
    assert r.exit_code == 0, r.output
    line = next(ln for ln in r.output.splitlines() if "/search" in ln)
    assert " SQL " in line and "request value runs as SQL" in line
    assert "INPUT (a request value reaches" in r.output
    go = next(ln for ln in r.output.splitlines() if " /go " in ln)
    assert "REDIR" in go
    j = CliRunner().invoke(app, ["map", str(root), "--json"])
    data = json.loads(j.output)
    flows = {rt["path"]: rt["flows"] for rt in data["routes"]}
    assert flows["/search"][0]["kind"] == "sql" and flows["/search"][0]["source"] == "query"


def test_scan_blocks_on_sql_not_on_redirect(tmp_path: object) -> None:
    from pathlib import Path
    root = Path(str(tmp_path))
    (root / "a").mkdir()
    (root / "a" / "server.js").write_text(textwrap.dedent(LEAKY["server.js"]), encoding="utf-8")
    (root / "b").mkdir()
    (root / "b" / "server.js").write_text(EXPRESS_HEAD + "app.get('/go', (req, res) => res.redirect(req.query.to));\n",
                                          encoding="utf-8")
    ra = CliRunner().invoke(app, ["scan", str(root / "a"), "--checks", "routes"])
    rb = CliRunner().invoke(app, ["scan", str(root / "b"), "--checks", "routes"])
    assert ra.exit_code == 1, ra.output
    assert rb.exit_code == 0, rb.output


def test_feature6_lookups_unchanged_by_the_taint_move() -> None:
    m = build({"app/api/orders/[id]/route.ts": """
    import { prisma } from "@/lib/prisma";
    export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
      const { id } = await params;
      return Response.json(await prisma.order.findUnique({ where: { id } }));
    }
    """})
    (a,) = m.routes[0].data_access
    assert (a.table, a.key_source, a.key_name) == ("order", "path", "id")
