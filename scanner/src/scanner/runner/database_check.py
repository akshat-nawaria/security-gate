"""Feature 12 runner: read SQL, Firebase rules and the browser's Supabase client from the snapshot -> findings."""

from __future__ import annotations

import re
import time

from scanner.engine.checks.database import check_firebase, check_supabase
from scanner.engine.dbrules.firebase import is_rtdb_file, is_rules_file, read_rtdb, read_rules_file
from scanner.engine.dbrules.sql import read_sql
from scanner.engine.inventory.classify import in_app_code
from scanner.runner.secrets_check import read_text
from scanner.shared.findings import CheckResult, Finding, Location
from scanner.shared.models import FileEntry, Snapshot

MAX_BYTES = 2_000_000
_JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
_SUPABASE_DEP = re.compile(r"""["']@supabase/|^\s*supabase\b|\bsupabase[=<>~!]""", re.M)
_CLIENT_CALL = re.compile(r"\bcreate(?:Browser)?Client\s*(?:<[^>()]*>)?\s*\(")
_SERVER_PATH = re.compile(r"(?i)(?:^|/)(?:server|admin|api|scripts?|supabase/functions|actions?)(?:/|\.|$)|"
                          r"\.server\.|(?:^|/)(?:route|middleware)\.[jt]sx?$")
_DIRECT_IMPORT = re.compile(r"""import\s*\{[^}]*\bcreateClient\b[^}]*\}\s*from\s*["']@supabase/supabase-js""")
_SERVER_CODE = re.compile(r"""(?i)service_role|['"]use server['"]|from\s+['"]next/headers['"]|createServerClient""")


def _text(snap: Snapshot, f: FileEntry) -> str | None:
    return read_text(snap.root, f) if f.size <= MAX_BYTES else None


def is_supabase_project(snap: Snapshot) -> bool:
    for f in snap.files:
        p = f.path.lower()
        if p.startswith("supabase/") or "/supabase/" in p:
            return True
        base = p.rsplit("/", 1)[-1]
        if base in ("package.json", "requirements.txt", "pyproject.toml") and in_app_code(f.path):
            t = _text(snap, f)
            if t and _SUPABASE_DEP.search(t):
                return True
    return False


def browser_client(snap: Snapshot) -> Location | None:
    """Where browser code creates the Supabase client (the anon key's way out).

    `createBrowserClient(` (@supabase/ssr) anywhere, or `createClient(` imported straight from
    @supabase/supabase-js in a file that isn't server code (route handlers, middleware, `use server`, next/headers,
    service-role clients). A project's own helper that happens to be called `createClient` doesn't count."""
    fallback: Location | None = None
    for f in snap.files:
        if not f.path.endswith(_JS) or not in_app_code(f.path) or f.minified:
            continue
        t = _text(snap, f)
        if not t or "@supabase/" not in t or _SERVER_CODE.search(t) or _SERVER_PATH.search(f.path):
            continue
        if (m := re.search(r"\bcreateBrowserClient\s*(?:<[^>()]*>)?\s*\(", t)) is not None:
            return Location(path=f.path, line=t.count("\n", 0, m.start()) + 1)
        if fallback is None and _DIRECT_IMPORT.search(t) and (m := _CLIENT_CALL.search(t)) is not None:
            fallback = Location(path=f.path, line=t.count("\n", 0, m.start()) + 1)
    return fallback


def run_database(snap: Snapshot) -> tuple[list[Finding], CheckResult]:
    started = time.perf_counter()
    sql: dict[str, str] = {}
    findings: list[Finding] = []
    rules_files = 0
    for f in snap.files:
        p = f.path.lower()
        if not in_app_code(f.path):
            continue
        if p.endswith(".sql"):
            if (t := _text(snap, f)) is not None:
                sql[f.path] = t
        elif is_rtdb_file(p):
            if (t := _text(snap, f)) is not None:
                rules_files += 1
                findings += check_firebase(read_rtdb(f.path, t))
        elif p.endswith(".rules") and (t := _text(snap, f)) is not None and is_rules_file(p, t[:2000]):
            rules_files += 1
            findings += check_firebase(read_rules_file(f.path, t))
    supabase = bool(sql) and is_supabase_project(snap)
    tables = 0
    if supabase:
        facts = read_sql(sql)
        tables = len(facts.tables)
        findings = check_supabase(facts, browser_client(snap)) + findings
    msg = f"{len(findings)} database access issue(s)"
    if not supabase and not rules_files:
        msg = "no Supabase SQL or Firebase rules found"
    return findings, CheckResult(
        name="database", status="ok", message=msg, seconds=round(time.perf_counter() - started, 2),
        stats={"sql_files": len(sql), "supabase": supabase, "public_tables": tables,
               "firebase_rules_files": rules_files})
