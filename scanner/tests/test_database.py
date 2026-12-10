"""Feature 12: database access rules (Supabase RLS + policies, Firebase rules)."""

from __future__ import annotations

from pathlib import Path

import pytest

from scanner.engine.checks.database import check_firebase, check_supabase
from scanner.engine.dbrules.firebase import read_rtdb, read_rules_file
from scanner.engine.dbrules.sql import always_true, read_sql, statements, strip_sql
from scanner.ingest.pipeline import ingest_local
from scanner.runner.database_check import run_database
from scanner.runner.scan import ScanOptions, run_scan
from scanner.shared.models import Limits

VERIFY = Path(__file__).resolve().parents[2] / "verify-f12"


def sup(sql: str, extra: dict[str, str] | None = None) -> list[tuple[str, str, str, bool]]:
    facts = read_sql({"supabase/migrations/001.sql": sql, **(extra or {})})
    return sorted((f.rule_id, f.details.get("table") or "", f.severity, f.needs_triage)  # type: ignore[misc]
                  for f in check_supabase(facts, None))


# ------------------------------------------------------------------------------------------------ SQL reader
def test_comments_and_function_bodies_are_blanked_keeping_lines() -> None:
    text = "-- create table a (x int);\n/* create table b\n(x int); */\ncreate table c (x int);\n" \
           "create function f() returns void as $$ create table d (y int); $$ language sql;\n" \
           "create function g() returns void as $body$ begin create table e(z int); end $body$ language plpgsql;"
    clean = strip_sql(text)
    assert clean.count("\n") == text.count("\n")
    assert "create table a" not in clean and "create table d" not in clean and "create table e" not in clean
    assert [line for line, st in statements(text) if st.startswith("create table")] == [4]


def test_string_literal_with_dashes_and_semicolon_is_not_a_comment() -> None:
    facts = read_sql({"a.sql": "create table notes (body text default 'a -- b; c');\n"})
    assert list(facts.tables) == ["notes"]


def test_rls_state_follows_migration_order_disable_drop_and_schema() -> None:
    facts = read_sql({
        "supabase/migrations/001.sql": 'create table "public"."a" (id int);\ncreate table b (id int);\n'
                                       "create table private.c (id int, email text);\ncreate temp table t (x int);\n"
                                       "create table d (id int);",
        "supabase/migrations/002.sql": "alter table only public.a enable row level security;\n"
                                       "alter table b enable row level security;\n"
                                       "alter table b disable row level security;\ndrop table if exists d cascade;",
    })
    assert set(facts.tables) == {"a", "b"}
    assert facts.tables["a"].rls and not facts.tables["b"].rls and facts.tables["b"].disabled


@pytest.mark.parametrize("cond, want", [("true", True), ("(true)", True), ("1 = 1", True), ("auth.uid() = user_id", False),
                                        ("false", False), (None, False)])
def test_always_true(cond: str | None, want: bool) -> None:
    assert always_true(cond) is want


# ------------------------------------------------------------------------------------------------ Supabase rules
def test_rls_off_severity_depends_on_peoples_data() -> None:
    got = sup("create table profiles (id uuid references auth.users primary key, bio text);\n"
              "create table tags (id int, label text);\n"
              "create table events (id int, user_id uuid, kind text);")
    assert got == [("db.rls_disabled", "events", "critical", False), ("db.rls_disabled", "profiles", "critical", False),
                   ("db.rls_disabled", "tags", "high", False)]


def test_policy_levels() -> None:
    base = ("create table orders (id int, user_id uuid, total int);\nalter table orders enable row level security;\n"
            "create table products (id int, name text);\nalter table products enable row level security;\n"
            "create table leads (id int, email text);\nalter table leads enable row level security;\n")
    assert sup(base + 'create policy "all" on orders for all using (true);') == [
        ("db.policy_open", "orders", "critical", False)]
    assert sup(base + 'create policy "r" on orders for select to authenticated using (true);') == [
        ("db.policy_open", "orders", "high", False)]
    assert sup(base + 'create policy "r" on products for select using (true);') == []           # catalogue
    assert sup(base + 'create policy "i" on leads for insert to anon with check (true);') == [
        ("db.policy_open", "leads", "medium", True)]
    assert sup(base + 'create policy "own" on orders for all using (auth.uid() = user_id);') == []
    assert sup(base + 'create policy "svc" on orders for all to service_role using (true);') == []
    assert sup(base + 'create policy "x" on orders as restrictive for all using (true);') == []
    assert sup(base + 'create policy "d" on orders for delete using (true);\ndrop policy "d" on orders;') == []


def test_browser_client_is_the_attack_path(tmp_path: Path) -> None:
    (tmp_path / "supabase").mkdir()
    (tmp_path / "supabase" / "schema.sql").write_text("create table profiles (id int, email text);", encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "client.ts").write_text(
        'import { createBrowserClient } from "@supabase/ssr";\nexport const s = createBrowserClient(URL, KEY);\n',
        encoding="utf-8")
    (tmp_path / "src" / "admin.ts").write_text(
        'import { createClient } from "@supabase/supabase-js";\nexport const a = createClient(URL, SERVICE_ROLE);\n',
        encoding="utf-8")
    findings, result = run_database(ingest_local(tmp_path, Limits()))
    assert [f.rule_id for f in findings] == ["db.rls_disabled"]
    assert findings[0].details["browser_client"] == "src/client.ts:2"
    assert "src/client.ts:2" in findings[0].explanation and result.stats["supabase"]


def test_plain_postgres_project_gets_no_rls_findings(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text('{"dependencies": {"pg": "8.13.1"}}', encoding="utf-8")
    (tmp_path / "schema.sql").write_text("create table users (id int, email text);", encoding="utf-8")
    findings, result = run_database(ingest_local(tmp_path, Limits()))
    assert findings == [] and not result.stats["supabase"]


# ------------------------------------------------------------------------------------------------ Firebase
FIRESTORE = """rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    function isOwner(uid) { return request.auth != null && request.auth.uid == uid; }
    match /posts/{id} { allow read; allow write: if isOwner(resource.data.uid); }
    match /orders/{id} { allow read, write: if request.time < timestamp.date(2026, 1, 1); }
    match /users/{uid} {
      allow read, write: if isOwner(uid);
      match /private/{doc} { allow read: if true; }   // nested path
    }
    match /locked/{id} { allow read, write: if false; }
  }
}
"""


def test_firestore_rules() -> None:
    got = {(r.match, r.kind, r.public_path) for r in read_rules_file("firestore.rules", FIRESTORE)}
    assert got == {("/databases/{database}/documents/posts/{id}", "read", True),
                   ("/databases/{database}/documents/orders/{id}", "test_mode", False),
                   ("/databases/{database}/documents/users/{uid}/private/{doc}", "read", False)}
    sev = sorted((f.severity, f.needs_triage) for f in check_firebase(read_rules_file("firestore.rules", FIRESTORE)))
    assert sev == [("critical", False), ("high", False), ("high", True)]


def test_realtime_database_rules() -> None:
    text = '{\n  "rules": {\n    ".read": "auth != null",\n    "public": { ".read": true },\n' \
           '    "inbox": { "$uid": { ".write": "true" } }\n  }\n}'
    got = [(r.match, r.kind, r.location.line) for r in read_rtdb("database.rules.json", text)]
    assert got == [("/public", "read", 4), ("/inbox/$uid", "write", 5)]
    assert read_rtdb("database.rules.json", "not json") == []


# ------------------------------------------------------------------------------------------------ test apps
def _key(app: str) -> list[tuple[str, str, bool]]:
    r = run_scan(ingest_local(VERIFY / app, Limits()), ScanOptions(checks=("database",), offline=True))
    return sorted((f.rule_id, f.severity, f.needs_triage) for f in r.findings)


@pytest.mark.skipif(not (VERIFY / "next-supabase-rls").is_dir(), reason="verify-f12 not generated")
def test_verify_f12_apps_match_expected_md() -> None:
    assert _key("next-supabase-rls") == sorted([
        ("db.rls_disabled", "critical", False), ("db.policy_open", "critical", False), ("db.policy_open", "high", False),
        ("db.policy_open", "medium", True), ("db.rls_disabled", "high", False)])
    assert _key("firebase-shop") == sorted([
        ("db.firebase_open", "high", True), ("db.firebase_open", "critical", False),
        ("db.firebase_open", "critical", False), ("db.firebase_open", "high", False),
        ("db.firebase_open", "high", False)])
    assert _key("firebase-safe") == [] and _key("express-postgres") == []


def test_browser_client_with_type_parameter_and_server_helpers_skipped(tmp_path: Path) -> None:
    """vercel/nextjs-subscription-payments: `createBrowserClient<Database>(` in utils/supabase/client.ts is the
    browser client; route handlers and next/headers helpers that call their own `createClient()` are not."""
    from scanner.runner.database_check import browser_client
    files = {
        "app/auth/callback/route.ts": 'import { createClient } from "@/utils/supabase/server";\n'
                                      'import { x } from "@supabase/ssr";\nconst s = createClient();\n',
        "utils/supabase/server.ts": 'import { createServerClient } from "@supabase/ssr";\n'
                                    'import { cookies } from "next/headers";\nexport const createClient = () => 1;\n',
        "utils/supabase/client.ts": 'import { createBrowserClient } from "@supabase/ssr";\n\n'
                                    "export const createClient = () =>\n  createBrowserClient<Database>(URL, KEY);\n",
    }
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    loc = browser_client(ingest_local(tmp_path, Limits()))
    assert loc is not None and (loc.path, loc.line) == ("utils/supabase/client.ts", 4)
