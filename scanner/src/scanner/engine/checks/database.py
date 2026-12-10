"""Feature 12: database access rules.

  db.rls_disabled    a Supabase `public` table that ends up without row-level security
  db.policy_open     a Supabase policy `using (true)` / `with check (true)` for everyone or any signed-in user
  db.firebase_open   Firestore / Storage / Realtime Database rules that let anyone read or write

Severity (design doc §3): RLS off on a table with people's data critical, otherwise high; open write policies
critical; open read policies on people's data high (on catalogue tables: nothing); insert-only medium + triage;
Firebase open write / test mode critical, open read high (needs triage on public-looking paths).
"""

from __future__ import annotations

import re

from pydantic import JsonValue

from scanner.engine.dbrules.firebase import OpenRule
from scanner.engine.dbrules.sql import Policy, SqlFacts, Table, always_true
from scanner.shared.findings import Finding, Location, Severity, fingerprint

CHECK = "database"
_A01 = ["A01:2021-Broken Access Control"]
_CWE = ["CWE-284", "CWE-862"]
EVERYONE = frozenset({"public", "anon"})


def _jl(xs: list[str]) -> list[JsonValue]:
    return [x for x in xs]


def _where(loc: Location | None) -> str:
    return f"{loc.path}:{loc.line}" if loc is not None else ""


def _key_note(client: Location | None) -> str:
    if client is None:
        return ("Supabase's anon key is public by design (it ships to every visitor's browser), so anyone can call "
                "the Data API directly")
    return (f"The browser gets the Supabase URL and anon key from `{_where(client)}`, so anyone can open the site, "
            "copy them, and call the Data API directly")


def check_supabase(facts: SqlFacts, client: Location | None) -> list[Finding]:
    out: list[Finding] = []
    for t in facts.tables.values():
        if not t.rls:
            out.append(_rls_off(t, client))
    for p in facts.policies:
        f = _policy(p, facts.tables[p.table], client)
        if f is not None:
            out.append(f)
    return out


def _rls_off(t: Table, client: Location | None) -> Finding:
    sev: Severity = "critical" if t.personal else "high"
    how = "was switched off again" if t.disabled else "is never enabled"
    data = "people's data (" + ", ".join(t.columns[:6]) + ")" if t.personal else "its rows"
    title = f"Table '{t.name}': row-level security {how}, so anyone can read and change {data.split(' (')[0]}"
    details: dict[str, JsonValue] = {
        "table": t.name, "level": "personal" if t.personal else "", "columns": _jl(t.columns[:20]),
        "personal": t.personal,
        "browser_client": _where(client) or None,
        "proof_plan": (f"On your own test project, with only the anon key: "
                       f"`supabase.from('{t.name}').select('*', {{ count: 'exact', head: true }})` returns the row "
                       "count without logging in (counts only, no data)."),
    }
    return Finding(
        check=CHECK, rule_id="db.rls_disabled", title=title, severity=sev, confidence="high",
        location=t.location, evidence=f"create table {t.name} ({', '.join(t.columns[:8])}); RLS {how}"
                                      + (f" at {_where(t.rls_location)}" if t.disabled else ""),
        also_in=[x for x in (t.rls_location, client) if x is not None][:2],
        fingerprint=fingerprint("db.rls_disabled", t.name), cwe=_CWE, owasp=_A01,
        tags=["database", "supabase", "rls"], details=details,
        explanation=(f"Supabase serves every table in the public schema through its Data API, and only row-level "
                     f"security decides who sees which rows. RLS on '{t.name}' {how}. {_key_note(client)}: every row "
                     f"of '{t.name}' can be read, changed and deleted by anyone"
                     + (", and it holds people's data." if t.personal else ".")),
        fix=(f"`alter table public.{t.name} enable row level security;` then add policies for who may do what, "
             f"e.g. `create policy \"own rows\" on public.{t.name} for all to authenticated using "
             f"((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);`. With RLS on and no "
             "policy, nobody but the service role can read it."))


def _policy(p: Policy, t: Table, client: Location | None) -> Finding | None:
    if p.restrictive or not t.rls:
        return None                       # restrictive policies only narrow; with RLS off the table finding covers it
    who = "everyone" if EVERYONE & set(p.roles) else "any signed-in user" if "authenticated" in p.roles else None
    if who is None:
        return None
    reads_all = always_true(p.using)
    writes_all = always_true(p.check) or (p.check is None and reads_all)
    sev: Severity
    triage = False
    if p.command in ("all", "update", "delete") and reads_all:
        level, sev = "write", "critical"
        what = "read, change and delete every row" if p.command == "all" else f"{p.command} every row"
    elif p.command == "insert" and writes_all:
        level, sev, triage, what = "insert", "medium", True, "add rows"
    elif p.command == "select" and reads_all and t.personal:
        level, sev, what = "read", "high", "read every row"
    else:
        return None
    title = f"Policy '{p.name}' on '{t.name}' lets {who} {what}"
    details: dict[str, JsonValue] = {"table": t.name, "policy": p.name, "command": p.command, "roles": _jl(p.roles),
                                     "level": level, "personal": t.personal, "browser_client": _where(client) or None}
    if who == "everyone":
        why = f"{_key_note(client)}, and this policy's condition is always true."
    else:
        why = ("Anyone can sign up, and this policy's condition is always true, so every signed-in user gets every "
               "row, not just their own.")
    if level == "insert":
        why += " That may be on purpose (a sign-up or contact form): check that nothing reads these rows unfiltered."
    return Finding(
        check=CHECK, rule_id="db.policy_open", title=title, severity=sev, confidence="medium" if triage else "high",
        needs_triage=triage, location=p.location, evidence=p.statement[:200],
        also_in=[x for x in (t.location, client) if x is not None][:2],
        fingerprint=fingerprint("db.policy_open", t.name, p.name), cwe=_CWE, owasp=_A01,
        tags=["database", "supabase", "rls"], details=details, explanation=why,
        fix=(f"Replace `using (true)` with the owner check, e.g. `using ((select auth.uid()) = user_id)` (and the "
             f"same in `with check`), or drop the policy: `drop policy \"{p.name}\" on public.{t.name};`."))


def check_firebase(rules: list[OpenRule]) -> list[Finding]:
    out = []
    for r in rules:
        rtdb = r.path.endswith(".json")
        if r.kind in ("write", "test_mode"):
            sev: Severity = "critical"
            triage = False
            what = "read and write" if r.kind == "test_mode" or "write" in r.ops else ", ".join(r.ops)
        else:
            sev, triage, what = "high", r.public_path, "read"
        store = "Realtime Database" if rtdb else ("Storage" if "firebase.storage" in r.path or
                                                  r.path.endswith("storage.rules") else "Firestore")
        shown = re.sub(r"^/databases/\{\w+\}/documents|^/b/\{\w+\}/o", "", r.match) or "/"
        title = (f"{store} rules let anyone {what} {shown}" +
                 (" (test-mode rule: open to everyone until its date)" if r.kind == "test_mode" else ""))
        details: dict[str, JsonValue] = {"match": r.match, "ops": _jl(r.ops), "level": "read" if r.kind == "read"
                                         else "write", "kind": r.kind, "store": store, "public_path": r.public_path}
        cond = f"if {r.condition}" if r.condition and not rtdb else ("(no condition)" if not rtdb else "true")
        out.append(Finding(
            check=CHECK, rule_id="db.firebase_open", title=title, severity=sev,
            confidence="medium" if triage else "high", needs_triage=triage, location=r.location,
            evidence=f"match {r.match}: allow {', '.join(r.ops)} {cond}" if not rtdb else
            f"{r.match}: \".{r.ops[0]}\": true",
            fingerprint=fingerprint("db.firebase_open", r.path, r.match, r.kind), cwe=_CWE, owasp=_A01,
            tags=["database", "firebase"], details=details,
            explanation=(f"The Firebase config in the browser is public by design; these rules are the only thing "
                         f"protecting the data. This rule lets anyone, signed in or not, {what} everything under "
                         f"{r.match}." + (" Firebase's 'test mode' rule was never replaced." if r.kind == "test_mode"
                                          else "") +
                         (" The path looks like public content, so open reads may be on purpose." if triage else "")),
            fix=("Require a signed-in owner, e.g. `allow read, write: if request.auth != null && request.auth.uid == "
                 "userId;` (Firestore/Storage) or `\".read\": \"auth != null && auth.uid === $uid\"` (Realtime "
                 "Database). Keep public reads only on content meant to be public, and never open writes.")))
    return out
