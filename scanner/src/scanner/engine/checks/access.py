"""Feature 6: can a logged-in user reach another user's records? (IDOR / broken object-level authorization)

  access.idor                one user can read / change / delete another user's record by changing an id
  access.idor_list           a list of a per-user table with no owner filter (needs triage)
  access.owner_from_request  the client chooses the owner or the role of what it creates / updates

Blocking needs strong evidence (design doc Q1): the schema says the table has an owner, or the code compares the
owner and doesn't refuse, or the owner id itself is the input (`/allocations/:userId`). Evidence only from sibling
routes is medium and needs triage. Open routes are reported by the route rules already; role-only routes are skipped.
"""

from __future__ import annotations

import re
from collections import defaultdict

from pydantic import JsonValue

from scanner.engine.access.finalize import REQUEST_KEYS, table_info
from scanner.engine.access.schema import names_an_owner, norm
from scanner.shared.appmodel import AppModel, DataAccess, OwnedTable, Route
from scanner.shared.findings import Confidence, Finding, Location, Severity, fingerprint, severity_rank

CHECK = "routes"
_A01 = ["A01:2021-Broken Access Control"]
_ROLE_FIELDS = frozenset({"role", "roles", "isadmin", "is_admin", "admin", "issuperuser", "is_superuser", "superuser",
                          "isstaff", "is_staff", "permissions", "scopes", "usertype", "accounttype"})
_VERB = {"read": "read", "list": "list", "update": "change", "delete": "delete", "create": "create"}


def check_access(model: AppModel) -> list[Finding]:
    out: list[Finding] = []
    for r in model.routes:
        if r.auth == "deny_all":
            continue
        if r.auth != "role":                   # an admin-only route may set roles / owners on purpose
            out += _owner_from_request(model, r)
        if r.auth not in ("login",):       # open routes: already reported; role / api-key routes: not per-user
            continue
        lists = [a for a in r.data_access if a.op == "list" and a.key_source == "constant"]
        found = [f for f in (_idor(model, r, a) for a in r.data_access if a not in lists) if f is not None]
        if found:
            found.sort(key=lambda f: (f.needs_triage, -severity_rank(f.severity), f.details.get("op") not in
                                      ("delete", "update")))
            main = found[0]
            others = sorted({str(f.details.get("table")) for f in found[1:]} - {str(main.details.get("table"))})
            if others:
                main = main.model_copy(update={
                    "evidence": main.evidence + f"; also by id: {', '.join(others)}",
                    "details": {**main.details, "other_tables": list(others)}})
            out.append(main)
        by_table: dict[str, list[DataAccess]] = defaultdict(list)
        for a in lists:
            by_table[norm(a.table or "?")].append(a)
        for accs in by_table.values():
            f = _idor_list(model, r, accs)
            if f is not None:
                out.append(f)
    return out


def display(table: str | None) -> str:
    """`BasketItemModel` -> `basket item`, `users` -> `user account`, `wishlist` -> `wishlist`."""
    if not table:
        return "record"
    n = re.sub(r"(?:Model|Collection|Table|Col)$", "", table.rsplit(".", 1)[-1])
    n = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", n).replace("_", " ").lower().strip()
    if re.fullmatch(r"users?|accounts?|profiles?", n):
        return "user account"
    if n.endswith("ies") and len(n) > 4:
        n = n[:-3] + "y"
    elif n.endswith("s") and not n.endswith("ss") and len(n) > 3:
        n = n[:-1]
    return n or "record"


# ------------------------------------------------------------------------------------------------ access.idor
def _idor(model: AppModel, r: Route, a: DataAccess) -> Finding | None:
    if a.key_source not in REQUEST_KEYS or a.verdict not in ("unchecked", "unknown") or a.op == "create":
        return None
    info = table_info(model, a.table)
    owner_input = bool(a.key_name and names_an_owner(a.key_name))
    compared = a.note.startswith("compares the owner")
    severity: Severity
    confidence: Confidence
    schema = info is not None and not info.owner_field.startswith("(scoped")
    users_table = info is not None and info.owner_field == "(self)"
    if a.verdict == "unknown":
        if not (schema and not users_table):
            return None
        severity, confidence, triage = "medium", "low", True
        why = f"it goes through {a.via or 'a helper'}(), which we couldn't read, so we can't see an owner check"
    elif owner_input or compared or (schema and not users_table):
        severity, confidence, triage = "high", "high" if (compared or owner_input) else "medium", False
        if users_table and a.op == "read" and not (compared or owner_input):
            severity, triage = "medium", True
        why = _strong_reason(a, info, owner_input, compared)
    elif users_table:
        if a.op not in ("update", "delete"):
            return None                      # profiles are often public: reading a user by id alone isn't enough
        severity, confidence, triage = "high", "medium", False
        why = "it changes a user account picked by an id from the request"
    elif info is not None:                   # sibling evidence only
        severity, confidence, triage = "medium", "low", True
        why = (f"other routes load {a.table} scoped to the signed-in user, so the app treats it as per-user; this "
               "one doesn't")
    else:
        return None
    return _finding("access.idor", r, a, info, severity, confidence, triage,
                    title=f"{r.methods[0]} {r.path}: any signed-in user can {_VERB[a.op]} another user's "
                          f"{display(a.table)}",
                    evidence=_evidence(a, info), why=why)


def _strong_reason(a: DataAccess, info: OwnedTable | None, owner_input: bool, compared: bool) -> str:
    if compared:
        return ("the code compares the record's owner with the caller but doesn't stop: it still returns / changes "
                "the record (a comparison without a refusal is not a check)")
    if owner_input:
        return f"the owner id itself ({a.key_name}) comes from the request, and nothing compares it with the caller"
    owner = info.owner_field if info is not None else "an owner column"
    return (f"the schema gives every {a.table} an owner ({owner}), but this lookup uses only the id from the "
            "request and nothing compares the owner with the caller")


# ------------------------------------------------------------------------------------------------ access.idor_list
def _idor_list(model: AppModel, r: Route, accs: list[DataAccess]) -> Finding | None:
    if not (r.methods[0] == "GET" or r.kind in ("page", "action")):
        return None
    a = next((x for x in accs if x.verdict == "unchecked"), None)
    if a is None:
        return None
    info = table_info(model, a.table)
    if info is None or info.owner_field.startswith("(") or info.confidence != "high":
        return None
    if any(x.verdict in ("scoped", "role_gated", "checked") for x in r.data_access if norm(x.table or "") ==
           norm(a.table or "")):
        return None
    return _finding("access.idor_list", r, a, info, "high", "low", True,
                    title=f"{r.methods[0]} {r.path}: lists every user's {display(a.table)} rows, not just "
                          "the caller's",
                    evidence=_evidence(a, info),
                    why=f"{a.table} rows belong to users ({info.owner_field}), and this query has no filter on the "
                        "owner. If the page is meant to show only the caller's rows, other users' rows leak")


# ------------------------------------------------------------------------------------------------ owner_from_request
def _owner_from_request(model: AppModel, r: Route) -> list[Finding]:
    out = []
    for a in r.data_access:
        if a.op not in ("create", "update") or not a.privileged_fields:
            continue
        info = table_info(model, a.table)
        fields = [f for f in a.privileged_fields if f != "*"]
        if "*" in a.privileged_fields and info is not None:
            fields += [f for f in info.privileged_fields if f not in fields]
        roles = [f for f in fields if f.lower() in _ROLE_FIELDS]
        owners = [f for f in fields if f.lower() not in _ROLE_FIELDS and info is not None and
                  not info.owner_field.startswith("(") and norm(f) == norm(info.owner_field.split(".")[0])]
        picked = roles or owners
        if not picked:
            continue
        whole = "*" in a.privileged_fields
        what = "role" if roles else "owner"
        title = (f"{r.methods[0]} {r.path}: the client can set '{picked[0]}' on the {display(a.table)}"
                 + (" (the whole request body is saved)" if whole else ""))
        why = ("whoever sends this request chooses their own role / admin flag: sign up or update with "
               f"\"{picked[0]}\": \"ADMIN\" and become an administrator" if roles else
               f"whoever sends this request chooses the owner ({picked[0]}): they can create or move records "
               "into another user's account")
        out.append(_finding("access.owner_from_request", r, a, info, "high",
                            "high" if not whole or roles else "medium", False, title=title,
                            evidence=f"{a.table}.{_VERB[a.op]} at {a.location.path}:{a.location.line} takes "
                                     f"{', '.join(picked)} from the request",
                            why=why, kind=what))
    return out


# ------------------------------------------------------------------------------------------------ shared
def _evidence(a: DataAccess, info: OwnedTable | None) -> str:
    key = f"{a.key_name or 'id'} from the {_SOURCE[a.key_source]}"
    via = f" via {a.via}()" if a.via else ""
    owner = f"; owner column {info.table}.{info.owner_field} ({info.source.path}:{info.source.line})" \
        if info is not None and not info.owner_field.startswith("(") else ""
    cmp = f"; compares but doesn't refuse at line {a.evidence.line}" if a.evidence and a.note.startswith("compares") \
        else ""
    return f"{a.table or 'record'}.{a.op}{via} by {key} at {a.location.path}:{a.location.line}{owner}{cmp}"


_SOURCE = {"path": "URL path", "query": "query string", "body": "request body", "action_arg": "action arguments",
           "caller": "session", "constant": "code", "unknown": "request"}


def _proof(r: Route, a: DataAccess) -> str:
    where = {"path": "in the URL", "query": "in the query string", "body": "in the JSON body",
             "action_arg": "as the action's argument"}.get(a.key_source, "in the request")
    return (f"Sign in as user A and note one of A's {a.table or 'record'} ids. Sign in as user B and send "
            f"{r.methods[0]} {r.path} with A's id {where}. Safe: 403 or 404. Vulnerable: A's record comes back "
            "(or changes).")


def _fix(r: Route, a: DataAccess, rule: str) -> str:
    if rule == "access.owner_from_request":
        if r.framework == "fastapi":
            return ("Build the record from an input model that has no owner/role fields, then set them on the server: "
                    "item = Item(**data.model_dump(), owner_id=current_user.id).")
        return ("List the fields you accept instead of saving the request body (`const { name, email } = body`), "
                "and set owner / role on the server (`userId: session.user.id`, `role: 'USER'`).")
    if r.framework == "fastapi":
        return ("After loading, refuse records the caller doesn't own: `if item.owner_id != current_user.id and not "
                "current_user.is_superuser: raise HTTPException(status_code=404)` - or filter in the query: "
                "select(Item).where(Item.id == id, Item.owner_id == current_user.id).")
    return ("Make the owner part of the query, so other users' records are never found: e.g. Prisma "
            "`findFirst({ where: { id, userId: session.user.id } })`, Drizzle `and(eq(t.id, id), eq(t.userId, "
            "userId))`. Or compare after loading and refuse: `if (record.userId !== user.id) return 404` - the "
            "refusal is what matters, a comparison alone does nothing.")


def _finding(rule: str, r: Route, a: DataAccess, info: OwnedTable | None, severity: Severity, confidence: Confidence,
             triage: bool, *, title: str, evidence: str, why: str, kind: str = "") -> Finding:
    details: dict[str, JsonValue] = {
        "route_id": r.id, "method": r.methods[0], "path": r.path, "framework": r.framework,
        "table": a.table, "op": a.op, "key_source": a.key_source, "key_name": a.key_name,
        "verdict": a.verdict, "via": a.via,
        "owner_field": info.owner_field if info is not None else None,
        "owner_source": f"{info.source.path}:{info.source.line}" if info is not None else None,
        "proof_plan": _proof(r, a) if rule != "access.owner_from_request" else
        f"Send {r.methods[0]} {r.path} with an extra field ({kind}) in the body and check the saved record."}
    loc: Location = a.location
    return Finding(
        check=CHECK, rule_id=rule, title=title, severity=severity,
        confidence=confidence,
        needs_triage=triage, location=loc, evidence=evidence,
        fingerprint=fingerprint(rule, r.id, norm(a.table or "?"), a.op if rule != "access.idor" else ""),
        cwe=["CWE-639", "CWE-284"] if rule != "access.owner_from_request" else ["CWE-915", "CWE-639"],
        owasp=_A01, tags=["access", "idor"] if rule != "access.owner_from_request" else ["access", "mass-assignment"],
        explanation=f"{why}. {_proof(r, a) if rule != 'access.owner_from_request' else ''}".strip(),
        fix=_fix(r, a, rule), details=details)
