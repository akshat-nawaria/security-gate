"""The app-wide half of the access pass (design doc Steps 1 and 5): which tables belong to users, and the final
verdict of every lookup once that is known.

Owned tables come from the schema (strong evidence). Without a schema, sibling routes are the evidence: if any route
loads `document` scoped to the caller (`where: { userId: session.user.id }`), the app itself treats documents as
per-user, so another route loading one by a URL id alone is suspicious (medium confidence).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

from scanner.engine.access.schema import is_credential, names_an_owner, norm, read_schema
from scanner.shared.appmodel import AppModel, DataAccess, OwnedTable

REQUEST_KEYS = ("path", "query", "body", "action_arg")


def table_info(model: AppModel, table: str | None) -> OwnedTable | None:
    return model.owned_tables.get(norm(table)) if table else None


def finalize_access(model: AppModel,
                    schema_texts: Mapping[str, str] | Callable[[], Mapping[str, str]]) -> None:
    """`schema_texts` may be a function: schema files are read only when some route looks something up."""
    if not any(r.data_access for r in model.routes):
        return
    texts = schema_texts() if callable(schema_texts) else schema_texts
    model.owned_tables, declared = read_schema(texts)
    for r in model.routes:                                   # sibling evidence
        for a in r.data_access:
            if a.table and a.verdict == "scoped" and a.key_source in ("caller", *REQUEST_KEYS) and \
                    norm(a.table) not in model.owned_tables:
                model.owned_tables[norm(a.table)] = OwnedTable(
                    table=a.table, owner_field="(scoped by the caller elsewhere)", source=a.location,
                    confidence="medium")
    for r in model.routes:
        for a in r.data_access:
            _final(model, a, declared)


def _final(model: AppModel, a: DataAccess, declared: set[str]) -> None:
    if a.key_source not in REQUEST_KEYS or a.verdict not in ("unchecked", "unknown"):
        return
    if a.key_name and is_credential(a.key_name):
        a.verdict = "self"                                   # looked up by the caller's own email / token
        a.note = "sign-in style lookup (by a credential), not a record id"
        return
    if a.key_name and names_an_owner(a.key_name):
        a.note = a.note or f"the owner id ({a.key_name}) comes from the request"
        return                                               # `/allocations/:userId`: the owner is the input
    info = table_info(model, a.table)
    if info is None and a.table and norm(a.table) in declared and a.verdict == "unchecked":
        a.verdict = "public_table"                           # the schema declares it with no owner (products)
