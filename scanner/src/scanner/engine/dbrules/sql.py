"""Feature 12, Supabase: which `public` tables end up without row-level security, and which policies open them.

Read as text, never run: comments and `$$ ... $$` function bodies are blanked (keeping line numbers), statements
split on `;`, files applied in path order (migrations are named by date), so a table created in one migration and
secured in a later one counts as secured. Only the `public` schema is served by Supabase's Data API.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from scanner.engine.access.schema import is_owner_field
from scanner.shared.findings import Location

_NAME = r'(?:"?(\w+)"?\s*\.\s*)?"?(\w+)"?'
_CREATE = re.compile(r"^create\s+(?:(?:global\s+|local\s+)?(temp|temporary|unlogged)\s+)?table\s+"
                     r"(?:if\s+not\s+exists\s+)?" + _NAME + r"\s*(\(.*)?$", re.I | re.S)
_ALTER = re.compile(r"^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?" + _NAME + r"\s+(.*)$", re.I | re.S)
_RLS = re.compile(r"\b(enable|disable)\s+row\s+level\s+security\b", re.I)
_DROP = re.compile(r"^drop\s+table\s+(?:if\s+exists\s+)?(.+?)(?:\s+(?:cascade|restrict))?\s*$", re.I | re.S)
_POLICY = re.compile(r'^create\s+policy\s+("[^"]*"|\w+)\s+on\s+' + _NAME + r"(.*)$", re.I | re.S)
_DROP_POLICY = re.compile(r'^drop\s+policy\s+(?:if\s+exists\s+)?("[^"]*"|\w+)\s+on\s+' + _NAME, re.I | re.S)
_FOR = re.compile(r"\bfor\s+(all|select|insert|update|delete)\b", re.I)
_TO = re.compile(r"\bto\s+(.+?)(?=\busing\b|\bwith\s+check\b|$)", re.I | re.S)
_CONSTRAINT_WORDS = {"constraint", "primary", "foreign", "unique", "check", "exclude", "like"}
_PERSONAL_COL = re.compile(
    r"(?i)^(?:e_?mail\w*|\w*_email|phone\w*|mobile\w*|\w*_phone|address\w*|\w*_address|password\w*|passwd|"
    r"\w*_password|full_?name|first_?name|last_?name|\w*_name_?full|dob|date_of_birth|birth_?date|ssn|aadhaar\w*|"
    r"pan_?(?:no|number)?|salary|card_?\w*|iban|ip_?address|\w*_token|token)$")
_PERSONAL_TABLE = re.compile(r"(?i)^(?:profiles?|users?|accounts?|customers?|members?|employees?|patients?|"
                             r"contacts?|subscribers?)$")


@dataclass
class Table:
    name: str
    location: Location
    columns: list[str] = field(default_factory=list)
    personal: bool = False
    rls: bool = False
    rls_location: Location | None = None        # the statement that set the final state (enable or disable)
    disabled: bool = False                      # RLS was switched off explicitly


@dataclass
class Policy:
    table: str
    name: str
    command: str                                # all | select | insert | update | delete
    roles: list[str]                            # lower-case; ["public"] when the policy has no TO clause
    using: str | None
    check: str | None
    restrictive: bool
    location: Location
    statement: str


@dataclass
class SqlFacts:
    tables: dict[str, Table] = field(default_factory=dict)       # final state, public schema only
    policies: list[Policy] = field(default_factory=list)


def _blank(text: str, start: int, end: int) -> str:
    """Replace text[start:end] with spaces, keeping newlines (so line numbers stay right)."""
    return text[:start] + re.sub(r"[^\n]", " ", text[start:end]) + text[end:]


def strip_sql(text: str) -> str:
    """Blank comments, string literals' content is kept, and dollar-quoted bodies ($$ ... $$, $fn$ ... $fn$)."""
    out = text
    i, n = 0, len(out)
    while i < n:
        c = out[i]
        if c == "'":                                         # skip a string literal ('' is an escaped quote)
            j = i + 1
            while j < n:
                if out[j] == "'" and (j + 1 >= n or out[j + 1] != "'"):
                    break
                j += 2 if out[j] == "'" else 1
            i = j + 1
            continue
        if out.startswith("--", i):
            j = out.find("\n", i)
            j = n if j < 0 else j
            out = _blank(out, i, j)
            i = j
            continue
        if out.startswith("/*", i):
            j = out.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out = _blank(out, i, j)
            i = j
            continue
        m = re.match(r"\$(\w*)\$", out[i:])
        if m:
            tag = m.group(0)
            j = out.find(tag, i + len(tag))
            j = n if j < 0 else j + len(tag)
            out = _blank(out, i + len(tag), max(i + len(tag), j - len(tag)))
            i = j
            continue
        i += 1
    return out


def statements(text: str) -> list[tuple[int, str]]:
    """(1-based line where the statement starts, statement text without the trailing `;`)."""
    clean = strip_sql(text)
    out: list[tuple[int, str]] = []
    start = 0
    for m in re.finditer(";", clean):
        chunk = clean[start:m.start()]
        if chunk.strip():
            lead = len(chunk) - len(chunk.lstrip())
            out.append((clean.count("\n", 0, start + lead) + 1, chunk.strip()))
        start = m.end()
    tail = clean[start:]
    if tail.strip():
        lead = len(tail) - len(tail.lstrip())
        out.append((clean.count("\n", 0, start + lead) + 1, tail.strip()))
    return out


def _public(schema: str | None) -> bool:
    return schema is None or schema.lower() == "public"


def _paren(text: str) -> str | None:
    """The balanced (...) group at the start of `text` (after spaces), without the outer parentheses."""
    s = text.lstrip()
    if not s.startswith("("):
        return None
    depth = 0
    for i, ch in enumerate(s):
        depth += ch == "("
        depth -= ch == ")"
        if depth == 0:
            return s[1:i].strip()
    return None


def _split_top(body: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in body:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def _columns(rest: str | None) -> tuple[list[str], bool]:
    """Column names of `create table x ( ... )`, and whether a column points at auth.users (a person's row)."""
    body = _paren(rest or "")
    if body is None:
        return [], False
    cols = []
    for part in _split_top(body):
        word = part.split()[0].strip('"').lower()
        if word not in _CONSTRAINT_WORDS:
            cols.append(word)
    return cols, bool(re.search(r"(?i)references\s+auth\s*\.\s*users", body))


def is_personal(name: str, columns: list[str], refs_auth_users: bool) -> bool:
    return refs_auth_users or bool(_PERSONAL_TABLE.match(name)) or any(
        is_owner_field(c) or _PERSONAL_COL.match(c) for c in columns)


def read_sql(texts: Mapping[str, str]) -> SqlFacts:
    """Apply every `.sql` file in path order and return the final state of the public schema."""
    facts = SqlFacts()
    policies: dict[tuple[str, str], Policy] = {}
    for path in sorted(texts):
        for line, st in statements(texts[path]):
            loc = Location(path=path, line=line)
            flat = re.sub(r"\s+", " ", st)
            if m := _CREATE.match(flat):
                temp, schema, name, rest = m.group(1), m.group(2), m.group(3).lower(), m.group(4)
                if temp or not _public(schema) or name in facts.tables:
                    continue
                cols, refs = _columns(rest)
                facts.tables[name] = Table(name=name, location=loc, columns=cols,
                                           personal=is_personal(name, cols, refs))
            elif m := _ALTER.match(flat):
                schema, name = m.group(1), m.group(2).lower()
                t = facts.tables.get(name) if _public(schema) else None
                for r in _RLS.finditer(m.group(3)):
                    if t is not None:
                        t.rls = r.group(1).lower() == "enable"
                        t.disabled = not t.rls
                        t.rls_location = loc
            elif m := _DROP.match(flat):
                for ref in m.group(1).split(","):
                    nm = re.match(r'\s*' + _NAME, ref)
                    if nm and _public(nm.group(1)):
                        facts.tables.pop(nm.group(2).lower(), None)
            elif m := _POLICY.match(flat):
                pname, schema, table, rest = m.group(1).strip('"'), m.group(2), m.group(3).lower(), m.group(4)
                if not _public(schema):
                    continue
                head = re.split(r"(?i)\busing\b|\bwith\s+check\b", rest, maxsplit=1)[0]
                cmd = _FOR.search(head)
                to = _TO.search(head)
                roles = [r.strip().strip('"').lower() for r in to.group(1).split(",")] if to else ["public"]
                using = _after(rest, "using")
                check = _after(rest, r"with\s+check")
                policies[(table, pname)] = Policy(
                    table=table, name=pname, command=cmd.group(1).lower() if cmd else "all", roles=roles,
                    using=using, check=check, restrictive=bool(re.search(r"(?i)\bas\s+restrictive\b", rest)),
                    location=loc, statement=flat[:300])
            elif m := _DROP_POLICY.match(flat):
                policies.pop((m.group(3).lower(), m.group(1).strip('"')), None)
    facts.policies = [p for p in policies.values() if p.table in facts.tables]
    return facts


def _after(rest: str, keyword: str) -> str | None:
    m = re.search(r"(?i)\b" + keyword + r"\s*(?=\()", rest)
    return _paren(rest[m.end():]) if m else None


def always_true(cond: str | None) -> bool:
    """`true`, `(true)`, `1 = 1`, `'a' = 'a'`: a condition every row passes."""
    if cond is None:
        return False
    c = re.sub(r"[\s()]", "", cond).lower()
    if c == "true":
        return True
    m = re.fullmatch(r"(.+)=(.+)", c)
    return bool(m and m.group(1) == m.group(2) and re.fullmatch(r"\d+|'\w*'", m.group(1)))
