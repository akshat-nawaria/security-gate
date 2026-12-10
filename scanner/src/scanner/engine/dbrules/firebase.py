"""Feature 12, Firebase: Firestore / Storage rules and Realtime Database rules that let anyone in.

Firestore and Storage rules are read with a small brace scanner: `match <path> {` opens a scope, `allow <ops>: if
<condition>;` (or a bare `allow <ops>;`) is recorded with the full matched path. Open means: no condition, `true`,
or the console's "test mode" date rule (`request.time < timestamp.date(...)`) on its own.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from scanner.shared.findings import Location

WRITE_OPS = frozenset({"write", "create", "update", "delete"})
READ_OPS = frozenset({"read", "get", "list"})
_PUBLIC_WORDS = re.compile(r"(?i)^(?:products?|catalog(?:ue)?|categories|posts?|articles?|blogs?|public|news|"
                           r"pages?|faqs?|announcements?|menu|events?|listings?)$")
_TEST_MODE = re.compile(r"^request\.time<timestamp\.date\([\d,]+\)$")
_TOKEN = re.compile(r"//[^\n]*|/\*.*?\*/|\bmatch\s+(/\S*)\s*\{|\}|\{|\ballow\s+([\w\s,]+?)\s*(?::\s*if\s+(.*?))?;",
                    re.S)


@dataclass
class OpenRule:
    path: str                     # the rules file
    match: str                    # full matched path, e.g. /databases/{database}/documents/orders/{orderId}
    ops: list[str]
    kind: str                     # "write" | "test_mode" | "read"
    condition: str                # as written ("" for a bare allow)
    location: Location
    public_path: bool             # the last literal path segment names public content (products, posts ...)


def _open_kind(cond: str | None) -> str | None:
    if cond is None:
        return "open"
    c = re.sub(r"\s+", "", cond)
    if c in ("true", "(true)"):
        return "open"
    if _TEST_MODE.match(c):
        return "test_mode"
    return None


def _last_literal(match_path: str) -> str:
    segs = [s for s in match_path.split("/") if s and not s.startswith("{")]
    return segs[-1] if segs else ""


def read_rules_file(path: str, text: str) -> list[OpenRule]:
    """Firestore or Storage rules -> every allow statement that lets anyone in."""
    out: list[OpenRule] = []
    stack: list[str | None] = []           # match paths; None for a plain `{` (service blocks, functions)
    for m in _TOKEN.finditer(text):
        tok = m.group(0)
        if tok.startswith(("//", "/*")):
            continue
        if m.group(1) is not None:
            stack.append(m.group(1).strip())
        elif tok == "{":
            stack.append(None)
        elif tok == "}":
            if stack:
                stack.pop()
        elif m.group(2) is not None:
            ops = [o.strip().lower() for o in m.group(2).split(",") if o.strip()]
            open_kind = _open_kind(m.group(3))
            if open_kind is None or not stack:
                continue
            full = "/".join(p.strip("/") for p in stack if p)
            kind = "test_mode" if open_kind == "test_mode" else ("write" if WRITE_OPS & set(ops) else "read")
            if kind == "read" and not READ_OPS & set(ops):
                continue
            out.append(OpenRule(path=path, match="/" + full, ops=ops, kind=kind, condition=(m.group(3) or "").strip(),
                                location=Location(path=path, line=text.count("\n", 0, m.start()) + 1),
                                public_path=bool(_PUBLIC_WORDS.match(_last_literal("/" + full)))))
    return out


def read_rtdb(path: str, text: str) -> list[OpenRule]:
    """Realtime Database `database.rules.json`: `".read": true` / `".write": true` (or the string "true")."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, dict):
        return []
    hits: list[tuple[str, str]] = []

    def walk(node: dict[str, object], at: str) -> None:
        for k, v in node.items():
            if k in (".read", ".write") and (v is True or (isinstance(v, str) and v.strip() == "true")):
                hits.append((at or "/", k[1:]))
            elif isinstance(v, dict):
                walk(v, f"{at}/{k}")

    walk(rules, "")
    lines = [text.count("\n", 0, m.start()) + 1
             for m in re.finditer(r'"\.(read|write)"\s*:\s*(?:true|"\s*true\s*")', text)]
    out = []
    for i, (at, op) in enumerate(hits):
        out.append(OpenRule(path=path, match=at, ops=[op], kind="write" if op == "write" else "read",
                            condition="true", location=Location(path=path, line=lines[i] if i < len(lines) else None),
                            public_path=bool(_PUBLIC_WORDS.match(_last_literal(at)))))
    return out


def is_rules_file(path: str, text_head: str) -> bool:
    base = path.rsplit("/", 1)[-1].lower()
    return base in ("firestore.rules", "storage.rules") or (
        base.endswith(".rules")
        and re.search(r"service\s+(?:cloud\.firestore|firebase\.storage)", text_head) is not None)


def is_rtdb_file(path: str) -> bool:
    base = path.rsplit("/", 1)[-1].lower()
    return base == "database.rules.json" or (base.endswith(".rules.json") and "database" in base)
