"""Which tables belong to users? Read from the app's schema, never run (design doc Step 1, fact 7).

`Order { userId String }` means every order has an owner: loading one by an id from the URL without checking that
owner is an IDOR. `Product` has no owner column: `/products/[id]` is public data, and stays quiet. Formats: Prisma,
Drizzle, SQLModel / SQLAlchemy, Mongoose, Sequelize, and SQL migrations. Owner = a column pointing at the users table,
or named like one (`userId`, `owner_id`, `authorId` ...); one relation hop is followed (`CartItem.cart -> Cart.userId`).
"""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping

from scanner.shared.appmodel import OwnedTable
from scanner.shared.findings import Location

MAX_TEXT = 2_000_000
# Files worth reading for a schema (the runner reads these, plus every .prisma and migration .sql).
SCHEMA_PATH = re.compile(r"(?i)(?:^|/)(?:schema|schemas|models?|entities|entity|db|database|tables?|drizzle|"
                         r"migrations?)(?:/|\.|$)|(?:^|/)[\w.-]*(?:schema|model|entity)s?\.(?:ts|js|mjs|cjs|py)$")
_OWNER_NAME = re.compile(r"^(?:user|owner|author|creator|createdby|customer|member|profile|seller|buyer)(?:id)?$")
_PRIVILEGED = re.compile(r"^(?:role|roles|isadmin|admin|issuperuser|superuser|isstaff|permissions|scopes|usertype|"
                         r"accounttype)$")
_USER_TABLE = re.compile(r"^(?:user|users|account|accounts|profile|profiles|authuser|authusers|member|members)$")


def norm(name: str) -> str:
    """`Orders` / `order` / `OrderModel` / `"public"."orders"` -> `order`: how lookups and schemas are matched."""
    n = re.sub(r"[^a-z0-9]", "", name.rsplit(".", 1)[-1].lower())
    for suffix in ("model", "collection", "table"):
        if n.endswith(suffix) and len(n) > len(suffix):
            n = n[:-len(suffix)]
            break
    if n.endswith("ies") and len(n) > 4:
        n = n[:-3] + "y"
    elif n.endswith("s") and not n.endswith("ss") and len(n) > 3:
        n = n[:-1]
    return n


def _field_norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def is_owner_field(name: str) -> bool:
    return bool(_OWNER_NAME.match(_field_norm(name)))


def names_an_owner(name: str) -> bool:
    """`userId`, `parsedUserId`, `owner_id`, `UserId`: a variable holding some user's id."""
    return bool(re.search(r"(?:user|owner|author|customer|member|creator)_?id$", name, re.IGNORECASE))


def is_credential(name: str) -> bool:
    """Lookups keyed by these are sign-in / reset flows, not records picked by id."""
    return bool(re.search(r"(?i)e?mail|user_?name|login|token|otp|assertion|credential|passkey|password|captcha|"
                          r"secret|hash|nonce|challenge|^code$", name))


def is_privileged_field(name: str) -> bool:
    return bool(_PRIVILEGED.match(_field_norm(name)))


def is_user_table(name: str) -> bool:
    return bool(_USER_TABLE.match(norm(name)))


class _Table:
    def __init__(self, name: str, loc: Location) -> None:
        self.name = name
        self.loc = loc
        self.owner: str | None = None
        self.owner_line: int | None = None
        self.privileged: list[str] = []
        self.relations: list[tuple[str, str]] = []     # (field, target table)
        self.fields: list[str] = []


def owned_tables(texts: Mapping[str, str]) -> dict[str, OwnedTable]:
    """`texts`: repo path -> text of schema-ish files (any of the formats above; others are ignored)."""
    return read_schema(texts)[0]


def read_schema(texts: Mapping[str, str]) -> tuple[dict[str, OwnedTable], set[str]]:
    """(owned tables, every declared table): a table declared with no owner is public data (products);
    a table not declared anywhere is unknown."""
    tables: dict[str, _Table] = {}
    for path, text in texts.items():
        text = text[:MAX_TEXT]
        low = path.lower()
        try:
            if low.endswith(".prisma"):
                _prisma(path, text, tables)
            elif low.endswith(".sql"):
                _sql(path, text, tables)
            elif low.endswith(".py"):
                if re.search(r"SQLModel|ForeignKey|declarative_base|DeclarativeBase|db\.Model|Mapped\[", text):
                    _python(path, text, tables)
            else:
                if re.search(r"\b(?:pg|mysql|sqlite)Table\s*\(", text):
                    _drizzle(path, text, tables)
                if re.search(r"\bnew\s+(?:mongoose\s*\.\s*)?Schema\s*\(", text):
                    _mongoose(path, text, tables)
                if re.search(r"extends\s+Model\b|\.define\s*\(\s*['\"]|\.init\s*\(\s*\{", text):
                    _sequelize(path, text, tables)
        except (RecursionError, ValueError, SyntaxError):
            continue
    out: dict[str, OwnedTable] = {}
    for key, t in tables.items():
        if t.owner is not None:
            out[key] = OwnedTable(table=t.name, owner_field=t.owner,
                                  source=Location(path=t.loc.path, line=t.owner_line or t.loc.line),
                                  privileged_fields=t.privileged)
        elif is_user_table(t.name):
            out[key] = OwnedTable(table=t.name, owner_field="(self)", source=t.loc, privileged_fields=t.privileged)
    # one relation hop: CartItem.cart -> Cart (owned) => CartItem owned through cart. Without a declared relation,
    # a column named after an owned table counts too (Sequelize `BasketItem.BasketId` -> Basket).
    for key, t in tables.items():
        if key in out:
            continue
        named = [(f, m.group(1)) for f in t.fields
                 if (m := re.match(r"^(\w+?)_?(?:id|Id|ID)$", f)) is not None and norm(m.group(1)) != key]
        for fld, target in [*t.relations, *named]:
            owner = out.get(norm(target))
            if owner is not None and owner.owner_field != "(self)":
                out[key] = OwnedTable(table=t.name, owner_field=f"{fld}.{owner.owner_field}", source=t.loc,
                                      confidence="medium", privileged_fields=t.privileged)
                break
    return out, set(tables)


def _table(tables: dict[str, _Table], name: str, path: str, line: int) -> _Table:
    key = norm(name)
    if key not in tables:
        tables[key] = _Table(name, Location(path=path, line=line))
    return tables[key]


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _note_field(t: _Table, name: str, line: int, *, points_to_user: bool = False) -> None:
    if name not in t.fields:
        t.fields.append(name)
    if t.owner is None and (points_to_user or is_owner_field(name)) and not is_user_table(t.name):
        t.owner, t.owner_line = name, line
    if is_privileged_field(name) and name not in t.privileged:
        t.privileged.append(name)


# ------------------------------------------------------------------------------------------------ Prisma
# the one-line form first, or `model User { id String @id }` would run on to the next model's closing brace
_PRISMA_MODEL = re.compile(r"^model\s+(\w+)\s*\{([^\n{}]*)\}|^model\s+(\w+)\s*\{(.*?)^\}", re.M | re.S)
_PRISMA_FIELD = re.compile(r"^\s*(\w+)\s+(\w+)(\[\])?\??(.*)$")


def _prisma(path: str, text: str, tables: dict[str, _Table]) -> None:
    found = [(m.group(1) or m.group(3), m.group(2) if m.group(1) else m.group(4), m.start(2) if m.group(1)
              else m.start(4), m.start()) for m in _PRISMA_MODEL.finditer(text)]
    models = {name for name, *_ in found}
    for name, body, body_start, start in found:
        t = _table(tables, name, path, _line_of(text, start))
        lines = body.splitlines() if "\n" in body else [body]
        for i, line in enumerate(lines):
            f = _PRISMA_FIELD.match(line)
            if f is None or f.group(1).startswith("@"):
                continue
            name, typ, is_list, rest = f.group(1), f.group(2), f.group(3), f.group(4)
            ln = _line_of(text, body_start) + i
            if typ in models and not is_list:
                if is_user_table(typ):
                    fk = re.search(r"fields:\s*\[\s*(\w+)", rest)
                    _note_field(t, fk.group(1) if fk else name, ln, points_to_user=True)
                elif "@relation" in rest:
                    t.relations.append((name, typ))
            else:
                _note_field(t, name, ln)


# ------------------------------------------------------------------------------------------------ SQL
_SQL_CREATE = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?([\w.\"]+)\s*\((.*?)\)\s*;", re.I | re.S)


def _sql(path: str, text: str, tables: dict[str, _Table]) -> None:
    for m in _SQL_CREATE.finditer(text):
        name = m.group(1).replace('"', "").rsplit(".", 1)[-1]
        t = _table(tables, name, path, _line_of(text, m.start()))
        for i, col in enumerate(m.group(2).split(",")):
            c = re.match(r"\s*\"?(\w+)\"?\s+\w+", col)
            if c is None or c.group(1).lower() in ("constraint", "primary", "foreign", "unique", "check"):
                ref = re.search(r"foreign\s+key\s*\(\s*\"?(\w+)\"?\s*\)\s*references\s+([\w.\"]+)", col, re.I)
                if ref and is_user_table(ref.group(2).replace('"', "").rsplit(".", 1)[-1]):
                    _note_field(t, ref.group(1), _line_of(text, m.start(2)), points_to_user=True)
                continue
            ref = re.search(r"references\s+([\w.\"]+)", col, re.I)
            to_user = bool(ref and is_user_table(ref.group(1).replace('"', "").rsplit(".", 1)[-1]))
            _note_field(t, c.group(1), _line_of(text, m.start(2)) + col.count("\n") * 0 + i * 0, points_to_user=to_user)


# ------------------------------------------------------------------------------------------------ Python
def _python(path: str, text: str, tables: dict[str, _Table]) -> None:
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        bases = " ".join(ast.unparse(b) for b in node.bases)
        kws = {k.arg: ast.unparse(k.value) for k in node.keywords if k.arg}
        # `class Item(ItemBase, table=True)`: SQLModel tables often inherit it through a shared base class
        is_table = kws.get("table") == "True" or \
            re.search(r"\bBase\b|DeclarativeBase|db\.Model|Model\b", bases) is not None
        if not is_table:
            continue
        name = node.name
        for st in node.body:
            if isinstance(st, ast.Assign) and any(isinstance(tg, ast.Name) and tg.id == "__tablename__"
                                                  for tg in st.targets) and isinstance(st.value, ast.Constant):
                name = str(st.value.value)
        t = _table(tables, name, path, node.lineno)
        if name != node.name:
            tables.setdefault(norm(node.name), t)
        for st in node.body:
            target: str | None = None
            value: ast.AST | None = None
            if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                target, value = st.target.id, st.value
            elif isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                target, value = st.targets[0].id, st.value
            if target is None:
                continue
            src = ast.unparse(value) if value is not None else ""
            fk = re.search(r"foreign_key\s*=\s*['\"]([\w.]+)['\"]|ForeignKey\(\s*['\"]([\w.]+)['\"]", src)
            fk_table = (fk.group(1) or fk.group(2)).split(".")[0] if fk else None
            _note_field(t, target, st.lineno, points_to_user=bool(fk_table and is_user_table(fk_table)))
            if fk_table and not is_user_table(fk_table):
                t.relations.append((target, fk_table))


# ------------------------------------------------------------------------------------------------ Drizzle
_DRIZZLE = re.compile(r"(?:export\s+)?const\s+(\w+)\s*=\s*(?:pg|mysql|sqlite)Table\s*\(\s*['\"`]([\w.]+)['\"`]"
                      r"\s*,\s*\{")


def _braced(text: str, start: int) -> str:
    depth, i = 0, start
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
        i += 1
    return text[start:]


def _top_level(body: str) -> list[tuple[int, str]]:
    """Split `a: x(1, 2), b: { c: 1 }` on the commas that aren't inside brackets or strings: (offset, part)."""
    out, depth, start, quote = [], 0, 0, ""
    for i, ch in enumerate(body):
        if quote:
            if ch == quote and body[i - 1] != "\\":
                quote = ""
        elif ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append((start, body[start:i]))
            start = i + 1
    if body[start:].strip():
        out.append((start, body[start:]))
    return out


def _drizzle(path: str, text: str, tables: dict[str, _Table]) -> None:
    for m in _DRIZZLE.finditer(text):
        var, sqlname = m.group(1), m.group(2)
        t = _table(tables, sqlname, path, _line_of(text, m.start()))
        tables.setdefault(norm(var), t)
        body = _braced(text, m.end() - 1)
        for offset, part in _top_level(body[1:-1]):
            c = re.match(r"\s*(\w+)\s*:\s*\w+\s*\((.*)$", part, re.S)
            if c is None:
                continue
            col, rest = c.group(1), c.group(2)
            ref = re.search(r"references\s*\(\s*\(\s*\)\s*=>\s*(\w+)\s*\.", rest)
            ln = _line_of(text, m.end() + offset)
            to_user = bool(ref and is_user_table(ref.group(1)))
            _note_field(t, col, ln, points_to_user=to_user)
            if ref and not to_user:
                t.relations.append((col, ref.group(1)))


# ------------------------------------------------------------------------------------------------ Mongoose
def _mongoose(path: str, text: str, tables: dict[str, _Table]) -> None:
    schemas: dict[str, tuple[str, int]] = {}
    for m in re.finditer(r"(?:const|let|var)\s+(\w+)\s*=\s*new\s+(?:mongoose\s*\.\s*)?Schema\s*\(\s*\{", text):
        schemas[m.group(1)] = (_braced(text, m.end() - 1), _line_of(text, m.start()))
    for m in re.finditer(r"model\s*(?:<[^>]*>)?\s*\(\s*['\"`](\w+)['\"`]\s*,\s*(\w+)", text):
        body, line = schemas.get(m.group(2), ("", 0))
        if not body:
            continue
        t = _table(tables, m.group(1), path, line)
        for f in re.finditer(r"(\w+)\s*:\s*(\{[^{}]*\}|[^,\n]+)", body):
            ref = re.search(r"ref\s*:\s*['\"`](\w+)['\"`]", f.group(2))
            to_user = bool(ref and is_user_table(ref.group(1)))
            _note_field(t, f.group(1), line, points_to_user=to_user)
            if ref and not to_user:
                t.relations.append((f.group(1), ref.group(1)))


# ------------------------------------------------------------------------------------------------ Sequelize
def _sequelize(path: str, text: str, tables: dict[str, _Table]) -> None:
    for m in re.finditer(r"class\s+(\w+)\s+extends\s+Model\b", text):
        t = _table(tables, m.group(1), path, _line_of(text, m.start()))
        body = _braced(text, text.find("{", m.end())) if text.find("{", m.end()) != -1 else ""
        for d in re.finditer(r"declare\s+(\w+)\s*[:?]", body):
            _note_field(t, d.group(1), _line_of(text, m.start()))
        init = re.search(re.escape(m.group(1)) + r"\s*\.\s*init\s*\(\s*\{", text)
        if init:
            for _o, part in _top_level(_braced(text, init.end() - 1)[1:-1]):
                if (f := re.match(r"\s*(\w+)\s*:", part)) is not None:
                    _note_field(t, f.group(1), _line_of(text, init.start()))
    for m in re.finditer(r"\.define\s*\(\s*['\"`](\w+)['\"`]\s*,\s*\{", text):
        t = _table(tables, m.group(1), path, _line_of(text, m.start()))
        for _o, part in _top_level(_braced(text, m.end() - 1)[1:-1]):
            if (f := re.match(r"\s*(\w+)\s*:", part)) is not None:
                _note_field(t, f.group(1), _line_of(text, m.start()))
