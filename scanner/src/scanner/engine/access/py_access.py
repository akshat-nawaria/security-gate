"""Python (FastAPI + SQLModel / SQLAlchemy): the same question as js_access, on the ast.

  def read_item(session: SessionDep, current_user: CurrentUser, id: uuid.UUID):
      item = session.get(Item, id)                          <- lookup on Item, key from the URL
      if not current_user.is_superuser and (item.owner_id != current_user.id):
          raise HTTPException(status_code=403)              <- compare AND refuse => checked

Sources: path parameters (named in the route path), query parameters (plain scalars), body models (pydantic
classes). The caller: parameters typed CurrentUser / Depends(get_current_user) and names like current_user.
"""

from __future__ import annotations

import ast
import re

from scanner.engine.access.schema import is_credential
from scanner.engine.appmodel.pyguards import _mentions_role, _requires_role, dotted_text
from scanner.engine.appmodel.python_index import PyIndex, PyModule
from scanner.engine.taint.py_taint import _CALLER_ANN, _CALLER_NAME, _NOT_INPUT
from scanner.engine.taint.py_taint import PyTaint as _Taint
from scanner.shared.appmodel import AccessOp, DataAccess, KeySource
from scanner.shared.findings import Location

MAX_DEPTH = 3
FnDef = ast.FunctionDef | ast.AsyncFunctionDef

_SCALAR = re.compile(r"^(?:Optional\[)?(?:int|str|float|bool|uuid\.UUID|UUID|datetime|date|Decimal|None)\b")
_HELPER = re.compile(r"^(?:get|find|fetch|load|read|select|query|delete|remove|destroy|update|edit|save|patch|"
                     r"archive|retrieve|lookup)_\w+$")
_VERB_OP: dict[str, AccessOp] = {"delete": "delete", "remove": "delete", "destroy": "delete", "update": "update",
                                 "edit": "update", "save": "update", "patch": "update", "archive": "update"}
_PRIV = re.compile(r"^(?:role|roles|is_admin|is_superuser|is_staff|admin|superuser|permissions|scopes|owner_id|"
                   r"user_id|author_id|created_by|account_id)$")
_REFUSES = (ast.Raise, ast.Return)


def _loc(mod: PyModule, node: ast.AST) -> Location:
    return Location(path=mod.path, line=getattr(node, "lineno", None))


def _model_name(expr: ast.AST) -> str | None:
    if isinstance(expr, ast.Name) and expr.id[:1].isupper():
        return expr.id
    if isinstance(expr, ast.Attribute) and expr.attr[:1].isupper():
        return expr.attr
    return None


class PyAccess:
    def __init__(self, index: PyIndex) -> None:
        self.index = index

    def analyse(self, mod: PyModule, fn: FnDef, path_params: set[str], *,
                arg_taint: dict[str, KeySource] | None = None, depth: int = 0,
                seen: frozenset[int] = frozenset()) -> list[DataAccess]:
        taint = _Taint()
        if arg_taint is None:
            self._params(fn, path_params, taint)
        else:
            for k, v in arg_taint.items():
                (taint.callers.add(k) if v == "caller" else taint.names.__setitem__(k, v))
        self._assignments(fn, taint)
        out: list[DataAccess] = []
        loaded: dict[str, DataAccess] = {}                      # var -> the lookup that produced it
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                acc = self._lookup(mod, node.value, taint, depth, seen | {id(fn)})
                for a in acc:
                    loaded.setdefault(node.targets[0].id, a)
        consumed: set[int] = set()
        for node in ast.walk(fn):                 # breadth-first: an outer call is met before the calls inside it
            if isinstance(node, ast.Call) and id(node) not in consumed:
                found = self._lookup(mod, node, taint, depth, seen | {id(fn)}, top=True)
                if found:
                    consumed |= {id(c) for c in _chain(node)}
                out += found
                # session.delete(item) / session.add(item) after loading it by a request id
                name = node.func.attr if isinstance(node.func, ast.Attribute) else ""
                if name in ("delete", "add", "merge") and node.args and isinstance(node.args[0], ast.Name):
                    prev = loaded.get(node.args[0].id)
                    if prev is not None and prev.key_source not in ("constant", "caller") and \
                            prev.op in ("read", "list"):
                        out.append(prev.model_copy(update={
                            "op": "delete" if name == "delete" else "update", "location": _loc(mod, node)}))
        out = _dedupe(out)
        self._verdicts(mod, fn, out, taint)
        return out

    # ------------------------------------------------------------------------------------------ taint
    def _params(self, fn: FnDef, path_params: set[str], taint: _Taint) -> None:
        args = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
        defaults = dict(zip([a.arg for a in fn.args.args][-len(fn.args.defaults):] if fn.args.defaults else [],
                            fn.args.defaults, strict=False))
        defaults.update({a.arg: d for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=False)
                         if d is not None})
        for a in args:
            ann = dotted_text(a.annotation) if a.annotation is not None else ""
            default = dotted_text(defaults[a.arg]) if a.arg in defaults else ""
            if _CALLER_ANN.search(ann) or _CALLER_ANN.search(default) or (_CALLER_NAME.match(a.arg) and
                                                                             "Depends" in ann + default):
                taint.callers.add(a.arg)
            elif a.arg in path_params or default.startswith("Path("):
                taint.names[a.arg] = "path"
            elif _NOT_INPUT.search(ann) or "Depends(" in ann + default:
                continue
            elif _CALLER_NAME.match(a.arg) and not ann:
                taint.callers.add(a.arg)
            elif default.startswith("Body(") or (ann and not _SCALAR.match(ann) and ann[:1].isupper()):
                taint.names[a.arg] = "body"
                taint.models[a.arg] = ann.split("[")[-1].rstrip("]") if "[" in ann else ann
            elif ann or default:
                taint.names[a.arg] = "query"

    def _assignments(self, fn: FnDef, taint: _Taint) -> None:
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                name, value = node.targets[0].id, node.value
                if taint.is_caller(value) and not isinstance(value, ast.Call):
                    taint.callers.add(name)
                elif (s := taint.source(value)) is not None and not _is_lookup_call(value):
                    taint.names.setdefault(name, s[0])

    # ------------------------------------------------------------------------------------------ lookups
    def _lookup(self, mod: PyModule, node: ast.AST, taint: _Taint, depth: int, seen: frozenset[int],
                top: bool = False) -> list[DataAccess]:
        if not isinstance(node, ast.Call):
            return []
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
        # session.get(Item, id) / db.get(Item, id)
        if name == "get" and isinstance(func, ast.Attribute) and len(node.args) >= 2 and \
                (table := _model_name(node.args[0])) is not None:
            return [self._access(mod, node, table, "read", [node.args[1]], taint)]
        # session.exec(select(Item).where(...)).first() / session.scalars(...) / db.query(Item).filter(...).first()
        chain = _chain(node)
        sel = next((c for c in chain if _call_name(c) in ("select", "query", "update", "delete") and c.args and
                    (_model_name(c.args[0]) or _col_model(c.args[0]))), None)
        if sel is not None:
            table = _model_name(sel.args[0]) or _col_model(sel.args[0]) or "?"
            conds: list[ast.AST] = []
            for c in chain:
                if _call_name(c) in ("where", "filter", "filter_by", "get"):
                    conds += [*c.args, *(k.value for k in c.keywords)]
                    if _call_name(c) == "filter_by":
                        conds += [ast.Compare(left=ast.Name(id=k.arg or "", ctx=ast.Load()), ops=[ast.Eq()],
                                              comparators=[k.value]) for k in c.keywords]
            names = {_call_name(c) for c in chain}
            op: AccessOp = "delete" if "delete" in names else "update" if "update" in names else \
                "read" if names & {"first", "one", "one_or_none", "scalar_one", "scalar_one_or_none", "get",
                                   "scalar", "first_or_404", "get_or_404"} else "list"
            if _call_name(sel) in ("update", "delete"):            # SQLAlchemy core update(Item).where(..)
                op = "update" if _call_name(sel) == "update" else "delete"
            if not conds and op == "read":
                op = "list"
            return [self._access(mod, node, table, op, conds, taint)]
        # Model(**body.model_dump()) / Model.model_validate(body, update={...}): creates
        created = self._create(mod, node, taint)
        if created is not None:
            return [created]
        if top:
            return self._helper(mod, node, name, taint, depth, seen)
        return []

    def _access(self, mod: PyModule, node: ast.AST, table: str, op: AccessOp, conds: list[ast.AST],
                taint: _Taint) -> DataAccess:
        src: tuple[KeySource, str | None] | None = None
        scoped = False
        for c in conds:
            for cmp in [c, *ast.walk(c)]:
                if isinstance(cmp, ast.Compare) and len(cmp.comparators) == 1:
                    left, right = cmp.left, cmp.comparators[0]
                    col = left.attr if isinstance(left, ast.Attribute) else left.id if isinstance(left, ast.Name) \
                        else None
                    if taint.is_caller(right):
                        scoped = True
                    elif (s := taint.source(right)) is not None and src is None:
                        src = (s[0], col or s[1])
            if not isinstance(c, ast.Compare):
                if taint.is_caller(c) and not any(isinstance(x, ast.Compare) for x in ast.walk(c)):
                    scoped = True
                elif src is None and not any(isinstance(x, ast.Compare) for x in ast.walk(c)):
                    src = taint.source(c)
        return DataAccess(table=table, op=op, location=_loc(mod, node),
                          key_source=src[0] if src else ("caller" if scoped else "constant"),
                          key_name=src[1] if src else None, verdict="scoped" if scoped else "unchecked")

    def _create(self, mod: PyModule, node: ast.Call, taint: _Taint) -> DataAccess | None:
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in ("model_validate", "from_orm", "parse_obj") and \
                (table := _model_name(func.value)) is not None and self._is_table(mod, table):
            data, extra = (node.args[0] if node.args else None), {k.arg: k.value for k in node.keywords if k.arg}
            upd = extra.get("update")
            set_here = {str(k.value) for k in upd.keys if isinstance(k, ast.Constant)} \
                if isinstance(upd, ast.Dict) else set()
            return self._created(mod, node, table, sorted(self._whole_body(mod, data, taint) - set_here), taint)
        if (table := _model_name(func)) is not None and (node.keywords or node.args) and \
                self._is_table(mod, table):
            fields: set[str] = set()
            set_here = {k.arg for k in node.keywords if k.arg}
            for k in node.keywords:
                if k.arg is None:                                   # Item(**item_in.dict())
                    fields |= self._whole_body(mod, k.value, taint)
                elif _PRIV.match(k.arg) and taint.source(k.value) is not None:
                    fields.add(k.arg)
            if not fields and not any(taint.source(k.value) for k in node.keywords):
                return None
            return self._created(mod, node, table, sorted(fields - (set_here - fields)), taint)
        return None

    def _is_table(self, mod: PyModule, name: str) -> bool:
        """A database table class: `class Item(ItemBase, table=True)`, `class User(Base)`, `db.Model`."""
        sym = self.index.resolve_name(mod, name)
        node = sym.node if sym is not None else None
        if not isinstance(node, ast.ClassDef):
            return False
        if any(k.arg == "table" and isinstance(k.value, ast.Constant) and k.value.value is True
               for k in node.keywords):
            return True
        return any(re.search(r"\bBase\b|DeclarativeBase|db\.Model|^Model$", dotted_text(b)) for b in node.bases)

    def _created(self, mod: PyModule, node: ast.AST, table: str, fields: list[str], taint: _Taint) -> DataAccess:
        return DataAccess(table=table, op="create", location=_loc(mod, node), key_source="constant",
                          verdict="unchecked", privileged_fields=fields)

    def _whole_body(self, mod: PyModule, expr: ast.AST | None, taint: _Taint) -> set[str]:
        """Privileged fields the client can send in this body: the pydantic input class's own fields."""
        if expr is None:
            return set()
        root = expr
        while isinstance(root, (ast.Call, ast.Attribute)):
            root = root.func if isinstance(root, ast.Call) else root.value
        if not isinstance(root, ast.Name) or root.id not in taint.names or taint.names[root.id] != "body":
            return set()
        cls = taint.models.get(root.id)
        fields = self._class_fields(mod, cls) if cls else None
        return {f for f in (fields or set()) if _PRIV.match(f)}

    def _class_fields(self, mod: PyModule, cls: str, depth: int = 0) -> set[str] | None:
        sym = self.index.resolve_name(mod, cls)
        if sym is None or not isinstance(sym.node, ast.ClassDef) or depth > 4:
            return None
        out: set[str] = set()
        for st in sym.node.body:
            if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                out.add(st.target.id)
        for b in sym.node.bases:
            if isinstance(b, ast.Name) and b.id not in ("BaseModel", "SQLModel"):
                more = self._class_fields(sym.module, b.id, depth + 1)
                out |= more or set()
        return out

    def _helper(self, mod: PyModule, node: ast.Call, name: str, taint: _Taint, depth: int,
                seen: frozenset[int]) -> list[DataAccess]:
        args = [(None, a) for a in node.args] + [(k.arg, k.value) for k in node.keywords if k.arg]
        if not any(taint.source(v) for _, v in args) or depth >= MAX_DEPTH:
            return []
        sym = self.index.resolve_expr(mod, node.func)
        target = sym.node if sym is not None and isinstance(sym.node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
            else None
        if target is not None and sym is not None and id(target) not in seen:
            params = [a.arg for a in [*target.args.posonlyargs, *target.args.args, *target.args.kwonlyargs]]
            mapping: dict[str, KeySource] = {}
            for i, (kw, v) in enumerate(args):
                p = kw if kw is not None else (params[i] if i < len(params) else None)
                if p is None:
                    continue
                if taint.is_caller(v):
                    mapping[p] = "caller"
                elif (s := taint.source(v)) is not None:
                    mapping[p] = s[0]
            if not any(v != "caller" for v in mapping.values()):
                return []
            found = self.analyse(sym.module, target, set(), arg_taint=mapping, depth=depth + 1, seen=seen)
            for f in found:
                f.via = f.via or name
                f.location = _loc(mod, node)
            return found
        if not _HELPER.match(name):
            return []
        verb = name.split("_", 1)[0]
        src = next((s for _, v in args if (s := taint.source(v)) is not None), None)
        if src is None or (src[1] and is_credential(src[1])) or is_credential(name):
            return []
        guess = re.sub(r"_by_\w+$|^(?:get|find|fetch|load|read|select|query|delete|remove|destroy|update|edit|save|"
                       r"patch|archive|retrieve|lookup)_", "", name)
        return [DataAccess(table=guess or None, op=_VERB_OP.get(verb, "read"), location=_loc(mod, node),
                           key_source=src[0] if src else "unknown", key_name=src[1] if src else None,
                           verdict="unknown", via=name, note="goes through a helper we couldn't read")]

    # ------------------------------------------------------------------------------------------ verdicts
    def _verdicts(self, mod: PyModule, fn: FnDef, out: list[DataAccess], taint: _Taint) -> None:
        if not out:
            return
        owner_check: ast.If | None = None
        compare_only: ast.If | None = None
        role_gate: ast.If | None = None
        role_branches: list[ast.If] = []
        for n in ast.walk(fn):
            if not isinstance(n, ast.If):
                continue
            refuses = any(isinstance(x, _REFUSES) for st in n.body for x in ast.walk(st))
            if _owner_compare(n.test, taint):
                if refuses and _is_negative_compare(n.test):
                    owner_check = owner_check or n
                elif not refuses and _is_negative_compare(n.test):
                    compare_only = compare_only or n
            elif refuses and _requires_role(n.test):
                role_gate = role_gate or n
            elif _mentions_role(n.test):
                role_branches.append(n)
        for a in out:
            if a.verdict != "unchecked":
                continue
            if a.key_source in ("constant", "caller") and a.op != "list":
                continue
            line = a.location.line or 0
            in_role_branch = any(b.lineno <= line <= (b.end_lineno or b.lineno) for b in role_branches)
            if owner_check is not None and a.key_source not in ("constant", "caller"):
                a.verdict, a.evidence = "checked", _loc(mod, owner_check)
            elif role_gate is not None or in_role_branch:
                a.verdict = "role_gated"
                a.evidence = _loc(mod, role_gate) if role_gate is not None else None
            elif compare_only is not None and a.key_source not in ("constant", "caller"):
                a.evidence, a.note = _loc(mod, compare_only), "compares the owner but still returns the record"


def _call_name(c: ast.Call) -> str:
    return c.func.attr if isinstance(c.func, ast.Attribute) else c.func.id if isinstance(c.func, ast.Name) else ""


def _col_model(expr: ast.AST) -> str | None:
    """`select(func.count()).select_from(Item)` / `col(Item.x)` -> None here; `Item.id` -> Item."""
    if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name) and expr.value.id[:1].isupper():
        return expr.value.id
    return None


def _chain(node: ast.Call) -> list[ast.Call]:
    """Every call in `session.exec(select(Item).where(..)).first()`, outermost first."""
    out: list[ast.Call] = []
    stack: list[ast.AST] = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, ast.Call):
            out.append(n)
            stack.append(n.func)
            stack.extend(n.args)
        elif isinstance(n, ast.Attribute):
            stack.append(n.value)
    return out


def _is_lookup_call(value: ast.AST) -> bool:
    return isinstance(value, ast.Call) and any(_call_name(c) in ("get", "select", "query", "exec", "execute",
                                                                 "scalars", "first", "one", "all")
                                               for c in _chain(value))


_OWNER_ATTR = re.compile(r"\.(?:\w*owner\w*|user_?id|author_?id|created_by\w*|account_?id|tenant_?id|"
                         r"(?:customer|member|creator|seller|buyer|profile)_?id)\b|^user$|"
                         r"\.user\b")


def _owner_compare(test: ast.AST, taint: _Taint) -> bool:
    for n in ast.walk(test):
        if isinstance(n, ast.Compare) and len(n.comparators) == 1:
            sides = [n.left, n.comparators[0]]
            texts = [dotted_text(s) for s in sides]
            if any(taint.is_caller(s) for s in sides) and any(_OWNER_ATTR.search(t) for t in texts):
                return True
    return False


def _is_negative_compare(test: ast.AST) -> bool:
    return any(isinstance(n, ast.Compare) and any(isinstance(o, (ast.NotEq, ast.IsNot)) for o in n.ops)
               for n in ast.walk(test))


def _dedupe(out: list[DataAccess]) -> list[DataAccess]:
    seen: set[tuple[str | None, str, int | None, str]] = set()
    res = []
    for a in out:
        k = (a.table, a.op, a.location.line, a.key_source)
        if k not in seen:
            seen.add(k)
            res.append(a)
    return res
