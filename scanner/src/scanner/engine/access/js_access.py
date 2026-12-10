"""JavaScript / TypeScript: which database lookups does a handler make, keyed by what, and is the record tied to the
caller? (Feature 6 design doc, Steps 2-5.)

  const { id } = await context.params                      <- source: the URL (path)
  const order = await prisma.order.findUnique({ where: { id } })   <- lookup on `order`, key from the URL
  if (order.userId !== user.id) { response.flag = ... }    <- compares the owner but doesn't refuse (OopsSec)
  return NextResponse.json(order)                          => unchecked

Ownership evidence: the lookup's own arguments name the caller (`where: { id, userId: user.id }`), or the function
has an ownership/role gate (Feature 5's gate finder: a condition comparing an owner to the caller, whose branch
refuses). Helpers are followed one call at a time with the caller's arguments mapped onto their parameters.
"""

from __future__ import annotations

import re

from scanner.engine.access.schema import is_credential
from scanner.engine.appmodel.js_index import JsIndex, JsModule, Node, find_local, string_value, text, unwrap
from scanner.engine.appmodel.nextguards import FUNCS, OWNERSHIP_COND, NextGuards, returned_function
from scanner.engine.taint.js_taint import _CALLER_DECL as _CALLER_DECL
from scanner.engine.taint.js_taint import _KEY_RANK, Taint
from scanner.engine.taint.js_taint import bound_names as _bound_names
from scanner.shared.appmodel import AccessOp, DataAccess, KeySource
from scanner.shared.findings import Location

MAX_DEPTH = 3
MAX_NODES = 20_000

PRISMA_OPS: dict[str, AccessOp] = {
    "findUnique": "read", "findUniqueOrThrow": "read", "findFirst": "read", "findFirstOrThrow": "read",
    "findMany": "list", "update": "update", "updateMany": "update", "upsert": "update", "delete": "delete",
    "deleteMany": "delete", "create": "create", "createMany": "create"}
MODEL_OPS: dict[str, AccessOp] = {
    "findByPk": "read", "findById": "read", "findOne": "read", "findAll": "list", "find": "list",
    "update": "update", "updateOne": "update", "updateMany": "update", "findByIdAndUpdate": "update",
    "findOneAndUpdate": "update", "destroy": "delete", "deleteOne": "delete", "deleteMany": "delete",
    "findByIdAndDelete": "delete", "findOneAndDelete": "delete", "findByIdAndRemove": "delete", "remove": "delete",
    "create": "create", "insertOne": "create", "insertMany": "create"}
_PRISMA_BASE = re.compile(r"^(?:prisma|db|tx|client|database|prismaClient|this\.prisma|ctx\.db|ctx\.prisma)$", re.I)
_SUPA_OPS: dict[str, AccessOp] = {"select": "read", "update": "update", "delete": "delete", "insert": "create",
                                  "upsert": "update"}
_CURSOR = frozenset({"then", "catch", "finally", "toArray", "exec", "lean", "sort", "limit", "skip", "populate",
                     "select", "project", "count",
                     "next", "hasNext", "forEach", "map"})
_COLLECTION = re.compile(r"(?:Col|Coll|Collection|Repo|Repository|Model|Table|Store)$")
_HELPER_VERB = re.compile(r"^(?:get|find|fetch|load|read|select|query|delete|remove|destroy|update|edit|save|set|"
                          r"patch|archive|retrieve|lookup|show)([A-Z_]\w*)?$")
_VERB_OP: dict[str, AccessOp] = {"delete": "delete", "remove": "delete", "destroy": "delete", "update": "update",
                                 "edit": "update", "save": "update", "set": "update", "patch": "update",
                                 "archive": "update"}
_SQL = re.compile(r"\b(?:select\b[\s\S]{1,400}?\bfrom|update|delete\s+from)\s+[\"`]?(\w+)[\"`]?[\s\S]{0,400}?\bwhere\b",
                  re.IGNORECASE)
_PRIV_FIELD = re.compile(r"(?<![\w.])(role|roles|isAdmin|is_admin|admin|isSuperuser|is_superuser|isStaff|permissions|"
                         r"userId|user_id|UserId|ownerId|owner_id|authorId|author_id)\s*:\s*([^,}\n]+)")
_PRIV_ASSIGN = re.compile(r"\.\s*(role|roles|isAdmin|is_admin|isSuperuser|is_superuser|isStaff|permissions|"
                          r"userId|UserId|ownerId|owner_id|authorId)\s*=\s*([^;\n]+)")


_NOT_DATA = frozenset({"File", "FileSync", "Item", "Header", "Headers", "Attribute", "Element", "ElementById",
                       "Cookie", "Cookies", "Time", "Hours", "Minutes", "Date", "Json", "JSON", "Text", "Timeout",
                       "Interval", "State", "Value", "Values", "Key", "Keys", "Entries", "Env", "Config", "Param",
                       "Params", "Query", "Url", "URL", "Path", "Locale", "Translation", "Translations", "Signed",
                       "One", "All", "Many", "OrCreate", "First", "Unique", "Index", "Last"})
_NOT_DATA_RECEIVER = frozenset({"fs", "path", "res", "response", "headers", "cookies", "searchParams", "url",
                                "localStorage", "sessionStorage", "window", "document", "console", "Object", "JSON",
                                "Math", "Array", "Promise", "Reflect", "map", "cache", "params", "formData", "req",
                                "request", "redis", "router", "app"})


def _braced_text(s: str, start: int) -> str:
    depth = 0
    for i in range(start, len(s)):
        if s[i] == "{":
            depth += 1
        elif s[i] == "}":
            depth -= 1
            if depth == 0:
                return s[start:i + 1]
    return s[start:]


def _loc(mod: JsModule, node: Node) -> Location:
    return Location(path=mod.path, line=node.start_point.row + 1)


class JsAccess:
    def __init__(self, index: JsIndex, guards: NextGuards) -> None:
        self.index = index
        self.guards = guards

    def analyse(self, mod: JsModule, fn: Node, *, action: bool = False,
                arg_taint: dict[str, KeySource] | None = None, depth: int = 0,
                seen: frozenset[int] = frozenset(), server_set: frozenset[str] = frozenset()) -> list[DataAccess]:
        """Lookups reached from `fn`. action=True: every parameter is caller-controlled (Server Action)."""
        inner = returned_function(fn)
        if inner is not None and depth == 0:          # factory: `retrieveBasket() { return (req, res) => ... }`
            fn = inner
        taint = Taint(names={k: v for k, v in (arg_taint or {}).items() if v != "caller"},
                      callers={k for k, v in (arg_taint or {}).items() if v == "caller"},
                      fn_text=text(fn)[:200_000], server_set=set(server_set))
        self._params(fn, taint, action)
        self._declarations(fn, taint)
        out: list[DataAccess] = []
        count = 0
        stack = [fn]
        while stack and count < MAX_NODES:
            n = stack.pop()
            count += 1
            if n.type == "call_expression" and not _inner_of_chain(n):
                out += self._call(mod, n, taint, depth, seen | {fn.id})
            stack.extend(n.named_children)
        self._verdicts(mod, fn, out)          # at every depth: a helper's own gates count
        return out

    # ------------------------------------------------------------------------------------------ taint
    def _params(self, fn: Node, taint: Taint, action: bool) -> None:
        params = fn.child_by_field_name("parameters")
        if params is None:
            return
        for p in params.named_children:
            target = p.child_by_field_name("pattern") or p
            if target.type == "assignment_pattern":
                target = target.child_by_field_name("left") or target
            names = _bound_names(target) if target.type in ("identifier", "object_pattern", "array_pattern") else []
            for local, prop in names:
                if action:
                    taint.names.setdefault(local, "action_arg")
                elif prop == "params":                 # `GET(req, { params })`
                    taint.names.setdefault(local, "path")
                elif local in ("user", "currentUser", "session", "authUser", "me"):
                    taint.callers.add(local)

    def _declarations(self, fn: Node, taint: Taint) -> None:
        """`const { id } = await params`, `const body = await req.json()`, `const { userId } = await auth()`."""
        decls: list[Node] = []
        stack = [fn]
        while stack:
            n = stack.pop()
            if n.type == "variable_declarator":
                decls.append(n)
            stack.extend(n.named_children)
        decls.sort(key=lambda d: d.start_byte)
        for d in decls:
            name, value = d.child_by_field_name("name"), d.child_by_field_name("value")
            if name is None or value is None:
                continue
            vtext = text(value)[:400]
            if _CALLER_DECL.search(vtext) or taint.is_caller(vtext):
                for local, _ in _bound_names(name) if name.type != "identifier" else [(text(name), "")]:
                    taint.callers.add(local)
                continue
            src = taint.source_of(vtext)
            if src is None:
                continue
            for local, _prop in (_bound_names(name) if name.type in ("object_pattern", "array_pattern")
                                 else [(text(name), text(name))]):
                if local not in taint.callers:
                    taint.names[local] = src[0]

    # ------------------------------------------------------------------------------------------ lookups
    def _call(self, mod: JsModule, call: Node, taint: Taint, depth: int, seen: frozenset[int]) -> list[DataAccess]:
        fn = call.child_by_field_name("function")
        args = call.child_by_field_name("arguments")
        if fn is None or args is None:
            return []
        if fn.type == "member_expression":
            prop = fn.child_by_field_name("property")
            obj = fn.child_by_field_name("object")
            if prop is not None and text(prop) in _CURSOR and obj is not None and obj.type == "call_expression":
                return self._call(mod, obj, taint, depth, seen)
        chain = text(call)[:3000]
        callee = text(fn).replace("\n", "").replace(" ", "")
        parts = callee.split(".")
        op_name = parts[-1]
        arg_text = text(args)[:3000]
        # Prisma: prisma.order.findUnique({ where })
        if len(parts) >= 3 and op_name in PRISMA_OPS and _PRISMA_BASE.match(".".join(parts[:-2])):
            return [self._access(mod, call, parts[-2], PRISMA_OPS[op_name], arg_text, taint)]
        # Drizzle relational: db.query.document.findFirst({ where })
        if len(parts) >= 4 and parts[-3] == "query" and op_name in ("findFirst", "findMany"):
            return [self._access(mod, call, parts[-2], "read" if op_name == "findFirst" else "list", arg_text,
                                 taint)]
        # Drizzle core: db.select().from(t).where(eq(t.id, id)) / db.update(t).set(..).where(..) / db.delete(t)
        dz = re.search(r"\.\s*(?:from|update|delete)\s*\(\s*(\w+)\s*\)", chain)
        if dz and re.search(r"\.\s*where\s*\(", chain) and re.match(r"^\s*(?:await\s+)?\w*(?:db|tx|database)\b",
                                                                  chain, re.I):
            op: AccessOp = "update" if re.search(r"\.\s*update\s*\(", chain) else \
                "delete" if re.search(r"\.\s*delete\s*\(", chain) else "read"
            return [self._access(mod, call, dz.group(1), op, chain[chain.find(".where"):], taint)]
        # Supabase: supabase.from("t").select().eq("id", id)
        sb = re.search(r"\.\s*from\s*\(\s*['\"`](\w+)['\"`]\s*\)", chain)
        if sb and re.search(r"supabase|sb\b|client", chain[:sb.start()], re.I):
            op = next((v for k, v in _SUPA_OPS.items() if re.search(r"\.\s*" + k + r"\s*\(", chain)), "read")
            acc = self._access(mod, call, sb.group(1), op, chain[sb.end():], taint)
            acc.note = "supabase"
            return [acc]
        # Mongo driver: db.collection("x").findOne({ _id })
        mc = re.search(r"collection\s*\(\s*['\"`](\w+)['\"`]\s*\)\s*\.\s*(\w+)\s*\(", chain)
        if mc and mc.group(2) in MODEL_OPS:
            return [self._access(mod, call, mc.group(1), MODEL_OPS[mc.group(2)], arg_text, taint)]
        # Sequelize / Mongoose: Order.findOne({ where: { id } }) / BasketModel.findByPk(id)
        if len(parts) == 2 and op_name in MODEL_OPS and re.match(r"^[A-Z]\w*$", parts[0]):
            return [self._access(mod, call, parts[0], MODEL_OPS[op_name], arg_text, taint)]
        # collections / repositories: allocationsCol.find(..), db.reviewsCollection.update(..), userRepo.findOne(..)
        if len(parts) >= 2 and op_name in MODEL_OPS and _COLLECTION.search(parts[-2]):
            return [self._access(mod, call, _COLLECTION.sub("", parts[-2]) or parts[-2], MODEL_OPS[op_name],
                                 arg_text, taint)]
        # raw SQL: sql`SELECT ... WHERE id = ${id}` / db.query("... WHERE id = $1", [id])
        sq = _SQL.search(chain)
        if sq and (call.child_by_field_name("arguments") is not None) and re.search(r"query|execute|sql|raw", callee,
                                                                                   re.I):
            op = "delete" if re.search(r"\bdelete\b", sq.group(0), re.I) else \
                "update" if re.match(r"\s*update", sq.group(0), re.I) else "read"
            return [self._access(mod, call, sq.group(1), op, chain, taint)]
        # the app's own helper: getDocumentById({ id }), crud functions, DAO methods
        return self._helper(mod, call, fn, args, taint, depth, seen)

    def _access(self, mod: JsModule, call: Node, table: str, op: AccessOp, key_text: str, taint: Taint) -> DataAccess:
        key_text = _expand_locals(call, key_text)
        data_text = key_text
        w = re.search(r"\bwhere\s*:\s*\{", key_text)
        if w is not None:                    # Prisma / Sequelize: only the `where` decides which record
            key_text = _braced_text(key_text, w.end() - 1)
        elif op == "create":
            key_text = ""
        src = None
        for m in re.finditer(r"(?<![\w$])([A-Za-z_$][\w$.?\[\]'\"]*)(?!\s*:(?!:))", key_text):
            s = taint.source_of(m.group(1))
            if s is not None and (src is None or _KEY_RANK[s[0]] < _KEY_RANK[src[0]]):
                src = s            # several request values: the URL id is the record key, a ?threshold is a filter
        scoped = taint.is_caller(key_text)
        acc = DataAccess(table=table, op=op, location=_loc(mod, call),
                         key_source=(src[0] if src else ("caller" if scoped else "constant")),
                         key_name=src[1] if src else None,
                         verdict="scoped" if scoped else "unchecked")
        if op in ("create", "update"):
            acc.privileged_fields = _privileged_from_request(data_text, taint)
        return acc

    def _helper(self, mod: JsModule, call: Node, fn: Node, args: Node, taint: Taint, depth: int,
                seen: frozenset[int]) -> list[DataAccess]:
        arg_nodes = [a for a in args.named_children if a.type != "comment"]
        tainted = [(i, a) for i, a in enumerate(arg_nodes)
                   if a.type not in FUNCS and taint.source_of(text(a)[:300]) is not None]
        name = text(fn).rsplit(".", 1)[-1]
        if not tainted:
            return []
        target = None
        if fn.type in ("identifier", "member_expression") and depth < MAX_DEPTH:
            sym = self.index.resolve_expr(mod, fn)
            node = unwrap(sym.node) if sym is not None and sym.node is not None and \
                sym.node.type != "__param__" else None
            if node is not None and node.type in FUNCS and node.id not in seen and sym is not None:
                target = (sym.module, node)
        if target is not None:
            hmod, hfn = target
            mapping = self._map_args(hfn, arg_nodes, taint)
            if any(v != "caller" for v in mapping.values()):
                found = self.analyse(hmod, hfn, arg_taint=mapping, depth=depth + 1, seen=seen,
                                     server_set=frozenset(taint.server_set))
                for f in found:
                    f.via = f.via or name
                    f.location = _loc(mod, call)
                return found
            return []
        vm = _HELPER_VERB.match(name)
        receiver = text(fn).split(".")[0] if fn.type == "member_expression" else ""
        if re.search(r"\.\s*auth\s*\.", text(fn)):
            return []
        if vm is None or not vm.group(1) or vm.group(1).lstrip("_") in _NOT_DATA or receiver in _NOT_DATA_RECEIVER:
            return []
        verb = re.match(r"[a-z]+", name)
        op = _VERB_OP.get(verb.group(0) if verb else "", "read")
        guess = re.sub(r"(?:By\w*|ById|s)$", "", vm.group(1) or "") or re.sub(r"(?i)dao|service|repo\w*|model|db$",
                                                                              "", text(fn).split(".")[0])
        src = taint.source_of(text(tainted[0][1])[:300])
        if src is None or (src[1] and is_credential(src[1])) or is_credential(name):
            return []
        return [DataAccess(table=guess or None, op=op, location=_loc(mod, call), key_source=src[0],
                           key_name=src[1] if src else None, verdict="unknown", via=name,
                           note="goes through a helper we couldn't read")]

    def _map_args(self, hfn: Node, arg_nodes: list[Node], taint: Taint) -> dict[str, KeySource]:
        params = hfn.child_by_field_name("parameters")
        if params is None:
            return {}
        out: dict[str, KeySource] = {}
        plist = [p.child_by_field_name("pattern") or p for p in params.named_children]
        for i, a in enumerate(arg_nodes[:len(plist)]):
            p = plist[i]
            if a.type in FUNCS:
                continue
            if p.type == "assignment_pattern":
                p = p.child_by_field_name("left") or p
            ua = unwrap(a)
            if ua is not None and ua.type == "object" and p.type == "object_pattern":
                props: dict[str, Node] = {}
                for pr in ua.named_children:
                    if pr.type == "pair":
                        k, v = pr.child_by_field_name("key"), pr.child_by_field_name("value")
                        if k is not None and v is not None:
                            props[text(k)] = v
                    elif pr.type == "shorthand_property_identifier":
                        props[text(pr)] = pr
                for local, prop in _bound_names(p):
                    v = props.get(prop)
                    if v is not None:
                        if taint.is_caller(text(v)):
                            out[local] = "caller"
                            continue
                        s = taint.source_of(text(v)[:300])
                        if s is not None:
                            out[local] = s[0]
            elif p.type == "identifier":
                if taint.is_caller(text(a)):
                    out[text(p)] = "caller"
                    continue
                s = taint.source_of(text(a)[:300])
                if s is not None:
                    out[text(p)] = s[0]
        return out

    # ------------------------------------------------------------------------------------------ verdicts
    def _verdicts(self, mod: JsModule, fn: Node, out: list[DataAccess]) -> None:
        if not out:
            return
        fa = self.guards.analyse(mod, fn)
        owner_gate = next((g for g in fa.gates if g.kind == "ownership" or
                           any(OWNERSHIP_COND.search(text(c)) for c, _ in g.conds)), None)
        role_gate = next((g for g in fa.gates if g.kind == "role"), None)
        non_refusing = _compare_without_refusal(fn)
        service_role = bool(re.search(r"SERVICE_ROLE|service_?role|supabaseAdmin|createAdminClient", fa.all_text,
                                      re.I))
        for a in out:
            if a.verdict != "unchecked" or a.key_source in ("constant", "caller"):
                if a.verdict == "unchecked" and a.op != "list":
                    a.verdict = "scoped" if a.key_source == "caller" else a.verdict
                continue
            if owner_gate is not None:
                a.verdict, a.evidence = "checked", _loc(mod, owner_gate.node)
            elif role_gate is not None:
                a.verdict, a.evidence = "role_gated", _loc(mod, role_gate.node)
            elif a.note == "supabase" and not service_role:
                a.verdict = "relies_on_rls"
            elif non_refusing is not None:
                a.evidence, a.note = _loc(mod, non_refusing), "compares the owner but still returns the record"
            if a.note == "supabase":
                a.note = "" if a.verdict != "relies_on_rls" else "Supabase user client: protected only by RLS"


def server_set_fields(index: JsIndex, mod: JsModule, node: Node) -> frozenset[str]:
    """`security.appendUserId()` middleware: `req.body.UserId = <the logged-in user's id>`. Those request fields are
    set by the server before the handler runs, so the handler reading them is reading the caller's identity."""
    target: Node | None = unwrap(node)
    m = mod
    if target is not None and target.type in ("call_expression", "identifier", "member_expression"):
        callee = target.child_by_field_name("function") if target.type == "call_expression" else target
        sym = index.resolve_expr(mod, callee) if callee is not None else None
        if sym is not None and sym.node is not None and sym.node.type != "__param__":
            target, m = unwrap(sym.node), sym.module
            if target is not None and target.type in FUNCS and node.type == "call_expression":
                target = returned_function(target) or target
    del m
    if target is None or target.type not in FUNCS:
        return frozenset()
    out = set()
    for a in re.finditer(r"\breq(?:uest)?\s*\.\s*body\s*\.\s*(\w+)\s*=(?!=)\s*([^;\n]+)", text(target)[:50_000]):
        if not re.search(r"\breq(?:uest)?\s*\.\s*(?:body|query|params)\b", a.group(2)):
            out.add(a.group(1))
    return frozenset(out)


def _expand_locals(call: Node, key_text: str) -> str:
    """Add the text of local query objects / builder functions the lookup's arguments name (one level)."""
    extra = []
    for name in dict.fromkeys(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)\b(?!\s*:(?!:))", key_text[:600])):
        if name in ("await", "where", "new", "true", "false", "null", "undefined", "parseInt", "Number", "String"):
            continue
        d = find_local(call, name)
        if d is None or type(d).__name__ == "_ParamMarker":
            continue
        u = unwrap(d)
        if u is not None and u.type in ("object", *FUNCS) and u.end_byte - u.start_byte < 4000:
            extra.append(text(u))
    return key_text + ("\n" + "\n".join(extra) if extra else "")


def _inner_of_chain(call: Node) -> bool:
    """`a.from(t).where(x)`: only the outermost call is the lookup; inner calls are parts of the same chain."""
    p = call.parent
    return p is not None and p.type == "member_expression" and p.parent is not None and \
        p.parent.type == "call_expression"


def _compare_without_refusal(fn: Node) -> Node | None:
    """`if (order.userId !== user.id) { response.flag = ... }`: an owner comparison whose branch doesn't stop."""
    stack = [fn]
    while stack:
        n = stack.pop()
        if n.type == "if_statement":
            cond = n.child_by_field_name("condition")
            cons = n.child_by_field_name("consequence")
            if cond is not None and cons is not None and OWNERSHIP_COND.search(text(cond)) and \
                    not re.search(r"\breturn\b|\bthrow\b|\bnotFound\s*\(|\bredirect\s*\(|\bforbidden\s*\(|"
                                  r"\bunauthorized\s*\(|\.status\s*\(\s*40[134]", text(cons)):
                return n
        stack.extend(c for c in n.named_children if c.type not in FUNCS or c == fn)
    return None


def _privileged_from_request(data_text: str, taint: Taint) -> list[str]:
    """Owner / privilege fields a create or update takes from the request:
    `role: body.role`; `data: userData` after `userData.role = body.role` (OopsSec sign-up); `data: req.body` or
    `...body` (every field the client sends, "*": the rule decides with the schema's privileged columns)."""
    out: list[str] = []
    for m in _PRIV_FIELD.finditer(data_text):
        value = m.group(2).strip()
        if taint.source_of(value) is not None and not taint.is_caller(value):
            out.append(m.group(1))
    d = re.search(r"\bdata\s*:\s*([\w$.]+)\s*[,}\n]", data_text)
    if d is not None:
        var = d.group(1)
        src = taint.source_of(var)
        decl = re.search(r"(?:const|let|var)\s+" + re.escape(var) + r"\b[^=]*=\s*(\S)", taint.fn_text) \
            if re.match(r"^[\w$]+$", var) else None
        built_here = decl is not None and decl.group(1) == "{"     # a literal listing its own fields
        if src is not None and src[0] in ("body", "action_arg") and not built_here and not taint.is_caller(var):
            out.append("*")
        elif re.match(r"^[\w$]+$", var):
            for a in re.finditer(r"(?<![\w$.])" + re.escape(var) + r"\s*\.\s*(\w+)\s*=\s*([^;\n]+)", taint.fn_text):
                if _PRIV_NAME.match(a.group(1)) and taint.source_of(a.group(2)) is not None and \
                        not taint.is_caller(a.group(2)):
                    out.append(a.group(1))
    for sp in re.finditer(r"\.\.\.\s*([\w$.]+)", data_text):
        src = taint.source_of(sp.group(1))
        if src is not None and src[0] in ("body", "action_arg"):
            out.append("*")
    return list(dict.fromkeys(out))


_PRIV_NAME = re.compile(r"^(?:role|roles|isAdmin|is_admin|isSuperuser|is_superuser|isStaff|permissions|userId|user_id|"
                        r"UserId|ownerId|owner_id|authorId|author_id)$")


def privileged_assignments(fn: Node, taint_text_has_source: bool = True) -> list[str]:
    """`userData.role = body.role`: privilege/owner fields set from the request before a create (OopsSec sign-up)."""
    out = []
    for m in _PRIV_ASSIGN.finditer(text(fn)[:200_000]):
        if re.search(r"\b(?:body|req\.body|params|query|formData|input|data)\b", m.group(2)):
            out.append(m.group(1))
    return out


def string_or_none(node: Node | None) -> str | None:
    return string_value(node)
