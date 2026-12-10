"""Feature 7, JavaScript / TypeScript: does a request value reach a dangerous call unchanged?

  const { searchParams } = new URL(request.url)          <- source: the query string
  const query = parsed.data.q ?? ""                       <- still the request's text (z.string() keeps it)
  const sql = `SELECT ... LIKE '%${query}%'`              <- pasted into SQL text
  await prisma.$queryRawUnsafe(sql)                       <- sink => injection.sql

How: the function's statements are read in source order. Each variable holds a value (`Val`): the request values
it may contain (`Origin`s), and for each one the kinds of sink it is already protected against (number
conversion, an allowlist that refuses, basename, quote doubling, a strict zod type ...). A sink reports every
origin that is not protected for its kind. The app's own helpers are followed (3 deep) with the caller's values
mapped onto their parameters, both for sinks inside them and for what they return.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field, replace

from scanner.engine.appmodel.js_index import JsIndex, JsModule, Node, string_value, text, unwrap
from scanner.engine.appmodel.nextguards import FUNCS, returned_function
from scanner.engine.injection import sinks as S
from scanner.engine.taint.js_taint import bound_names
from scanner.shared.appmodel import Flow, FlowKind, FlowSource, FlowVerdict
from scanner.shared.findings import Location

MAX_DEPTH = 3
MAX_NODES = 30_000
MAX_HELPER_RUNS = 80

# request.<prop> -> where the value comes from (Express `req`, Next.js `request`)
REQ_PROPS: dict[str, FlowSource] = {
    "query": "query", "body": "body", "params": "path", "headers": "header", "cookies": "cookie",
    "signedCookies": "cookie", "file": "upload", "files": "upload", "url": "query", "originalUrl": "query",
    "nextUrl": "query", "searchParams": "query"}
_OBJ_SOURCES = frozenset({"query", "body", "action_arg"})     # can arrive as objects ({"$ne": 1}, ?a[$ne]=1)
_ZOD_SAFE = re.compile(r"^z\s*\.\s*(?:coerce\s*\.\s*)?(?:number|bigint|boolean|date|enum|nativeEnum|literal|uuid|"
                       r"cuid2?|ulid|int)\b|\.\s*(?:uuid|cuid2?|ulid|int|ip|datetime)\s*\(|"
                       r"\.\s*regex\s*\(\s*/\^[\w\[\]\\\-.]+\$/")
_REFUSES = re.compile(r"\breturn\b|\bthrow\b|\bnotFound\s*\(|\bredirect\s*\(|\bnext\s*\(\s*\w|"
                      r"\.\s*(?:status|sendStatus)\s*\(\s*4\d\d|\bforbidden\s*\(|\bunauthorized\s*\(")


@dataclass(frozen=True, eq=False)
class Origin:
    source: FlowSource
    name: str | None
    loc: Location
    safe: frozenset[str] = frozenset()
    weak: frozenset[str] = frozenset()
    note: str = ""
    obj: bool = False
    unknown: str | None = None          # an unreadable helper it went through ("escapeSql")
    schema: str | None = None           # the zod schema it was parsed with (text)
    steps: tuple[Location, ...] = ()    # helper calls on the way
    via: str | None = None


Val = tuple[Origin, ...]
NONE: Val = ()


def _union(*vals: Val) -> Val:
    out: dict[Origin, None] = {}
    for v in vals:
        for o in v:
            out[o] = None
    return tuple(out)[:12]


def _map(val: Val, **changes: object) -> Val:
    return tuple(replace(o, **changes) for o in val)  # type: ignore[arg-type]


def _safe(val: Val, kinds: frozenset[str]) -> Val:
    return tuple(replace(o, safe=o.safe | kinds) for o in val)


def _weak(val: Val, kinds: frozenset[str], note: str) -> Val:
    return tuple(replace(o, weak=o.weak | (kinds - o.safe), note=o.note or note) for o in val)


def _loc(mod: JsModule, node: Node) -> Location:
    return Location(path=mod.path, line=node.start_point.row + 1)


def _args(call: Node) -> list[Node]:
    a = call.child_by_field_name("arguments")
    if a is None or a.type == "template_string":
        return []
    return [c for c in a.named_children if c.type != "comment"]


def _callee_text(call: Node) -> str:
    return re.sub(r"\s+|\?(?=\.)", "", text(call.child_by_field_name("function") or call.child_by_field_name(
        "constructor"))[:200])


def _walk(node: Node) -> Iterator[Node]:
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.named_children))


@dataclass
class _Ctx:
    mod: JsModule
    fn: Node
    env: dict[str, Val]
    req: set[str]                       # names holding the request object
    ctx: set[str]                       # Next.js 2nd parameter (`context.params`)
    exprs: dict[str, Node] = field(default_factory=dict)   # last value assigned to each name (shape checks)
    lookups: dict[str, set[str]] = field(default_factory=dict)  # `p = findUnique({ where: { id } })`: p -> {id}
    aliases: dict[str, str] = field(default_factory=dict)  # `u = new URL(x)`: checking u checks x
    flows: list[Flow] = field(default_factory=list)
    ret: Val = NONE
    depth: int = 0
    seen: frozenset[int] = frozenset()
    client: bool = False


class JsFlows:
    def __init__(self, index: JsIndex) -> None:
        self.index = index
        self._runs = 0
        self._call_cache: dict[tuple[int, int], tuple[list[Flow], Val]] = {}

    # ------------------------------------------------------------------------------------------ entry points
    def analyse(self, mod: JsModule, fn: Node, *, mode: str) -> list[Flow]:
        """mode: express | next | action | page | client. Flows from request values to sinks in `fn`."""
        self._runs = 0
        self._call_cache = {}
        inner = returned_function(fn)
        if inner is not None:                       # factory: `searchProducts () { return (req, res) => ... }`
            fn = inner
        cx = _Ctx(mod=mod, fn=fn, env={}, req=set(), ctx=set(), client=mode == "client")
        self._params(cx, mode)
        try:
            self._run(cx)
        except RecursionError:
            return []
        return _dedupe(cx.flows)

    def _params(self, cx: _Ctx, mode: str) -> None:
        params = cx.fn.child_by_field_name("parameters") or cx.fn.child_by_field_name("parameter")
        if params is None:
            return
        plist = [params] if params.type == "identifier" else \
            [p.child_by_field_name("pattern") or p for p in params.named_children if p.type != "comment"]
        for i, p in enumerate(plist):
            if p.type == "assignment_pattern":
                p = p.child_by_field_name("left") or p
            if mode == "action":
                for local, prop in (bound_names(p) if p.type != "identifier" else [(text(p), text(p))]):
                    cx.env[local] = (Origin("action_arg", prop, _loc(cx.mod, p), obj=True),)
                continue
            if i == 0 and mode in ("express", "next"):
                if p.type == "identifier":
                    cx.req.add(text(p))
                elif p.type == "object_pattern":
                    for local, prop in bound_names(p):
                        v = self._req_member(cx, prop, p)
                        if v:
                            cx.env[local] = v
            elif (i == 1 and mode == "next") or (i == 0 and mode == "page"):
                if p.type == "identifier":
                    cx.ctx.add(text(p))
                elif p.type == "object_pattern":
                    for local, prop in bound_names(p):
                        if prop in ("params", "searchParams"):
                            cx.env[local] = (Origin("path" if prop == "params" else "query", None,
                                                    _loc(cx.mod, p)),)

    def _req_member(self, cx: _Ctx, prop: str, at: Node) -> Val:
        src = REQ_PROPS.get(prop)
        if src is None:
            return NONE
        name = "@url" if prop in ("url", "originalUrl", "nextUrl") else None
        return (Origin(src, name, _loc(cx.mod, at), obj=src in _OBJ_SOURCES and prop in ("query", "body")),)

    # ------------------------------------------------------------------------------------------ the walk
    def _run(self, cx: _Ctx) -> None:
        body = cx.fn.child_by_field_name("body")
        if body is None:
            return
        if body.type != "statement_block":              # `(x) => expr`
            self._visit(cx, body)
            cx.ret = _union(cx.ret, self.ev(cx, body))
            return
        self._visit(cx, body)

    def _visit(self, cx: _Ctx, node: Node, budget: list[int] | None = None) -> None:
        budget = budget if budget is not None else [MAX_NODES]
        budget[0] -= 1
        if budget[0] < 0:
            return
        t = node.type
        if t in FUNCS and node != cx.fn:
            # callbacks (`.then(r => ...)`, `entries.map(async e => ...)`) run with the outer variables
            b = node.child_by_field_name("body")
            if b is not None:
                saved_ret = cx.ret
                self._visit(cx, b, budget)
                cx.ret = saved_ret
            return
        if t == "variable_declarator":
            value = node.child_by_field_name("value")
            name = node.child_by_field_name("name")
            if value is not None:
                self._visit(cx, value, budget)
                if name is not None:
                    self._bind(cx, name, value)
            return
        if t == "assignment_expression" or t == "augmented_assignment_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if right is not None:
                self._visit(cx, right, budget)
            if left is not None and right is not None:
                self._assign(cx, node, left, right, augmented=t != "assignment_expression")
            return
        if t == "if_statement":
            self._if(cx, node, budget)
            return
        if t == "return_statement":
            for c in node.named_children:
                self._visit(cx, c, budget)
                cx.ret = _union(cx.ret, self.ev(cx, c))
            return
        for c in node.named_children:
            self._visit(cx, c, budget)
        if t in ("call_expression", "new_expression"):
            self._call_site(cx, node)
        elif t == "pair":
            self._where_pair(cx, node)

    def _bind(self, cx: _Ctx, name: Node, value: Node) -> None:
        v = self.ev(cx, value)
        if name.type == "identifier":
            n = text(name)
            cx.env[n] = v
            cx.exprs[n] = value
            uv = unwrap(value)
            self._note_lookup(cx, n, value)
            if uv is not None and uv.type == "new_expression" and _callee_text(uv) == "URL":
                a = _args(uv)
                if a and unwrap(a[0]) is not None and unwrap(a[0]).type == "identifier":  # type: ignore[union-attr]
                    cx.aliases[n] = text(unwrap(a[0]))
            return
        uv = unwrap(value)
        for local, prop in bound_names(name):
            if uv is not None and uv.type == "identifier" and text(uv) in cx.req:
                cx.env[local] = self._req_member(cx, prop, name)
            elif uv is not None and uv.type == "identifier" and text(uv) in cx.ctx and prop in ("params",
                                                                                              "searchParams"):
                cx.env[local] = (Origin("path" if prop == "params" else "query", None, _loc(cx.mod, name)),)
            else:
                cx.env[local] = self._prop(v, prop)

    @staticmethod
    def _note_lookup(cx: _Ctx, name: str, value: Node) -> None:
        """`order = await prisma.order.findUnique({ where: { id } })`: if a missing `order` is refused, `id` names an
        existing record."""
        uv = unwrap(value)
        if uv is not None and uv.type == "call_expression" and _LOOKUP.search(_callee_text(uv)):
            keys = {k for k in re.findall(r"[A-Za-z_$][\w$]*", text(uv.child_by_field_name("arguments"))[:600])
                    if cx.env.get(k)}
            if keys:
                cx.lookups[name] = keys

    def _assign(self, cx: _Ctx, node: Node, left: Node, right: Node, *, augmented: bool) -> None:
        v = self.ev(cx, right)
        if left.type == "identifier":
            n = text(left)
            cx.env[n] = _union(cx.env.get(n, NONE), v) if augmented else v
            if not augmented:
                cx.exprs[n] = right
                self._note_lookup(cx, n, right)
        elif left.type in ("member_expression", "subscript_expression"):
            base = left.child_by_field_name("object")
            lt = re.sub(r"\s+", "", text(left))
            if cx.client and re.fullmatch(r"(?:window\.|document\.)?location(?:\.href)?", lt) and \
                    not self._fixed_target(cx, right):
                self._report(cx, "redirect", lt, node, right, v)
            root = base
            while root is not None and root.type in ("member_expression", "subscript_expression"):
                root = root.child_by_field_name("object")
            if root is not None and root.type == "identifier" and v:
                rn = text(root)
                cx.env[rn] = _union(cx.env.get(rn, NONE), _map(v, obj=False))

    # ------------------------------------------------------------------------------------------ checks (if)
    def _if(self, cx: _Ctx, node: Node, budget: list[int]) -> None:
        cond = node.child_by_field_name("condition")
        cons = node.child_by_field_name("consequence")
        alt = node.child_by_field_name("alternative")
        if cond is not None:
            self._visit(cx, cond, budget)
        checks = self._checks(cx, cond) if cond is not None else []
        cons_refuses = cons is not None and bool(_REFUSES.search(text(cons)[:4000])) and _short(cons)
        alt_refuses = alt is not None and bool(_REFUSES.search(text(alt)[:4000])) and _short(alt)
        persistent: list[tuple[str, frozenset[str], bool, str]] = []
        missing = re.fullmatch(r"\(?\s*!\s*([\w$]+)\s*\)?|\(?\s*([\w$]+)\s*===?\s*(?:null|undefined)\s*\)?|"
                               r"\(?\s*([\w$]+)(?:\??\.\w+)*\.length\s*===?\s*0\s*\)?",
                               text(cond).strip() if cond is not None else "")
        if missing and cons_refuses:            # an id that must match an existing record (refused otherwise)
            for v in cx.lookups.get(missing.group(1) or missing.group(2) or missing.group(3), set()):
                persistent.append((v, S.ALL - {"sql", "nosql"}, False, ""))
        positive: list[tuple[str, frozenset[str], bool, str]] = []
        for var, kinds, valid_if_true, weak_note in checks:
            if cons_refuses and not valid_if_true:
                persistent.append((var, kinds, bool(weak_note), weak_note))
            elif valid_if_true:
                positive.append((var, kinds, bool(weak_note), weak_note))
                if alt_refuses:
                    persistent.append((var, kinds, bool(weak_note), weak_note))
        saved: dict[str, Val] = {}
        for var, kinds, weak, note in positive:
            for n in self._names_for(cx, var):
                saved.setdefault(n, cx.env.get(n, NONE))
                cx.env[n] = _weak(cx.env[n], kinds, note) if weak else _safe(cx.env.get(n, NONE), kinds)
        if cons is not None:
            self._visit(cx, cons, budget)
        for n, old in saved.items():
            cx.env[n] = old
        if cons_refuses:
            self._apply(cx, persistent)
        if alt is not None:
            self._visit(cx, alt, budget)
        if not cons_refuses:
            self._apply(cx, persistent)

    def _apply(self, cx: _Ctx, checks: list[tuple[str, frozenset[str], bool, str]]) -> None:
        for var, kinds, weak, note in checks:
            for n in self._names_for(cx, var):
                cx.env[n] = _weak(cx.env.get(n, NONE), kinds, note) if weak else _safe(cx.env.get(n, NONE), kinds)

    def _names_for(self, cx: _Ctx, var: str) -> list[str]:
        out = [var]
        if var in cx.aliases:
            out.append(cx.aliases[var])
        return [n for n in out if n in cx.env]

    def _checks(self, cx: _Ctx, cond: Node) -> list[tuple[str, frozenset[str], bool, str]]:
        """(variable, kinds it protects, condition-true-means-valid, weak note) for each recognised check."""
        ct = text(cond)[:2000]
        out: list[tuple[str, frozenset[str], bool, str]] = []
        for var in [n for n, v in cx.env.items() if v and re.search(r"(?<![\w$.])" + re.escape(n) + r"\b", ct)]:
            v = re.escape(var)
            vx = v + r"(?:\s*\??\.\s*(?:hostname|host|origin|href|protocol|pathname))?"
            # allowlist: ALLOWED.includes(x) / set.has(x) / [..].includes(x)
            for m in re.finditer(r"(!\s*)?(?:\(\s*)?([\w$.]+|\[[^\]]*\])\s*\.\s*(?:includes|has)\s*\(\s*" + vx +
                                 r"\s*\)", ct):
                lst = m.group(2)
                if not cx.env.get(lst.split(".")[0]):
                    kinds = frozenset({"ssrf", "redirect"}) if re.search(r"\.\s*(?:hostname|host|origin)", m.group(0)) \
                        else S.ALL
                    out.append((var, kinds, not m.group(1), ""))
            # equality with constants: x === "a" / x !== "b"
            for m in re.finditer(r"(?<![\w$.])" + v + r"\s*(===|==|!==|!=)\s*['\"`\d]|['\"`\d][^'\"`]*['\"`]?\s*"
                                 r"(===|==|!==|!=)\s*" + v + r"\b(?!\s*\.)", ct):
                op = m.group(1) or m.group(2)
                out.append((var, S.ALL, "!" not in op, ""))
            # anchored allowlist regex: /^[a-z0-9_-]+$/.test(x)
            for m in re.finditer(r"(!\s*)?/\^([^/]*)\$/[a-z]*\s*\.\s*test\s*\(\s*" + v + r"\s*\)", ct):
                if not re.search(r"\.[*+]", m.group(2)):
                    out.append((var, S.ALL, not m.group(1), ""))
            # bad-value tests: x.includes("..") / x.includes("/") / x.indexOf("..") !== -1 / /\.\./.test(x)
            for m in re.finditer(r"(!\s*)?" + v + r"\s*\.\s*(?:includes|indexOf)\s*\(\s*['\"`](\.\.|/|\\\\|\\0)"
                                 r"['\"`]\s*\)(\s*(?:!==?|>=?|===?)\s*-?\d)?", ct):
                bad = not m.group(1)
                if m.group(3) and re.search(r"===?\s*-1", m.group(3)):
                    bad = not bad
                out.append((var, frozenset({"path"}), not bad, ""))
            for m in re.finditer(r"(!\s*)?/[^/]*\\\.\\\.[^/]*/[a-z]*\s*\.\s*test\s*\(\s*" + v + r"\s*\)", ct):
                out.append((var, frozenset({"path"}), bool(m.group(1)), ""))
            # redirects: x.startsWith("/") && !x.startsWith("//")
            sw = re.search(r"(!\s*)?" + v + r"\s*\.\s*startsWith\s*\(\s*['\"`]/['\"`]\s*\)", ct)
            if sw:
                double = re.search(v + r"\s*\.\s*startsWith\s*\(\s*['\"`](?://|\\\\)['\"`]\s*\)", ct)
                out.append((var, frozenset({"redirect"}), not sw.group(1),
                            "" if double else "only checks that it starts with '/': '//evil.com' passes"))
            # resolve-then-prefix (paths): resolved.startsWith(baseDir)
            for m in re.finditer(r"(!\s*)?" + v + r"\s*\.\s*startsWith\s*\(\s*([\w$.]+)\s*(?:\+\s*[^)]*)?\)", ct):
                if not cx.env.get(m.group(2).split(".")[0]):
                    out.append((var, frozenset({"path"}), not m.group(1), ""))
                    out.append((var, frozenset({"redirect", "ssrf"}), not m.group(1),
                                f"prefix check startsWith({m.group(2)}) can be bypassed without a trailing '/'"))
            # typeof x === "string" (NoSQL operator objects)
            for m in re.finditer(r"typeof\s+" + v + r"\s*(===|==|!==|!=)\s*['\"`]string['\"`]", ct):
                out.append((var, frozenset({"nosql"}), "!" not in m.group(1), ""))
            # isNaN(x): numbers only
            for m in re.finditer(r"(!\s*)?(?:Number\s*\.\s*)?isNaN\s*\(\s*(?:Number\s*\(\s*)?" + v, ct):
                out.append((var, S.ALL, bool(m.group(1)), ""))
            # a helper named like an allowlist: isRedirectAllowed(x) / isValidUrl(x)
            for m in re.finditer(r"(!\s*)?(?:await\s+)?([\w$.]+)\s*\(\s*" + vx + r"\s*[,)]", ct):
                name = m.group(2).rsplit(".", 1)[-1]
                if not S.CHECK_HELPER.search(name) or name in ("includes", "has", "test", "startsWith"):
                    continue
                kinds, note = self._helper_check(cx, cond, m.group(2), name)
                out.append((var, kinds, not m.group(1), note))
        return out

    def _helper_check(self, cx: _Ctx, cond: Node, callee: str, name: str) -> tuple[frozenset[str], str]:
        """What an allowlist helper really checks: `url.includes(allowed)` can be bypassed; exact host / origin
        comparisons can't. Unreadable = weak (needs triage)."""
        node = next((n for n in _walk(cond) if n.type in ("identifier", "member_expression") and
                     re.sub(r"\s+", "", text(n)) == callee), None)
        sym = self.index.resolve_expr(cx.mod, node) if node is not None else None
        body = text(unwrap(sym.node))[:6000] if sym is not None and sym.node is not None and \
            sym.node.type != "__param__" else ""
        kinds = frozenset({"redirect", "ssrf", "path", "sql", "nosql", "command", "code"})
        if not body:
            return kinds, f"{name}() could not be read"
        if re.search(r"\.\s*includes\s*\(\s*\w+\s*\)", body) and not re.search(
                r"hostname|\.host\b|\.origin\b", body):
            return kinds, f"{name}() matches with includes(): 'https://evil.com/?<allowed url>' passes"
        if re.search(r"\.\s*startsWith\s*\(\s*\w+\s*\)", body) and not re.search(r"hostname|\.host\b|\.origin\b",
                                                                              body):
            return kinds, f"{name}() matches a prefix: an allowed URL without a trailing '/' can be extended"
        return kinds, ""

    # ------------------------------------------------------------------------------------------ values
    def ev(self, cx: _Ctx, node: Node | None, depth: int = 0) -> Val:
        if node is None or depth > 40:
            return NONE
        t = node.type
        if t in ("parenthesized_expression", "as_expression", "non_null_expression", "type_assertion",
                 "satisfies_expression", "await_expression", "spread_element", "expression_statement"):
            return _union(*(self.ev(cx, c, depth + 1) for c in node.named_children[:1]))
        if t == "identifier":
            return cx.env.get(text(node), NONE)
        if t in ("member_expression", "subscript_expression"):
            obj = node.child_by_field_name("object")
            prop_node = node.child_by_field_name("property") or node.child_by_field_name("index")
            prop = (string_value(prop_node) or "") if prop_node is not None and prop_node.type == "string" else \
                text(prop_node)
            uo = unwrap(obj)
            if uo is not None and uo.type == "identifier" and text(uo) in cx.req:
                return self._req_member(cx, prop, node)
            if uo is not None and uo.type == "identifier" and text(uo) in cx.ctx and prop in ("params",
                                                                                         "searchParams"):
                return (Origin("path" if prop == "params" else "query", None, _loc(cx.mod, node)),)
            base = self.ev(cx, obj, depth + 1)
            if not base:
                return NONE
            if prop_node is not None and prop_node.type not in ("property_identifier", "string",
                                                                "private_property_identifier"):
                prop = ""
            return self._prop(base, prop)
        if t == "template_string":
            return _map(_union(*(self.ev(cx, c.named_children[0] if c.named_children else None, depth + 1)
                                 for c in node.named_children if c.type == "template_substitution")), obj=False)
        if t == "binary_expression":
            op = node.child_by_field_name("operator")
            ops = text(op) if op is not None else ""
            if ops in ("+", "||", "??", "&&"):
                return _map(_union(self.ev(cx, node.child_by_field_name("left"), depth + 1),
                                   self.ev(cx, node.child_by_field_name("right"), depth + 1)),
                            **({"obj": False} if ops == "+" else {}))
            return NONE
        if t == "ternary_expression":
            cons = self.ev(cx, node.child_by_field_name("consequence"), depth + 1)
            m = re.fullmatch(r"\(?\s*(?:\[[^\]]*\]|[\w$.]+)\s*\.\s*(?:includes|has)\s*\(([\s\S]+)\)\s*\)?",
                             text(node.child_by_field_name("condition"))[:600].strip())
            if m and re.sub(r"\s+", "", m.group(1)) == re.sub(r"\s+", "", text(node.child_by_field_name(
                    "consequence"))[:600]):
                cons = _safe(cons, S.ALL)
            return _union(cons, self.ev(cx, node.child_by_field_name("alternative"), depth + 1))
        if t == "object":
            return _map(_union(*(self.ev(cx, c.child_by_field_name("value") if c.type == "pair" else c, depth + 1)
                                 for c in node.named_children
                                 if c.type in ("pair", "spread_element", "shorthand_property_identifier"))),
                        obj=False)
        if t == "shorthand_property_identifier":
            return cx.env.get(text(node), NONE)
        if t == "array":
            return _union(*(self.ev(cx, c, depth + 1) for c in node.named_children))
        if t in ("call_expression", "new_expression"):
            return self._call_value(cx, node, depth)
        return NONE

    def _prop(self, base: Val, prop: str) -> Val:
        if prop in ("length", "size"):
            return NONE
        out = []
        for o in base:
            if o.name == "@url" and prop in ("origin", "host", "hostname", "protocol", "port", "href", "pathname"):
                continue                       # the server's own address (Host is checked by the platform)
            if o.schema is not None and prop:
                kind = _zod_field(o.schema, prop)
                if kind == "safe":
                    continue
                if kind == "string":
                    o = replace(o, schema=None)
            out.append(replace(o, name=prop or o.name, obj=o.obj and o.source in _OBJ_SOURCES))
        return tuple(out)

    def _call_value(self, cx: _Ctx, call: Node, depth: int) -> Val:
        fn = call.child_by_field_name("function") or call.child_by_field_name("constructor")
        callee = _callee_text(call)
        args = _args(call)
        parts = callee.split(".")
        last = parts[-1]
        # request sources reached through calls
        if fn is not None and fn.type == "member_expression":
            recv = unwrap(fn.child_by_field_name("object"))
            if recv is not None and recv.type == "identifier" and text(recv) in cx.req:
                if last in ("json", "formData"):
                    return (Origin("body", None, _loc(cx.mod, call), obj=last == "json"),)
                if last in ("text", "arrayBuffer", "blob"):
                    return (Origin("raw_body", None, _loc(cx.mod, call)),)
                if last in ("get", "header") and args:
                    return (Origin("header", string_value(args[0]), _loc(cx.mod, call)),)
                if last == "param" and args:
                    return (Origin("query", string_value(args[0]), _loc(cx.mod, call)),)
        if callee in ("headers", "cookies") and not args and not cx.client:
            return (Origin("header" if callee == "headers" else "cookie", None, _loc(cx.mod, call)),)
        if cx.client and callee in ("useSearchParams", "useParams"):
            return (Origin("query", None, _loc(cx.mod, call)),)
        if cx.client and callee == "URLSearchParams" and args and re.search(r"location\s*\.\s*search",
                                                                            text(args[0])):
            return (Origin("query", None, _loc(cx.mod, call)),)
        if callee == "URL":                                   # new URL(x, base): x decides; base only if x is relative
            return self.ev(cx, args[0], depth + 1) if args else NONE
        if callee in S.JS_NUMBER_FUNCS or parts[0] == "Math" or _NOT_INPUT.search(last):
            return NONE
        arg_vals = [self.ev(cx, a, depth + 1) if a.type not in FUNCS else NONE for a in args]
        tainted_args = _union(*arg_vals)
        passes_req = any(_is_req_arg(cx, a) for a in args)
        # methods on a tainted value: x.trim(), searchParams.get("q"), x.replace(...)
        if fn is not None and fn.type == "member_expression":
            recv_node = fn.child_by_field_name("object")
            rv = self.ev(cx, recv_node, depth + 1)
            if rv:
                if last in S.JS_BOOL_METHODS:
                    return NONE
                if last in ("get", "getAll") and args:
                    return _map(rv, name=string_value(args[0]) or None, obj=False, schema=None)
                if last in ("replace", "replaceAll") and args:
                    return _replace_effect(_map(rv, obj=False), args)
                if last in ("parse", "safeParse", "parseAsync", "safeParseAsync"):
                    return rv
                return _map(_union(rv, tainted_args), obj=False)
            if not tainted_args and not passes_req:
                return NONE
            if last in ("basename",) and parts[0] in ("path", "posix", "win32"):
                return _safe(tainted_args, frozenset({"path"}))
            if callee in ("JSON.parse",):
                return tuple(replace(o, obj=True, source="body" if o.source == "raw_body" else o.source)
                             for o in tainted_args)
            if last in ("parse", "safeParse", "parseAsync", "safeParseAsync") and recv_node is not None:
                schema = self._zod_text(cx, recv_node)
                return _map(tainted_args, schema=schema) if schema else tainted_args
            if callee in ("path.join", "path.resolve", "path.normalize", "join", "resolve", "JSON.stringify",
                          "Object.fromEntries", "Buffer.from", "util.format", "Object.assign"):
                return _map(tainted_args, obj=False)
        elif not tainted_args and not passes_req:
            return NONE
        if callee == "String":
            return _map(_safe(tainted_args, frozenset({"nosql"})), obj=False)
        if callee == "encodeURIComponent":
            return _map(_safe(tainted_args, frozenset({"redirect", "ssrf", "command", "path"})), obj=False)
        if callee == "basename":
            return _safe(tainted_args, frozenset({"path"}))
        if callee in ("join", "resolve", "normalize", "format"):
            return _map(tainted_args, obj=False)
        # the app's own helper: follow it, with the caller's values mapped onto its parameters
        flows, ret, readable = self._helper(cx, call, args, arg_vals)
        del flows
        schema = next((s for a in args if (s := self._zod_text(cx, a)) is not None), None)
        if readable:
            return _map(ret, schema=schema) if schema and ret else ret
        if not tainted_args or _IO_CALL.search(callee):    # what a database / fetch returns isn't the request
            return NONE
        name = last
        if S.LOOKS_PROTECTIVE.search(name):
            return _map(tainted_args, unknown=name, obj=False)
        return _map(tainted_args, obj=False, **({"schema": schema} if schema else {}))

    def _zod_text(self, cx: _Ctx, node: Node) -> str | None:
        u = unwrap(node)
        if u is None or u.type not in ("identifier", "member_expression"):
            return None
        if u.type == "identifier" and text(u) in cx.env:
            return None
        sym = self.index.resolve_expr(cx.mod, u)
        if sym is None or sym.node is None or sym.node.type == "__param__":
            return None
        t = text(unwrap(sym.node))[:8000]
        return t if re.search(r"\bz\s*\.\s*object\s*\(", t) else None

    # ------------------------------------------------------------------------------------------ helpers
    def _helper(self, cx: _Ctx, call: Node, args: list[Node], arg_vals: list[Val]) -> tuple[list[Flow], Val, bool]:
        """Follow a call into the app's own function. Returns (flows inside it, its return value, readable)."""
        key = (call.id, cx.depth)
        if key in self._call_cache:
            cf, cr = self._call_cache[key]
            return cf, cr, True
        req_args = [_is_req_arg(cx, a) for a in args]
        if not (any(arg_vals) or any(req_args)) or cx.depth >= MAX_DEPTH or self._runs >= MAX_HELPER_RUNS:
            return [], NONE, False
        fn = call.child_by_field_name("function")
        if fn is None or fn.type not in ("identifier", "member_expression"):
            return [], NONE, False
        sym = self.index.resolve_expr(cx.mod, fn)
        node = unwrap(sym.node) if sym is not None and sym.node is not None and sym.node.type != "__param__" \
            else None
        if node is None or sym is None or node.type not in FUNCS or node.id in cx.seen or node == cx.fn:
            return [], NONE, False
        self._runs += 1
        hx = _Ctx(mod=sym.module, fn=node, env={}, req=set(), ctx=set(), depth=cx.depth + 1,
                  seen=cx.seen | {cx.fn.id}, client=cx.client)
        params = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        plist = [] if params is None else [params] if params.type == "identifier" else \
            [p.child_by_field_name("pattern") or p for p in params.named_children if p.type != "comment"]
        site = _loc(cx.mod, call)
        for i, p in enumerate(plist):
            if i >= len(args):
                break
            if p.type == "assignment_pattern":
                p = p.child_by_field_name("left") or p
            val = _map(arg_vals[i], steps=(), via=None)
            if p.type == "identifier" and req_args[i]:
                hx.req.add(text(p))
            elif p.type == "identifier":
                hx.env[text(p)] = tuple(replace(o, steps=(*o.steps, site)) for o in val) if val else NONE
            elif p.type in ("object_pattern", "array_pattern"):
                ua = unwrap(args[i])
                for local, prop in bound_names(p):
                    if ua is not None and ua.type == "object":
                        pv = next((self.ev(cx, c.child_by_field_name("value") if c.type == "pair" else c)
                                   for c in ua.named_children
                                   if (c.type == "pair" and text(c.child_by_field_name("key")) == prop) or
                                   (c.type == "shorthand_property_identifier" and text(c) == prop)), NONE)
                    else:
                        pv = self._prop(arg_vals[i], prop)
                    hx.env[local] = tuple(replace(o, steps=(*o.steps, site)) for o in pv)
        name = text(fn).rsplit(".", 1)[-1]
        # a helper that turns XML entities on is itself an XXE sink for the document it is given (Juice Shop)
        body_text = text(node)[:20_000]
        if S.XML_ENTITIES_ON.search(body_text) and args:
            self._report(cx, "xxe", name, call, args[0], arg_vals[0], note=f"{name}() parses XML with entities on")
        self._run(hx)
        for f in hx.flows:
            f.via = f.via or name
        cx.flows += hx.flows
        self._call_cache[key] = (hx.flows, hx.ret)
        return hx.flows, hx.ret, True

    # ------------------------------------------------------------------------------------------ sinks
    def _call_site(self, cx: _Ctx, call: Node) -> None:
        callee = _callee_text(call)
        args = _args(call)
        if not callee:
            return
        for kind, sink, arg, extra in self._sinks(cx, call, callee, args):
            val = self.ev(cx, arg)
            if not val:
                continue
            if kind in ("redirect", "ssrf") and self._fixed_target(cx, arg):
                continue
            if kind == "nosql" and extra == "filter":
                self._nosql_filter(cx, call, sink, arg)
                continue
            self._report(cx, kind, sink, call, arg, val)
        # following helpers also finds the sinks inside them (cached with the value pass)
        if call.type == "call_expression" and callee not in S.JS_NUMBER_FUNCS:
            fn = call.child_by_field_name("function")
            if fn is not None and fn.type in ("identifier", "member_expression"):
                if fn.type == "member_expression" and self.ev(cx, fn.child_by_field_name("object")):
                    return
                arg_vals = [self.ev(cx, a) if a.type not in FUNCS else NONE for a in args]
                if any(arg_vals) or any(_is_req_arg(cx, a) for a in args):
                    self._helper(cx, call, args, arg_vals)

    def _sinks(self, cx: _Ctx, call: Node, callee: str, args: list[Node]) -> list[tuple[FlowKind, str, Node, str]]:
        parts = callee.split(".")
        last = parts[-1]
        recv = parts[-2] if len(parts) >= 2 else ""
        out: list[tuple[FlowKind, str, Node, str]] = []
        a0 = args[0] if args else None
        if call.type == "new_expression":
            if callee == "Function" and args:
                out.append(("code", "new Function", args[-1], ""))
            elif last == "Script" and recv == "vm" and a0 is not None:
                out.append(("code", "new vm.Script", a0, ""))
            return out
        if a0 is None:
            return out
        if cx.client:
            if re.fullmatch(r"(?:window\.)?location\.(?:assign|replace)|window\.open|router\.(?:push|replace)",
                            callee):
                out.append(("redirect", callee, a0, ""))
            return out
        # SQL
        if last in S.JS_SQL_UNSAFE_METHODS:
            out.append(("sql", callee, a0, ""))
        elif last in S.JS_SQL_METHODS and recv and (S.JS_SQL_RECEIVER.match(recv) or recv == "sequelize") and \
                a0.type != "object" and (last not in S.JS_SQL_STRICT_METHODS or S.JS_SQL_STRICT_RECEIVER.match(recv)):
            if not (recv == "request" and last in ("query", "get")) and not (recv in ("db", "client") and
                                                                              last == "get" and len(args) > 1):
                out.append(("sql", callee, a0, ""))
        elif last == "raw" and recv in ("sql", "Prisma", "knex", "db"):
            out.append(("sql", callee, a0, ""))
        # NoSQL operator injection: Mongo filter objects
        mongo = last in S.JS_MONGO_FILTER_METHODS and (S.JS_MONGO_RECEIVER.search(recv) or "collection(" in callee)
        if mongo and not any(re.search(r"(?<![\w$])where\s*:", text(a)[:800]) for a in args) and \
                not self._is_sequelize(cx, call, parts):
            out.append(("nosql", callee, a0, "filter"))
        # Shell
        mod_text = None
        if last in S.JS_CMD_METHODS and S.JS_CMD_RECEIVER.match(recv):
            out += self._cmd(callee, last, args)
        elif len(parts) == 1 and S.JS_CMD_BARE.match(last):
            mod_text = mod_text or text(cx.mod.root)[:400_000]
            if re.search(r"child_process|execa|shelljs", mod_text):
                out += self._cmd(callee, last, args)
        # Code
        timer = callee in ("setTimeout", "setInterval", "setImmediate") and a0.type not in FUNCS and \
            a0.type != "identifier"
        if callee in ("eval", "Function") or (recv == "vm" and last in S.JS_VM_METHODS) or timer:
            out.append(("code", callee, a0, ""))
        # Files
        if last in S.JS_FS_OPS and (S.JS_FS_RECEIVER.match(".".join(parts[:-1])) or
                                    (len(parts) == 1 and _imported_from(cx.mod, last, S.JS_FS_MODULES))):
            out.append(("path", callee if len(parts) > 1 else f"fs.{last}", a0, ""))
        elif last in ("sendFile", "download", "sendfile") and S.JS_RES.match(recv):
            opts = args[1] if len(args) > 1 else None
            if not (opts is not None and opts.type == "object" and re.search(r"\broot\s*:", text(opts))):
                out.append(("path", callee, a0, ""))
        # Outbound requests (the host must be the caller's)
        http = (len(parts) == 1 and last in S.JS_HTTP_BARE) or (
            last in S.JS_HTTP_METHODS and S.JS_HTTP_RECEIVER.match(recv) is not None and recv != "request" and
            (parts[0] in ("http", "https", "needle", "got", "axios", "superagent", "ky", "undici") or
             _imported_http(cx.mod, parts[0])))
        if http and a0 is not None:
            target = a0
            if (callee == "needle" or (recv == "needle" and last == "request")) and len(args) > 1:
                target = args[1]
            if target.type == "object":
                url = next((c.child_by_field_name("value") for c in target.named_children
                            if c.type == "pair" and text(c.child_by_field_name("key")) in ("url", "baseURL")),
                           None)
                if url is None:
                    return out
                target = url
            out.append(("ssrf", callee, target, ""))
        # Redirects
        if last == "redirect" and (S.JS_RES.match(recv) or recv in ("NextResponse", "Response")):
            out.append(("redirect", callee, args[-1] if S.JS_RES.match(recv) else a0, ""))
        elif (len(parts) == 1 and last in S.JS_REDIRECT_BARE and _imported_from(cx.mod, last, _NEXT)) or \
                (last == "location" and S.JS_RES.match(recv)):
            out.append(("redirect", callee, a0, ""))
        elif last in ("setHeader", "set", "header", "append") and len(args) > 1 and \
                (string_value(a0) or "").lower() == "location":
            out.append(("redirect", callee, args[1], ""))
        # XML with entities on
        if S.JS_XML_PARSE.match(last) and len(args) > 1 and S.XML_ENTITIES_ON.search(text(args[1])[:500]):
            out.append(("xxe", callee, a0, ""))
        return out

    def _is_sequelize(self, cx: _Ctx, call: Node, parts: list[str]) -> bool:
        """Sequelize models take `{ where }` and Symbol operators: a JSON object can't inject operators there."""
        if len(parts) != 2 or not parts[0][:1].isupper():
            return False
        if re.search(r"sequelize", text(cx.mod.root)[:20_000], re.I):
            return True
        sym = self.index.resolve_name(cx.mod, parts[0], scope=call)
        return sym is not None and bool(re.search(r"sequelize|prisma|typeorm|drizzle",
                                                  text(sym.module.root)[:20_000], re.I))

    @staticmethod
    def _cmd(callee: str, last: str, args: list[Node]) -> list[tuple[FlowKind, str, Node, str]]:
        if last in S.JS_CMD_STRING_FIRST:
            return [("command", callee, args[0], "")]
        shell = any(a.type == "object" and re.search(r"\bshell\s*:\s*(?!false)", text(a)) for a in args[1:])
        out: list[tuple[FlowKind, str, Node, str]] = [("command", callee, args[0], "")]
        if shell:
            out += [("command", callee, a, "") for a in args[1:] if a.type != "object"]
        return out

    def _where_pair(self, cx: _Ctx, pair: Node) -> None:
        """`{ $where: 'this.product == ' + id }`: a string of JavaScript the database runs."""
        if cx.client:
            return
        k = pair.child_by_field_name("key")
        if k is None or (string_value(k) or text(k)) not in ("$where", "$function", "$accumulator"):
            return
        v = pair.child_by_field_name("value")
        val = self.ev(cx, v)
        if val and v is not None:
            self._report(cx, "nosql", "$where", pair, v, val, protect_as="code",
                         note="pasted into a $where string, which the database runs as JavaScript")

    def _nosql_filter(self, cx: _Ctx, call: Node, sink: str, arg: Node) -> None:
        ua = unwrap(arg)
        if ua is not None and ua.type == "object":
            for c in ua.named_children:
                if c.type not in ("pair", "shorthand_property_identifier"):
                    continue
                v = c.child_by_field_name("value") if c.type == "pair" else c
                key = text(c.child_by_field_name("key")) if c.type == "pair" else text(c)
                if key.strip("'\"").startswith("$") or v is None or unwrap(v) is None or \
                        unwrap(v).type == "object":                     # type: ignore[union-attr]
                    continue
                val = tuple(o for o in self.ev(cx, v) if o.obj)
                if val:
                    self._report(cx, "nosql", sink, call, v, val,
                                 note=f"'{key}' can be an object such as {{\"$ne\": null}}")
            return
        val = tuple(o for o in self.ev(cx, arg) if o.obj)
        if val:
            self._report(cx, "nosql", sink, call, arg, val, note="the whole filter comes from the request")

    def _fixed_target(self, cx: _Ctx, node: Node, depth: int = 0) -> bool:
        """Is the host fixed by the code? `/orders/${id}`, `${API_BASE}/x/${id}`, `https://api.x.com/${id}`."""
        u = unwrap(node)
        if u is None or depth > 3:
            return False
        if u.type == "identifier" and text(u) in cx.exprs:
            return self._fixed_target(cx, cx.exprs[text(u)], depth + 1)
        if u.type == "new_expression" and _callee_text(u) == "URL":
            a = _args(u)
            return bool(a) and self._fixed_target(cx, a[0], depth + 1)
        if u.type == "template_string":
            # the constant text in front of the first request value: fragments, constants we can resolve, and an
            # untainted value we can't (an origin such as `${requestUrl.origin}` / `${API_BASE}`) shown as "\0"
            lead = ""
            for c in u.named_children:
                if c.type == "string_fragment":
                    lead += text(c)
                elif c.type == "template_substitution":
                    inner = c.named_children[0] if c.named_children else None
                    if inner is None or self.ev(cx, inner):
                        break
                    const = self._const_string(cx, inner)
                    lead += const if const is not None else "\0"
                if len(lead.replace("\0", "")) >= 2 or lead.count("\0") > 1:
                    break
            if lead.startswith("\0"):
                return lead[1:2] in ("/", ":", "?")
            return _fixed_prefix(lead) if lead else False
        if u.type == "binary_expression":
            left = u.child_by_field_name("left")
            right = u.child_by_field_name("right")
            ul = unwrap(left)
            if ul is not None and ul.type == "binary_expression":
                return self._fixed_target(cx, ul, depth + 1)
            s = string_value(ul)
            if s is not None:
                return _fixed_prefix(s)
            rs = string_value(unwrap(right))
            return not self.ev(cx, left) and rs is not None and rs[:1] in ("/", ":", "?")
        return False

    def _const_string(self, cx: _Ctx, node: Node) -> str | None:
        """`PUBLIC_ROOT` -> "/.git/" when it is a string constant in the code."""
        u = unwrap(node)
        if u is None or u.type != "identifier":
            return None
        if text(u) in cx.exprs:
            return string_value(unwrap(cx.exprs[text(u)]))
        sym = self.index.resolve_expr(cx.mod, u)
        if sym is None or sym.node is None or sym.node.type == "__param__":
            return None
        return string_value(unwrap(sym.node))

    def _report(self, cx: _Ctx, kind: FlowKind, sink: str, at: Node, arg: Node, val: Val, *,
                protect_as: str | None = None, note: str = "") -> None:
        guard_kind = protect_as or kind
        bad = [o for o in val if guard_kind not in o.safe]
        if not bad:
            return
        for o in bad:
            verdict: FlowVerdict = "weak_check" if guard_kind in o.weak else "unknown" if o.unknown else "unsafe"
            onote = o.note if verdict == "weak_check" else \
                f"goes through {o.unknown}(), which we couldn't read" if verdict == "unknown" else ""
            loc = _loc(cx.mod, at)
            cx.flows.append(Flow(kind=kind, source=o.source, source_name=o.name, source_location=o.loc,
                                 sink=sink, location=loc, path=[o.loc, *o.steps, loc], verdict=verdict,
                                 note="; ".join(x for x in (note, onote) if x), via=o.via,
                                 client_side=cx.client))


def _is_req_arg(cx: _Ctx, a: Node) -> bool:
    u = unwrap(a)
    return u is not None and u.type == "identifier" and text(u) in cx.req


_IO_CALL = re.compile(r"^(?:fetch|axios|got|needle|ky|superagent)$|^(?:this\.)?(?:prisma|db|database|supabase|fs|fsp|"
                      r"redis|pool|client|sequelize|knex|models|axios|http|https|needle|got|mongoose|collection|"
                      r"response|res)\.|\.(?:find\w*|create\w*|update\w*|delete\w*|upsert|aggregate|count\w*|"
                      r"query|exec|execute|insert\w*|select)$")
_LOOKUP = re.compile(r"(?:^|\.)(?:find[A-Z]\w*|findOne|get[A-Z]\w*|retrieve\w*|load[A-Z]\w*|lookup\w*|read[A-Z]\w*)$")
_NOT_INPUT = re.compile(r"^(?:fileTypeFromBuffer|fileTypeFromFile|fromBuffer|fileTypeStream|createHash|createHmac|"
                        r"digest|hash|hashSync|compare|compareSync|randomUUID|randomBytes|uuid|v4|nanoid|sign|"
                        r"getTime|toISOString|now)$")


def _short(block: Node) -> bool:
    """A refusing branch is short and ends the request (not a whole handler body that happens to return)."""
    return block.end_point.row - block.start_point.row < 25


def _fixed_prefix(s: str) -> bool:
    """A literal start that fixes where a URL goes: "/x..." (not "//" or "/\\"), or "https://host/"."""
    if s.startswith("/"):
        return len(s) > 1 and s[1] not in "/\\"
    return bool(re.match(r"^[a-z][a-z0-9+.-]*://[^/?#@${}]+[/?#]", s, re.IGNORECASE))


def _replace_effect(val: Val, args: list[Node]) -> Val:
    pat = text(args[0])
    repl = string_value(args[1]) if len(args) > 1 else None
    if re.fullmatch(r"/'/g", pat) and repl == "''":
        return _safe(val, frozenset({"sql"}))
    m = re.fullmatch(r"/\[\^([^\]]*)\]\+?/g?i?", pat)
    if m and re.fullmatch(r"(?:\\w|\\d|a-z|A-Z|0-9|_|-|\\-|\\\.|\.|\s)*", m.group(1)) and "/" not in (repl or ""):
        return _safe(val, S.ALL - {"redirect", "ssrf"} | ({"redirect", "ssrf"} if "." not in m.group(1) else set()))
    return val


def _zod_field(schema: str, prop: str) -> str | None:
    """'safe' if the zod schema types `prop` as something that can't carry an injection, 'string' if it's a string,
    None if the schema doesn't name it."""
    m = re.search(r"(?<![\w$])" + re.escape(prop) + r"\s*:\s*(z\s*\.[^\n,}]*(?:\([^)]*\))?[^\n,}]*)", schema)
    if m is None:
        return None
    return "safe" if _ZOD_SAFE.search(m.group(1)) else "string"


def _imported_from(mod: JsModule, name: str, spec: re.Pattern[str]) -> bool:
    imp = mod.imports.get(name)
    return imp is not None and bool(spec.search(imp[0]))


def _imported_http(mod: JsModule, name: str) -> bool:
    imp = mod.imports.get(name)
    return imp is not None and bool(_HTTP_MODS.search(imp[0]))


_NEXT = re.compile(r"next/")
_HTTP_MODS = re.compile(r"^(?:node:)?(?:https?|axios|got|needle|undici|superagent|ky|node-fetch)$")


def _dedupe(flows: list[Flow]) -> list[Flow]:
    seen: set[tuple[str, str, str | None, int | None, str]] = set()
    out = []
    for f in flows:
        k = (f.kind, f.source, f.source_name, f.location.line, f.location.path)
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out
