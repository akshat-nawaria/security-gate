"""Express adapter: parsed JS/TS -> routes with full paths and every guard that applies.

Express protection depends on ORDER and PATH, and both are modelled:
    app.use(auth)                      runs for every request registered AFTER it
    app.use('/api', auth)              ... only for paths under /api (whole segments: not /apix)
    app.use('/api', auth, apiRouter)   every route inside apiRouter
    router.use(auth)                   routes of that router registered after it
    app.get('/x', isLoggedIn, h)       that route only
    app.route('/x').get(h).post(h2)    chained routes
    module.exports = (app) => { app.get(...) }   + routes(app) elsewhere: registrations through a parameter
Where the order between two files can't be known, the guard still counts but at most at medium confidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import tree_sitter as ts

from scanner.engine.access.js_access import JsAccess, server_set_fields
from scanner.engine.appmodel import paths
from scanner.engine.appmodel.js_index import JsIndex, JsModule, Node, ext_of, language, string_value, text, unwrap
from scanner.engine.appmodel.jsguards import JsGuards, loc
from scanner.engine.appmodel.nextguards import FUNCS, NextGuards
from scanner.engine.appmodel.pyguards import GuardInfo
from scanner.engine.appmodel.vocab import ADMIN_ACTS, JS_REJECT, JS_ROLE_BRANCH, JS_ROLE_CHECK, SIGNATURE_EVIDENCE
from scanner.engine.injection.js_flows import JsFlows
from scanner.shared.appmodel import AppliedAt, DataAccess, Flow, Guard, ParseIssue, Route, strongest

ROUTE_METHODS = frozenset({"get", "post", "put", "patch", "delete", "all", "options", "head"})
_CALLS = ROUTE_METHODS | {"use", "route"}
_RECEIVER_NAME = re.compile(r"^(?:app|server|router|routes?|\w*Router|\w*router|apiRoutes?)$")
_APP_NAME = re.compile(r"^(?:app|server)$")
# Which files are worth parsing. Measured on WorldMonitor (no Express at all): a bare "express" substring also
# matches "expression"/"expressed" and "Router(" matches Vue's createRouter(, so 107 files were parsed for nothing.
# Literal-led alternatives only: a leading \w* backtracks at every word of every file.
_EXPRESS_USE = re.compile(r"""require\(\s*['"]express['"]\s*\)|from\s+['"]express['"]|\bexpress\s*\(\s*\)|"""
                          r"""\bexpress\s*\.\s*Router\b""")
_PREFILTER = re.compile(r"""\b(?:app|server|router|routes?|apiRouter)\s*\.\s*(?:"""
                        r"""(?:get|post|put|patch|delete|all|route)\s*\(\s*['"`\[]|use\s*\()""")
_WRAPPER = re.compile(r"async|catch|wrap|handler|try|safe", re.IGNORECASE)
_GENERATED_REST = re.compile(r"\b(?:finale|epilogue)\s*\.\s*resource\s*\(")
_PATTERN = "(call_expression function: (member_expression object: (_) @obj property: (property_identifier) @m) " \
           "arguments: (arguments) @args) @call"
_CALL_PATTERN = "(call_expression function: [(identifier) (member_expression)] @fn arguments: (arguments) @args) @call"

Key = tuple[str, ...]
Order = tuple[tuple[str, int], ...]


_CHEAP = ("app.", "router.", "routes.", "route.", "server.", "apiRouter.")


def uses_express(src: str) -> bool:
    """The file itself imports or creates Express (stricter than mentions_express)."""
    return "express" in src and bool(_EXPRESS_USE.search(src))


def mentions_express(src: str) -> bool:
    # Substring tests run in C at memory speed; the regexes only run on files that pass them.
    if uses_express(src):
        return True
    return any(c in src for c in _CHEAP) and bool(_PREFILTER.search(src))


@dataclass
class _Obj:
    key: Key
    kind: str              # app | router
    loc_path: str
    line: int


@dataclass
class _Reg:
    obj: Key
    kind: str              # route | use | mount | static
    mod: JsModule
    node: Node             # the call
    order: Order
    methods: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    args: list[Node] = field(default_factory=list)       # middleware (+ handler last, for routes)
    child: Key | None = None
    conditional: bool = False


def _before(a: Order, b: Order) -> bool | None:
    """Is registration a before b? None when they live in unrelated files (order unknowable)."""
    for (pa, ba), (pb, bb) in zip(a, b, strict=False):
        if pa != pb:
            return None
        if ba != bb:
            return ba < bb
    return len(a) < len(b) if len(a) != len(b) else False


def _conditional(node: Node) -> bool:
    cur = node.parent
    while cur is not None and cur.type != "program":
        if cur.type in ("if_statement", "ternary_expression", "switch_case", "try_statement"):
            return True
        if cur.type in ("function_declaration", "arrow_function", "function_expression", "function",
                        "method_definition"):
            return False   # inside a function: whether it runs is decided at the call site
        cur = cur.parent
    return False


def _path_values(node: Node | None) -> list[str] | None:
    """First argument as path(s): 'x', `x`, ['a','b']; regex -> <regex>; other expressions -> None."""
    node = unwrap(node)
    if node is None:
        return None
    s = string_value(node)
    if s is not None:
        return [s]
    if node.type == "array":
        vals = [string_value(c) for c in node.named_children]
        return [v for v in vals if v is not None] or None
    if node.type == "regex":
        return [f"<regex {text(node)[:40]}>"]
    if node.type == "template_string":                  # `/${page}` -> /{page}: a parameter-like segment
        out = []
        for c in node.named_children:
            if c.type == "template_substitution":
                inner = text(c)[2:-1].strip()
                name = inner.rsplit(".", 1)[-1] if re.fullmatch(r"[\w$.]+", inner) else "expr"
                out.append("{" + name + "}")
            else:
                out.append(text(c))
        return ["".join(out)]
    return None


class ExpressAdapter:
    def __init__(self, index: JsIndex, project_root: str) -> None:
        self.index = index
        self.root = project_root
        self.guards = JsGuards(index)
        self.access = JsAccess(index, NextGuards(index))
        self.flows = JsFlows(index)
        self.objs: dict[Key, _Obj] = {}
        self.regs: list[_Reg] = []
        self.bindings: dict[Key, tuple[Key, Order]] = {}       # param receiver -> (real object, call order)
        self.unresolved: list[ParseIssue] = []
        self._queries: dict[str, tuple[ts.Query, ts.Query]] = {}

    def _q(self, ext: str) -> tuple[ts.Query, ts.Query]:
        lang_key = ".tsx" if ext == ".tsx" else ".ts" if ext in (".ts", ".mts", ".cts") else ".js"
        if lang_key not in self._queries:
            lang = language(lang_key)
            self._queries[lang_key] = (ts.Query(lang, _PATTERN), ts.Query(lang, _CALL_PATTERN))
        return self._queries[lang_key]

    # ---------------------------------------------------------------- what is an express object?
    def _creation_kind(self, mod: JsModule, node: Node | None) -> str | None:
        """`express()` -> app; `express.Router()` / `Router()` (from express) -> router."""
        node = unwrap(node)
        if node is None or node.type not in ("call_expression", "new_expression"):
            return None
        fn = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        ft = text(fn).replace(" ", "")
        if ft in ("express", "express.default", "require('express')", 'require("express")'):
            return "app"
        if ft.endswith("Router") and ("express" in ft or (ft == "Router" and
                                      mod.imports.get("Router", ("",))[0] == "express")):
            return "router"
        if ft == "Router" or ft == "express.Router":
            return "router"
        if fn is not None and fn.type == "identifier" and mod.imports.get(ft, ("",))[0] == "express":
            return "app"
        return None

    def _object(self, mod: JsModule, node: Node | None) -> Key | None:
        """Which app/router does this expression refer to? None if it isn't one."""
        node = unwrap(node)
        if node is None:
            return None
        kind = self._creation_kind(mod, node)
        if kind is not None:                                     # app.use('/x', express.Router()...) inline
            return self._register(("obj", mod.path, str(node.start_byte)), kind, mod, node)
        if node.type == "identifier":
            name = text(node)
            sym = self.index.resolve_name(mod, name, scope=node)
            if sym is None:
                # An `app` that is never declared, imported or passed in: a code snippet / doc example, not an
                # app (Juice Shop ships dozens under data/static/codefixes). Real code always declares its app.
                return None
            target = sym.node
            if target is not None and target.type == "__param__":
                if not _RECEIVER_NAME.match(name):
                    return None
                fn = target.fn  # type: ignore[attr-defined]
                return self._register(("param", mod.path, str(fn.start_byte), name),
                                      "app" if _APP_NAME.match(name) else "router", mod, fn)
            kind = self._creation_kind(sym.module, target)
            if kind is not None and target is not None:
                return self._register(("obj", sym.module.path, str(target.start_byte)), kind, sym.module, target)
            if target is not None and _RECEIVER_NAME.match(name) and sym.module is mod:
                # `const app = createApp()` / `const router = makeRouter()`: trust the conventional name
                return self._register(("obj", mod.path, str(target.start_byte)),
                                      "app" if _APP_NAME.match(name) else "router", mod, target)
            return None
        if node.type == "member_expression":
            prop = text(node.child_by_field_name("property"))
            if _RECEIVER_NAME.match(prop):
                return self._register(("name", mod.path, text(node)), "app" if _APP_NAME.match(prop) else "router",
                                      mod, node)
            sym = self.index.resolve_expr(mod, node)
            if sym is not None and (kind := self._creation_kind(sym.module, sym.node)) and sym.node is not None:
                return self._register(("obj", sym.module.path, str(sym.node.start_byte)), kind, sym.module, sym.node)
            return None
        if node.type == "call_expression":                     # app.use('/api', require('./routes/api'))
            sym = self.index.resolve_expr(mod, node)
            if sym is not None and sym.node is not None:
                kind = self._creation_kind(sym.module, sym.node)
                if kind is not None:
                    return self._register(("obj", sym.module.path, str(sym.node.start_byte)), kind, sym.module,
                                          sym.node)
                if sym.node.type == "identifier":
                    return self._object(sym.module, sym.node)
        return None

    def _mounted_object(self, mod: JsModule, node: Node) -> Key | None:
        """A `use` argument that is a router (not middleware): a router variable, require('./routes/x'), an
        imported router."""
        node = unwrap(node) or node
        if node.type == "identifier":
            sym = self.index.resolve_name(mod, text(node), scope=node)
            if sym is None or sym.node is None or sym.node.type == "__param__":
                return None
            kind = self._creation_kind(sym.module, sym.node)
            if kind is not None:
                return self._register(("obj", sym.module.path, str(sym.node.start_byte)), kind, sym.module, sym.node)
            return None
        if node.type in ("call_expression", "member_expression"):
            sym = self.index.resolve_expr(mod, node)
            if sym is not None and sym.node is not None and sym.node.type != "__param__":
                kind = self._creation_kind(sym.module, sym.node)
                if kind is not None:
                    return self._register(("obj", sym.module.path, str(sym.node.start_byte)), kind, sym.module,
                                          sym.node)
            kind = self._creation_kind(mod, node)
            if kind is not None:
                return self._register(("obj", mod.path, str(node.start_byte)), kind, mod, node)
        return None

    def _register(self, key: Key, kind: str, mod: JsModule, node: Node) -> Key:
        if key not in self.objs:
            self.objs[key] = _Obj(key, kind, mod.path, node.start_point.row + 1)
        return key

    # ---------------------------------------------------------------- pass 1: registrations
    def collect(self, mod: JsModule) -> None:
        reg_q, call_q = self._q(ext_of(mod.path))
        src_has_generated = False
        for _, caps in ts.QueryCursor(reg_q).matches(mod.root):
            m = text(caps["m"][0])
            if m not in _CALLS or m == "route":
                continue
            call, obj, args = caps["call"][0], caps["obj"][0], caps["args"][0]
            arg_nodes = [a for a in args.named_children if a.type != "comment"]
            route_path: list[str] | None = None
            chain = unwrap(obj)
            # app.route('/x').get(h).post(h2): walk down the chain to `.route(path)`
            while chain is not None and chain.type == "call_expression":
                f = chain.child_by_field_name("function")
                if f is None or f.type != "member_expression":
                    break
                prop = text(f.child_by_field_name("property"))
                if prop == "route":
                    a = chain.child_by_field_name("arguments")
                    route_path = _path_values(a.named_children[0] if a is not None and a.named_children else None)
                    obj = f.child_by_field_name("object") or obj
                    break
                if prop not in ROUTE_METHODS:
                    break
                chain = unwrap(f.child_by_field_name("object"))
            if chain is not None and chain.type == "call_expression" and route_path is None:
                continue                                       # some other chained call: not a registration
            key = self._object(mod, obj)
            if key is None:
                continue
            order: Order = ((mod.path, call.start_byte),)
            cond = _conditional(call)
            if m == "use":
                self._use(mod, key, call, arg_nodes, order, cond)
                continue
            if route_path is not None:
                handlers = arg_nodes
                rpaths = route_path
            else:
                if len(arg_nodes) < 2:                         # app.get('env'): a setting, not a route
                    continue
                rpaths = _path_values(arg_nodes[0]) or []
                if not rpaths:
                    self.unresolved.append(ParseIssue(path=mod.path, line=call.start_point.row + 1, partial=True,
                                                      reason=f"route path {text(arg_nodes[0])[:50]} is computed "
                                                             "at runtime"))
                    rpaths = [f"<{text(arg_nodes[0])[:40]}>"]
                handlers = arg_nodes[1:]
            if not handlers:
                continue
            self.regs.append(_Reg(key, "route", mod, call, order, ["ALL" if m == "all" else m.upper()], rpaths,
                                  handlers, conditional=cond))
        for _, caps in ts.QueryCursor(call_q).matches(mod.root):
            self._binding(mod, caps["call"][0], caps["fn"][0], caps["args"][0])
        if mod.path in self.index.files:
            src_has_generated = bool(_GENERATED_REST.search(text(mod.root)[:MAX_SCAN]))
        if src_has_generated:
            self.unresolved.append(ParseIssue(path=mod.path, reason="REST endpoints generated at runtime "
                                                                    "(finale/epilogue resources) can't be listed"))

    def _use(self, mod: JsModule, key: Key, call: Node, args: list[Node], order: Order, cond: bool) -> None:
        if not args:
            return
        use_paths = _path_values(args[0])
        rest = args[1:] if use_paths is not None else args
        use_paths = use_paths or ["/"]
        middleware: list[Node] = []
        for a in rest:
            child = self._mounted_object(mod, a)
            if child is not None and child != key:
                self.regs.append(_Reg(key, "mount", mod, call, order, paths=use_paths, args=list(middleware),
                                      child=child, conditional=cond))
                continue
            at = text(a).replace(" ", "")
            if at.startswith(("express.static(", "serveStatic(", "static(")):
                self.regs.append(_Reg(key, "static", mod, call, order, ["GET"],
                                      [paths.join(p, "{path}") for p in use_paths], [a], conditional=cond))
                continue
            middleware.append(a)
        if middleware:
            self.regs.append(_Reg(key, "use", mod, call, order, paths=use_paths, args=middleware, conditional=cond))

    def _binding(self, mod: JsModule, call: Node, fn: Node, args: Node) -> None:
        """`routes(app, db)` where routes = require('./routes') = (app, db) => {...}: tie the parameter to app."""
        arg_nodes = [a for a in args.named_children if a.type != "comment"]
        idents = [(i, a) for i, a in enumerate(arg_nodes) if a.type == "identifier" and _RECEIVER_NAME.match(text(a))]
        if not idents:
            return
        target = self.index.resolve_expr(mod, fn)
        if target is None or target.node is None:
            return
        fnode = unwrap(target.node)
        if fnode is None or fnode.type not in ("arrow_function", "function_expression", "function",
                                               "function_declaration"):
            return
        params = fnode.child_by_field_name("parameters") or fnode.child_by_field_name("parameter")
        if params is None:
            return
        plist = [params] if params.type == "identifier" else [p for p in params.named_children if p.type != "comment"]
        for i, a in idents:
            if i >= len(plist):
                continue
            p = plist[i]
            pname = text(p.child_by_field_name("pattern") or p)
            obj = self._object(mod, a)
            if obj is None or not re.fullmatch(r"[A-Za-z_$][\w$]*", pname):
                continue
            pkey: Key = ("param", target.module.path, str(fnode.start_byte), pname)
            self.bindings[pkey] = (obj, ((mod.path, call.start_byte),))

    # ---------------------------------------------------------------- pass 2: compose
    def _canon(self, key: Key) -> tuple[Key, Order]:
        """Param receivers -> the object passed in; returns the call-site order prefix too."""
        prefix: Order = ()
        seen = set()
        while key in self.bindings and key not in seen:
            seen.add(key)
            key, call_order = self.bindings[key]
            prefix = call_order + prefix
        return key, prefix

    def _guard(self, info: GuardInfo, name: str, applied_at: AppliedAt, node_loc: object,
               cap_medium: bool = False) -> Guard:
        conf = info.confidence
        if cap_medium and conf == "high":
            conf = "medium"
        return Guard(kind=info.kind, name=name[:80], applied_at=applied_at, location=node_loc,  # type: ignore[arg-type]
                     chain=info.chain, proof=info.proof, confidence=conf, verifies_token=info.verifies_token)

    def _middleware_flows(self, mod: JsModule, middleware: list[Node]) -> list[Flow]:
        """Feature 7: every function in the chain handles the request, not only the last one
        (Juice Shop's /file-upload parses XML in a middleware)."""
        out: list[Flow] = []
        for n in middleware:
            u = unwrap(n)
            if u is None:
                continue
            fn_mod, fn = mod, u
            if u.type in ("identifier", "member_expression", "call_expression"):
                target = u.child_by_field_name("function") if u.type == "call_expression" else u
                sym = self.index.resolve_expr(mod, target)
                if sym is None or sym.node is None or sym.node.type == "__param__":
                    continue
                fn_mod, fn = sym.module, unwrap(sym.node)  # type: ignore[assignment]
            if fn is not None and fn.type in FUNCS:
                out += self.flows.analyse(fn_mod, fn, mode="express")
        return out

    def _mw_guards(self, reg: _Reg, nodes: list[Node], applied_at: AppliedAt, *, strong_only: bool,
                   cap_medium: bool = False) -> list[Guard]:
        out = []
        for n in nodes:
            info = self.guards.of_middleware(reg.mod, n)
            if info is None or (strong_only and (info.kind == "unknown" or info.confidence == "low")):
                continue
            out.append(self._guard(info, text(n).replace("\n", " "), applied_at, loc(reg.mod, n), cap_medium))
        return out

    def build(self) -> list[Route]:
        regs_by_obj: dict[Key, list[_Reg]] = {}
        for r in self.regs:
            canon, prefix = self._canon(r.obj)
            r.obj, r.order = canon, prefix + r.order
            if r.child is not None:
                r.child = self._canon(r.child)[0]
            regs_by_obj.setdefault(canon, []).append(r)
        mounted = {r.child for r in self.regs if r.kind == "mount" and r.child is not None}
        live = {k for k in regs_by_obj} | mounted
        roots = [k for k in live if k not in mounted and self.objs.get(k, _Obj(k, "router", "", 0)).kind == "app"]
        orphans = [k for k in live if k not in mounted and k not in roots]
        out: list[Route] = []
        done: set[Key] = set()

        def walk(key: Key, prefix: str, ctx: list[tuple[Key, Order, str]], inherited: list[Guard], cond: bool,
                 stack: tuple[Key, ...]) -> None:
            done.add(key)
            regs = regs_by_obj.get(key, [])
            kind = self.objs[key].kind if key in self.objs else "router"
            for r in regs:
                if r.kind in ("route", "static"):
                    for p in r.paths:
                        full = paths.join(prefix, p)
                        guards = list(inherited)
                        for lvl_key, cutoff, lvl_prefix in [*ctx, (key, r.order, prefix)]:
                            guards += self._level_guards(regs_by_obj.get(lvl_key, []), cutoff, lvl_prefix, full,
                                                         "app" if self.objs.get(lvl_key) and
                                                         self.objs[lvl_key].kind == "app" else "router")
                        out.extend(self._emit(r, full, guards, cond or r.conditional))
                elif r.kind == "mount" and r.child is not None and r.child not in stack and r.child != key:
                    mount_guards = self._mw_guards(r, r.args, "include", strong_only=True)
                    for p in r.paths:
                        walk(r.child, paths.join(prefix, p), [*ctx, (key, r.order, prefix)],
                             inherited + mount_guards, cond or r.conditional, (*stack, key))
            del kind

        for k in roots:
            walk(k, "", [], [], False, ())
        for k in orphans:
            if k in done:
                continue
            o = self.objs.get(k)
            if o is not None and o.kind == "router":
                self.unresolved.append(ParseIssue(path=o.loc_path, line=o.line, partial=True,
                                                  reason=f"router '{k[-1] if k[0] != 'obj' else 'router'}' isn't "
                                                         "mounted anywhere we could follow; its paths may be "
                                                         "missing a prefix"))
            walk(k, "", [], [], False, ())
        return out

    def _level_guards(self, regs: list[_Reg], cutoff: Order, prefix: str, full: str,
                      applied_at: AppliedAt) -> list[Guard]:
        out: list[Guard] = []
        for u in regs:
            if u.kind != "use":
                continue
            before = _before(u.order, cutoff)
            if before is False:
                continue
            if not any(paths.use_matches(paths.join(prefix, p), full) for p in u.paths):
                continue
            # Global middleware: only proven guards count ("unknown" would mute findings for the whole app).
            out += self._mw_guards(u, u.args, applied_at if any(p not in ("/", "") for p in u.paths) or
                                   applied_at != "app" else "middleware", strong_only=True,
                                   cap_medium=before is None or u.conditional)
        return out

    def _emit(self, r: _Reg, full: str, guards: list[Guard], cond: bool) -> list[Route]:
        mod = r.mod
        handler_node = r.args[-1]
        middleware = r.args[:-1]
        guards = guards + self._mw_guards(r, middleware, "route", strong_only=False)
        if r.kind == "route":
            # The last argument may itself be a guard that calls next() into a later handler (Juice Shop:
            # app.get('/api/Users', security.isAuthorized()) then finale). Only evidence counts here, not names:
            # a handler called handleLogin is the login page, not a login check.
            guards += [g for g in self._mw_guards(r, [handler_node], "route", strong_only=True)
                       if g.confidence != "low"]
        facts: list[str] = []
        access: list[DataAccess] = []
        flows: list[Flow] = []
        public_reason = None
        handler_loc = loc(mod, handler_node)
        handler_name = text(handler_node).replace("\n", " ")[:60] if handler_node.type not in (
            "arrow_function", "function_expression", "function") else None
        if r.kind == "static":
            public_reason = "static files"
        else:
            fn_mod, fn = mod, unwrap(handler_node)
            # utils.asyncHandler(realHandler()) / catchAsync(fn) / wrap(fn): the real handler is the argument
            while fn is not None and fn.type == "call_expression" and \
                    _WRAPPER.search(text(fn.child_by_field_name("function")).rsplit(".", 1)[-1]):
                a = fn.child_by_field_name("arguments")
                first = a.named_children[0] if a is not None and a.named_children else None
                if first is None:
                    break
                fn = unwrap(first)
            if fn is not None and fn.type not in ("arrow_function", "function_expression", "function"):
                target = fn.child_by_field_name("function") if fn.type == "call_expression" else fn
                sym = self.index.resolve_expr(mod, target)
                if sym is not None and sym.node is not None and sym.node.type != "__param__":
                    fn_mod, fn = sym.module, unwrap(sym.node)
                    handler_loc = loc(fn_mod, fn)
            if fn is not None and fn.type in ("arrow_function", "function_expression", "function",
                                              "function_declaration", "method_definition") and \
                    not any(g.location == loc(mod, handler_node) for g in guards):
                inner = self.guards.in_handler(fn_mod, fn)
                if inner is not None:
                    guards.append(self._guard(inner, handler_name or "handler", "route", loc(fn_mod, fn)))
            body = " ".join(text(n) for n in [*middleware, *([fn] if fn is not None else [])])[:MAX_SCAN]
            if SIGNATURE_EVIDENCE.search(body):
                facts.append("verifies_signature")
            handler_src = text(fn)[:MAX_SCAN] if fn is not None else ""
            if fn is not None and fn.type in FUNCS:
                server_set: frozenset[str] = frozenset()
                for mw in middleware:
                    server_set |= server_set_fields(self.index, mod, mw)
                access = self.access.analyse(fn_mod, fn, server_set=server_set)
                flows = self.flows.analyse(fn_mod, fn, mode="express")
            flows += self._middleware_flows(mod, middleware)
            role_aware = JS_ROLE_BRANCH.search(handler_src) or (JS_ROLE_CHECK.search(handler_src) and
                                                                JS_REJECT.search(handler_src))
            if ADMIN_ACTS.search(handler_src) and not role_aware:
                facts.append("acts_as_admin")
        return [Route(id=paths.route_id("express", m, full), framework="express", methods=[m], path=full,
                      path_params=paths.params(full), handler=handler_loc, handler_name=handler_name,
                      registered_at=loc(mod, r.node), guards=guards, auth=strongest(guards),
                      public_reason=public_reason,
                      conditional=cond, reachable=True, project_root=self.root, handler_facts=facts,
                      data_access=access, flows=list(flows))
                for m in r.methods]


MAX_SCAN = 200_000


def build_express(index: JsIndex, files: list[str], project_root: str) -> tuple[list[Route], list[ParseIssue]]:
    adapter = ExpressAdapter(index, project_root)
    for p in files:
        src = index.text_of(p)
        if src is None or not mentions_express(src):
            continue
        mod = index.module(p)
        if mod is not None:
            adapter.collect(mod)
    return adapter.build(), adapter.unresolved
