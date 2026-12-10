"""FastAPI adapter: parsed Python -> routes with their full paths and every guard that applies.

FastAPI stacks protection in layers, and all of them count:
    FastAPI(dependencies=[...])                      app level
    app.include_router(r, prefix=..., dependencies=[...])   each include level (nested includes too)
    APIRouter(prefix=..., dependencies=[...])         router level
    @router.get(..., dependencies=[...])              the decorator
    def handler(user: CurrentUser, x = Depends(...))  parameters, directly or through Annotated aliases
    @app.middleware("http") / app.add_middleware(...) middleware that rejects unauthenticated requests
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from scanner.engine.access.py_access import PyAccess
from scanner.engine.appmodel import paths
from scanner.engine.appmodel.pyguards import GuardInfo, PyGuards, body_evidence, param_deps
from scanner.engine.appmodel.python_index import PyIndex, PyModule, call_name, dotted
from scanner.engine.appmodel.vocab import ADMIN_ACTS, SIGNATURE_EVIDENCE
from scanner.engine.injection.py_flows import PyFlows
from scanner.shared.appmodel import AppliedAt, Guard, ParseIssue, Route, strongest
from scanner.shared.findings import Location

METHODS = frozenset({"get", "post", "put", "patch", "delete", "options", "head", "trace"})
OBJ_CALLS = frozenset({"FastAPI", "APIRouter"})
Key = tuple[str, str]  # (module path, variable name)
_PREFILTER = re.compile(r"fastapi|APIRouter|include_router|add_api_route|"
                        r"@\w+\.(?:get|post|put|patch|delete|api_route|websocket|middleware)\(")


@dataclass
class _Obj:
    key: Key
    kind: str                                   # "app" | "router"
    prefix: str
    deps: list[tuple[PyModule, ast.AST]]
    loc: Location
    middleware: list[Guard] = field(default_factory=list)


@dataclass
class _RawRoute:
    obj: Key
    methods: list[str]
    path: str
    mod: PyModule
    fn: ast.FunctionDef | ast.AsyncFunctionDef | None
    handler_name: str | None
    deps: list[tuple[PyModule, ast.AST]]
    loc: Location
    conditional: bool
    public_reason: str | None = None


@dataclass
class _Include:
    parent: Key
    child: Key
    prefix: str
    deps: list[tuple[PyModule, ast.AST]]
    loc: Location
    conditional: bool


def _kw(call: ast.Call, name: str) -> ast.AST | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _dep_list(mod: PyModule, node: ast.AST | None) -> list[tuple[PyModule, ast.AST]]:
    if isinstance(node, (ast.List, ast.Tuple)):
        return [(mod, e) for e in node.elts]
    return []


class FastAPIAdapter:
    def __init__(self, index: PyIndex, project_root: str) -> None:
        self.index = index
        self.root = project_root
        self.guards = PyGuards(index)
        self.access = PyAccess(index)
        self.flows = PyFlows(index)
        self.objs: dict[Key, _Obj] = {}
        self.routes: list[_RawRoute] = []
        self.includes: list[_Include] = []
        self.unresolved: list[ParseIssue] = []

    # ---------------------------------------------------------------- objects
    def _register(self, mod: PyModule, name: str, call: ast.Call) -> Key:
        key = (mod.path, name)
        if key not in self.objs:
            prefix_expr = _kw(call, "prefix")
            prefix = self._const_path(mod, prefix_expr) if prefix_expr is not None else ""
            self.objs[key] = _Obj(key, "app" if call_name(call) == "FastAPI" else "router", prefix,
                                  _dep_list(mod, _kw(call, "dependencies")), Location(path=mod.path, line=call.lineno))
        return key

    def _const_path(self, mod: PyModule, expr: ast.AST | None) -> str:
        """A path/prefix value; unresolvable ones stay visible as <expression> rather than vanishing."""
        if expr is None:
            return ""
        value = self.index.const_str(mod, expr)
        return value if value is not None else f"<{dotted(expr)}>"

    def _obj_key(self, mod: PyModule, expr: ast.AST) -> Key | None:
        if isinstance(expr, ast.Name) and (mod.path, expr.id) in self.objs:
            return (mod.path, expr.id)
        sym = self.index.resolve_expr(mod, expr)
        if sym is not None and isinstance(sym.node, ast.Call) and call_name(sym.node) in OBJ_CALLS:
            return self._register(sym.module, sym.name, sym.node)
        return None

    def collect_objects(self, mod: PyModule) -> None:
        for node in ast.walk(mod.tree):
            value: ast.AST | None = None
            names: list[str] = []
            if isinstance(node, ast.Assign):
                value, names = node.value, [t.id for t in node.targets if isinstance(t, ast.Name)]
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                value, names = node.value, [node.target.id]
            if isinstance(value, ast.Call) and call_name(value) in OBJ_CALLS:
                for n in names:
                    self._register(mod, n, value)

    # ---------------------------------------------------------------- routes, includes, mounts, middleware
    def collect_wiring(self, mod: PyModule) -> None:
        for node in ast.walk(mod.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    self._decorator(mod, node, dec)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr == "include_router":
                    self._include(mod, node)
                elif attr == "add_api_route":
                    self._add_api_route(mod, node)
                elif attr == "mount":
                    self._mount(mod, node)
                elif attr == "add_middleware":
                    self._add_middleware(mod, node)

    def _decorator(self, mod: PyModule, fn: ast.FunctionDef | ast.AsyncFunctionDef, dec: ast.AST) -> None:
        if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)):
            return
        attr = dec.func.attr
        if attr == "middleware":
            key = self._obj_key(mod, dec.func.value)
            if key is not None:
                self._middleware_guard(key, mod, fn, f"@{dotted(dec.func.value)}.middleware")
            return
        if attr not in METHODS and attr not in ("api_route", "websocket"):
            return
        path_expr = dec.args[0] if dec.args else _kw(dec, "path")
        key = self._obj_key(mod, dec.func.value)
        if key is None:
            if isinstance(path_expr, ast.Constant) and str(path_expr.value).startswith("/") and \
                    dotted(dec.func.value).split(".")[-1] in ("app", "router", "api", "api_router", "routes"):
                self.unresolved.append(ParseIssue(path=mod.path, line=dec.lineno,
                                                  reason=f"route on {dotted(dec.func.value)}, which couldn't be traced "
                                                         "to a FastAPI app or APIRouter"))
            return
        if attr == "api_route":
            m = _kw(dec, "methods")
            methods = [str(e.value).upper() for e in m.elts if isinstance(e, ast.Constant)] \
                if isinstance(m, (ast.List, ast.Tuple)) else ["GET"]
        elif attr == "websocket":
            methods = ["WEBSOCKET"]
        else:
            methods = [attr.upper()]
        self.routes.append(_RawRoute(
            key, methods, self._const_path(mod, path_expr), mod, fn, fn.name,
            _dep_list(mod, _kw(dec, "dependencies")), Location(path=mod.path, line=dec.lineno),
            mod.under_condition(fn)))

    def _add_api_route(self, mod: PyModule, call: ast.Call) -> None:
        assert isinstance(call.func, ast.Attribute)
        key = self._obj_key(mod, call.func.value)
        if key is None:
            return
        path_expr = call.args[0] if call.args else _kw(call, "path")
        endpoint = call.args[1] if len(call.args) > 1 else _kw(call, "endpoint")
        fn: ast.FunctionDef | ast.AsyncFunctionDef | None = None
        fmod = mod
        if endpoint is not None and (sym := self.index.resolve_expr(mod, endpoint)) is not None \
                and isinstance(sym.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn, fmod = sym.node, sym.module
        m = _kw(call, "methods")
        methods = [str(e.value).upper() for e in m.elts if isinstance(e, ast.Constant)] \
            if isinstance(m, (ast.List, ast.Tuple)) else ["GET"]
        self.routes.append(_RawRoute(
            key, methods, self._const_path(mod, path_expr), fmod, fn,
            fn.name if fn else (dotted(endpoint) if endpoint is not None else None),
            _dep_list(mod, _kw(call, "dependencies")), Location(path=mod.path, line=call.lineno),
            mod.under_condition(call)))

    def _include(self, mod: PyModule, call: ast.Call) -> None:
        assert isinstance(call.func, ast.Attribute)
        parent = self._obj_key(mod, call.func.value)
        child_expr = call.args[0] if call.args else _kw(call, "router")
        child = self._obj_key(mod, child_expr) if child_expr is not None else None
        if parent is None or child is None:
            self.unresolved.append(ParseIssue(path=mod.path, line=call.lineno,
                                              reason=f"include_router({dotted(child_expr) if child_expr else '?'}) "
                                                     "couldn't be traced to its router"))
            return
        self.includes.append(_Include(parent, child, self._const_path(mod, _kw(call, "prefix")),
                                      _dep_list(mod, _kw(call, "dependencies")),
                                      Location(path=mod.path, line=call.lineno), mod.under_condition(call)))

    def _mount(self, mod: PyModule, call: ast.Call) -> None:
        assert isinstance(call.func, ast.Attribute)
        parent = self._obj_key(mod, call.func.value)
        if parent is None or (len(call.args) < 2 and _kw(call, "app") is None):
            return
        path = self._const_path(mod, call.args[0] if call.args else _kw(call, "path"))
        target = call.args[1] if len(call.args) > 1 else _kw(call, "app")
        assert target is not None
        if isinstance(target, ast.Call) and call_name(target) == "StaticFiles":
            self.routes.append(_RawRoute(parent, ["GET"], paths.join(path, "{path}"), mod, None, "StaticFiles", [],
                                         Location(path=mod.path, line=call.lineno), mod.under_condition(call),
                                         public_reason="static files"))
            return
        child = self._obj_key(mod, target)
        if child is not None:
            self.includes.append(_Include(parent, child, path, [], Location(path=mod.path, line=call.lineno),
                                          mod.under_condition(call)))

    def _middleware_guard(self, key: Key, mod: PyModule, fn: ast.FunctionDef | ast.AsyncFunctionDef, name: str) -> None:
        info = self.guards.in_handler(mod, fn)
        if info is not None and info.kind in ("login", "role", "api_key"):
            # Middleware often skips some paths (login, docs) in ways we can't evaluate: medium confidence at best.
            self.objs[key].middleware.append(self._guard(info, name, "middleware",
                                                         Location(path=mod.path, line=fn.lineno), "medium"))

    def _add_middleware(self, mod: PyModule, call: ast.Call) -> None:
        assert isinstance(call.func, ast.Attribute)
        key = self._obj_key(mod, call.func.value)
        if key is None or not call.args:
            return
        sym = self.index.resolve_expr(mod, call.args[0])
        if sym is None or not isinstance(sym.node, ast.ClassDef):
            return  # a library middleware (CORS, GZip, Starlette's AuthenticationMiddleware: doesn't enforce)
        method = next((st for st in sym.node.body if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef))
                       and st.name in ("dispatch", "__call__")), None)
        if method is not None:
            self._middleware_guard(key, sym.module, method, sym.name)

    # ---------------------------------------------------------------- guards -> model
    def _guard(self, info: GuardInfo, name: str, applied_at: AppliedAt, loc: Location,
               cap: str | None = None) -> Guard:
        confidence = info.confidence
        if cap == "medium" and confidence == "high":
            confidence = "medium"
        return Guard(kind=info.kind, name=name, applied_at=applied_at, location=loc, chain=info.chain,
                     proof=info.proof, confidence=confidence, verifies_token=info.verifies_token)

    def _deps_to_guards(self, deps: list[tuple[PyModule, ast.AST]], applied_at: AppliedAt) -> list[Guard]:
        out: list[Guard] = []
        for mod, dep in deps:
            info = self.guards.of_depends(mod, dep)
            if info is not None:
                out.append(self._guard(info, dotted(dep.args[0]) if isinstance(dep, ast.Call) and dep.args
                                       else dotted(dep), applied_at,
                                       Location(path=mod.path, line=getattr(dep, "lineno", 1))))
        return out

    # ---------------------------------------------------------------- composing the tree
    def build(self) -> list[Route]:
        routes_by_obj: dict[Key, list[_RawRoute]] = {}
        for r in self.routes:
            routes_by_obj.setdefault(r.obj, []).append(r)
        includes_by_parent: dict[Key, list[_Include]] = {}
        included = set()
        for inc in self.includes:
            includes_by_parent.setdefault(inc.parent, []).append(inc)
            included.add(inc.child)
        apps = [k for k, o in self.objs.items() if o.kind == "app" and k not in included]
        out: list[Route] = []
        reached: set[Key] = set()

        def walk(key: Key, prefix: str, inherited: list[Guard], conditional: bool, stack: tuple[Key, ...],
                 reachable: bool) -> None:
            obj = self.objs[key]
            reached.add(key)
            full = paths.join(prefix, obj.prefix)
            here = inherited + self._deps_to_guards(obj.deps, "app" if obj.kind == "app" else "router") \
                + obj.middleware
            for raw in routes_by_obj.get(key, []):
                out.extend(self._emit(raw, full, here, conditional, reachable))
            for inc in includes_by_parent.get(key, []):
                if inc.child in stack or inc.child == key:
                    continue  # include cycle: already on this path
                walk(inc.child, paths.join(full, inc.prefix), here + self._deps_to_guards(inc.deps, "include"),
                     conditional or inc.conditional, (*stack, key), reachable)

        for app in apps:
            walk(app, "", [], False, (), True)
        top_routers = [k for k in self.objs if k not in included and k not in reached]
        if not apps and top_routers:
            # Routers but no app we could see (built by a factory we couldn't follow): still report the routes,
            # but say the paths may be missing a prefix.
            for k in top_routers:
                self.unresolved.append(ParseIssue(path=k[0], line=self.objs[k].loc.line, partial=True,
                                                  reason=f"router '{k[1]}' isn't mounted on any app we could find; "
                                                         "its paths may be missing a prefix"))
                walk(k, "", [], False, (), True)
        for k in self.objs:
            if k not in reached:                     # defined but never mounted: dead code, listed not flagged
                walk(k, "", [], False, (), False)
        return out

    def _emit(self, raw: _RawRoute, prefix: str, inherited: list[Guard], conditional: bool,
              reachable: bool) -> list[Route]:
        guards = inherited + self._deps_to_guards(raw.deps, "route")
        facts: list[str] = []
        if raw.fn is not None:
            guards += self._deps_to_guards(param_deps(self.index, raw.mod, raw.fn), "route")
            inner = self.guards.in_handler(raw.mod, raw.fn)
            if inner is not None:
                guards.append(self._guard(inner, raw.fn.name, "route", Location(path=raw.mod.path, line=raw.fn.lineno)))
            ev = body_evidence(raw.fn)
            if ev.ownership_check:
                facts.append("checks_ownership")
            try:
                src = ast.unparse(raw.fn)
            except (ValueError, RecursionError):
                src = ""
            if SIGNATURE_EVIDENCE.search(src):
                facts.append("verifies_signature")
            if ADMIN_ACTS.search(src) and not ev.role_condition:
                facts.append("acts_as_admin")
        path = paths.join(prefix, raw.path) if raw.path else (prefix or "/")
        access = self.access.analyse(raw.mod, raw.fn, set(paths.params(path))) if raw.fn is not None else []
        flows = self.flows.analyse(raw.mod, raw.fn, set(paths.params(path))) if raw.fn is not None else []
        out = []
        for method in raw.methods:
            out.append(Route(
                id=paths.route_id("fastapi", method, path), framework="fastapi", methods=[method], path=path,
                path_params=paths.params(path),
                handler=Location(path=raw.mod.path, line=raw.fn.lineno if raw.fn else raw.loc.line),
                handler_name=raw.handler_name, registered_at=raw.loc, guards=guards,
                auth=strongest(guards), public_reason=raw.public_reason, conditional=conditional or raw.conditional,
                reachable=reachable, project_root=self.root, handler_facts=facts,
                data_access=[a.model_copy() for a in access], flows=[f.model_copy() for f in flows]))
        return out



def mentions_fastapi(text: str) -> bool:
    """Cheap text test before parsing: files with no route/router/app wiring are parsed only if a route needs them."""
    return bool(_PREFILTER.search(text))


def build_fastapi(index: PyIndex, files: list[str], project_root: str) -> tuple[list[Route], list[ParseIssue]]:
    adapter = FastAPIAdapter(index, project_root)
    candidates = [p for p in files if (t := index.text(p)) is not None and mentions_fastapi(t)]
    mods = [m for p in candidates if (m := index.module(p)) is not None]
    for m in mods:
        adapter.collect_objects(m)
    for m in mods:
        adapter.collect_wiring(m)
    return adapter.build(), adapter.unresolved
