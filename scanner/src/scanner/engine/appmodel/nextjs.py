"""Next.js adapter: folders and files -> routes, with the checks that protect each one.

- App Router route handlers: `app/**/route.ts` exporting GET/POST/... (directly, through a wrapper like
  `withAuth(fn)`, re-exported, or destructured from `NextAuth(...)`).
- Pages Router API routes: `pages/api/**`, methods from the handler's `req.method` branches.
- Server Actions: exported functions of `"use server"` files anywhere, and inline `"use server"` functions. Each one
  is a public POST endpoint; middleware does NOT count as their protection (design doc fact 7).
- Pages: `app/**/page.tsx`, protected by middleware, the page itself, or a parent `layout.tsx`. Only admin-looking
  pages are ever flagged (question 1).

Nothing is run: addresses come from folder names (fact 1), protection from what the code does (nextguards).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from scanner.engine.access.js_access import JsAccess
from scanner.engine.appmodel import paths
from scanner.engine.appmodel.js_index import JsIndex, JsModule, Node, string_value, text, unwrap
from scanner.engine.appmodel.nextguards import (
    FUNCS,
    SUPA_ADMIN,
    FnAuth,
    NextGuards,
    hit,
    returned_call,
    returned_function,
)
from scanner.engine.appmodel.nextmiddleware import Middleware, MiddlewareReader, files_for
from scanner.engine.appmodel.public import ADMIN_PATH, action_reason
from scanner.engine.appmodel.pyguards import GuardInfo
from scanner.engine.appmodel.vocab import ADMIN_ACTS, JS_ROLE_BRANCH, SIGNATURE_EVIDENCE
from scanner.engine.injection.js_flows import JsFlows
from scanner.shared.appmodel import AppliedAt, Guard, GuardKind, ParseIssue, Route, RouteKind, strongest
from scanner.shared.findings import Location

HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
ROUTE_FILE = re.compile(r"(?:^|/)route\.(?:ts|js|mjs|tsx|jsx)$")
PAGE_FILE = re.compile(r"(?:^|/)page\.(?:tsx|jsx|ts|js)$")
LAYOUT_EXTS = ("tsx", "jsx", "ts", "js")
MAX_WRAP_DEPTH = 6
_METHOD_TEST = re.compile(r"\bmethod\b\s*(===|==|!==|!=)\s*['\"`](\w+)['\"`]|['\"`](\w+)['\"`]\s*(===|==|!==|!=)\s*"
                          r"[\w.]*\bmethod\b")
_CASE_METHOD = re.compile(r"\bcase\s+['\"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"`]")
_ANY_METHOD = re.compile(r"\bmethod\b[^;\n]{0,60}?['\"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"`]")
_USE_SERVER = re.compile(r"""['"]use server['"]""")
# Package wrappers that refuse on their own (Auth0) vs names that merely look like a check.
KNOWN_WRAPPERS = {"withApiAuthRequired": "Auth0 withApiAuthRequired refuses requests without a session",
                  "withPageAuthRequired": "Auth0 withPageAuthRequired refuses requests without a session"}
_AUTHISH = re.compile(r"auth|session|user|protect|role|admin|guard|secure|private|permission", re.IGNORECASE)
_WRITE_NAME = re.compile(r"^(?:create|update|delete|remove|add|save|set|insert|upsert|send|submit|upload|edit|"
                         r"archive|toggle|change|reset|post|publish|vote|like|follow|invite|cancel|approve|reject|"
                         r"transfer|pay|checkout|purchase|buy|import|mark|clear|move|rename|assign|share|patch|put|"
                         r"handle|process|generate|regenerate|duplicate|restore|ban|promote|grant|revoke|redeem|"
                         r"apply|book|order|register|subscribe|unsubscribe|join|leave|accept|decline|write)",
                         re.IGNORECASE)
_WRITE_CODE = re.compile(r"\.\s*(?:insert|update|upsert|delete|create|createMany|deleteMany|updateMany|destroy|"
                         r"save|remove|set)\s*\(|\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b|"
                         r"\brevalidatePath\s*\(|\brevalidateTag\s*\(|\bwriteFile\w*\s*\(", re.IGNORECASE)
MAX_SCAN = 200_000


def _loc(mod: JsModule, node: Node) -> Location:
    return Location(path=mod.path, line=node.start_point.row + 1)


def url_from_segments(segs: list[str]) -> str | None:
    """App Router folders -> URL path. None if the folder isn't routable (private `_x`, intercepting `(.)x`)."""
    out: list[str] = []
    for s in segs:
        if s.startswith("(.") or s.startswith("(..)"):
            return None                                   # intercepting route: a modal copy of another route
        if s.startswith("(") and s.endswith(")"):
            continue                                      # route group: not in the URL
        if s.startswith("@"):
            continue                                      # parallel route slot
        if s.startswith("_"):
            return None                                   # private folder
        if s.startswith("[[...") and s.endswith("]]"):
            out.append("{" + s[5:-2] + "}")
        elif s.startswith("[...") and s.endswith("]"):
            out.append("{" + s[4:-1] + "}")
        elif s.startswith("[") and s.endswith("]"):
            out.append("{" + s[1:-1] + "}")
        else:
            out.append(s.replace("%5F", "_"))
    return "/" + "/".join(out)


def _directive(mod: JsModule) -> bool:
    """A file whose first statement is "use server"."""
    for st in mod.root.named_children:
        if st.type == "comment":
            continue
        if st.type == "expression_statement" and st.named_children:
            return string_value(st.named_children[0]) == "use server"
        return False
    return False


def _fn_directive(fn: Node) -> bool:
    body = fn.child_by_field_name("body")
    if body is None or body.type != "statement_block":
        return False
    for st in body.named_children:
        if st.type == "comment":
            continue
        return st.type == "expression_statement" and bool(st.named_children) and \
            string_value(st.named_children[0]) == "use server"
    return False


@dataclass
class Handler:
    mod: JsModule
    fn: Node | None
    guards: list[Guard]
    public_reason: str | None = None
    name: str | None = None


class NextAdapter:
    def __init__(self, index: JsIndex, root: str, base_path: str = "") -> None:
        self.index = index
        self.root = root
        self.prefix = "" if root in (".", "") else root.rstrip("/") + "/"
        self.base_path = base_path.rstrip("/")
        self.guards = NextGuards(index)
        self.access = JsAccess(index, self.guards)
        self.flows = JsFlows(index)
        self.mw_reader = MiddlewareReader(index, self.guards)
        self.middleware: Middleware | None = None
        self.routes: list[Route] = []
        self.issues: list[ParseIssue] = []
        self._layout_cache: dict[str, Guard | None] = {}
        self._wrapper_cache: dict[tuple[str, int], GuardInfo | None] = {}

    # ------------------------------------------------------------------------------------------ entry
    def build(self, files: list[str]) -> list[Route]:
        for mw_path in files_for(self.root):
            if mw_path in self.index.files:
                self.middleware = self.mw_reader.read(mw_path)
                break
        app_dirs = [self.prefix + "app/", self.prefix + "src/app/"]
        pages_api = [self.prefix + "pages/api/", self.prefix + "src/pages/api/"]
        for p in sorted(files):
            app_dir = next((d for d in app_dirs if p.startswith(d)), None)
            if app_dir is not None and ROUTE_FILE.search(p):
                self._route_file(p, app_dir)
            elif app_dir is not None and PAGE_FILE.search(p):
                self._page_file(p, app_dir)
            elif (api := next((d for d in pages_api if p.startswith(d)), None)) is not None:
                self._pages_api(p, api)
            src = self.index.text_of(p)
            if src is not None and _USE_SERVER.search(src):
                self._actions(p)
        return self.routes

    # ------------------------------------------------------------------------------------------ route handlers
    def _route_file(self, path: str, app_dir: str) -> None:
        mod = self.index.module(path)
        if mod is None:
            return
        url = url_from_segments(path[len(app_dir):].split("/")[:-1])
        if url is None:
            return
        for m in HTTP_METHODS:
            sym = self.index.export(mod, m)
            if sym is None or sym.node is None or sym.node.type == "__param__":
                if m in mod.exports or m in mod.reexports:
                    self.issues.append(ParseIssue(path=path, reason=f"exports {m} but we couldn't follow it to "
                                                                    "its definition"))
                continue
            h = self._handler(sym.module, sym.node, 0)
            reg = _loc(mod, mod.exports[m]) if m in mod.exports else Location(path=path, line=1)
            self._emit(h, "endpoint", m, url, reg, method_name=m)

    def _pages_api(self, path: str, api_dir: str) -> None:
        mod = self.index.module(path)
        if mod is None or mod.default is None:
            return
        rel = re.sub(r"\.(?:ts|js|mjs|tsx|jsx)$", "", path[len(api_dir):])
        segs = rel.split("/")
        if segs and segs[-1] == "index":
            segs = segs[:-1]
        url = url_from_segments(["api", *segs])
        if url is None:
            return
        h = self._handler(mod, mod.default, 0)
        src = text(h.fn)[:MAX_SCAN] if h.fn is not None else ""
        methods = list(dict.fromkeys([*(_m.group(2) or _m.group(3) for _m in _METHOD_TEST.finditer(src)),
                                      *_CASE_METHOD.findall(src), *_ANY_METHOD.findall(src)]))
        methods = [x.upper() for x in methods if x.upper() in HTTP_METHODS] or ["ALL"]
        for m in methods:
            self._emit(h, "endpoint", m, url, _loc(mod, mod.default), method_name=None)

    # ------------------------------------------------------------------------------------------ server actions
    def _actions(self, path: str) -> None:
        mod = self.index.module(path)
        if mod is None:
            return
        if _directive(mod):
            for name, node in mod.exports.items():
                h = self._handler(mod, node, 0)
                if h.fn is None and not h.guards:
                    continue                      # an exported constant / type, not a function
                h.name = name
                self._emit(h, "action", "POST", f"action: {path}#{name}", _loc(mod, node), method_name=name)
            if mod.default is not None:
                h = self._handler(mod, mod.default, 0)
                if h.fn is not None:
                    h.name = "default"
                    self._emit(h, "action", "POST", f"action: {path}#default", _loc(mod, mod.default),
                               method_name="default")
            return
        # inline `async function save() { "use server"; ... }` inside a component
        stack = [mod.root]
        while stack:
            n = stack.pop()
            if n.type in FUNCS and _fn_directive(n):
                name = _fn_name(n) or f"inline@{n.start_point.row + 1}"
                fa_h = Handler(mod, n, [], name=name)
                self._emit(fa_h, "action", "POST", f"action: {path}#{name}", _loc(mod, n), method_name=name)
                continue
            stack.extend(n.named_children)

    # ------------------------------------------------------------------------------------------ pages
    def _page_file(self, path: str, app_dir: str) -> None:
        mod = self.index.module(path)
        if mod is None or mod.default is None:
            return
        folders = path[len(app_dir):].split("/")[:-1]
        url = url_from_segments(folders)
        if url is None:
            return
        h = self._handler(mod, mod.default, 0)
        for depth in range(len(folders), -1, -1):
            g = self._layout_guard(app_dir + "".join(f + "/" for f in folders[:depth]))
            if g is not None:
                h.guards.append(g)
        self._emit(h, "page", "GET", url, _loc(mod, mod.default), method_name=None)

    def _layout_guard(self, folder: str) -> Guard | None:
        if folder in self._layout_cache:
            return self._layout_cache[folder]
        self._layout_cache[folder] = None
        for ext in LAYOUT_EXTS:
            p = f"{folder}layout.{ext}"
            if p not in self.index.files:
                continue
            mod = self.index.module(p)
            if mod is None or mod.default is None:
                break
            h = self._handler(mod, mod.default, 0)
            if h.fn is None:
                break
            fa = self.guards.analyse(h.mod, h.fn)
            info, _ = self.guards.verdict(h.mod, h.fn, fa, where=[_loc(h.mod, h.fn)])
            if info is not None and info.kind in ("login", "role"):
                self._layout_cache[folder] = _guard(info, f"{folder.rstrip('/').rsplit('/', 1)[-1]}/layout", "layout",
                                                    _loc(h.mod, h.fn))
            break
        return self._layout_cache[folder]

    # ------------------------------------------------------------------------------------------ handlers & wrappers
    def _handler(self, mod: JsModule, node: Node | None, depth: int) -> Handler:
        node = unwrap(node)
        if node is None or depth > MAX_WRAP_DEPTH or node.type == "__param__":
            return Handler(mod, None, [])
        if node.type in FUNCS or node.type == "function_declaration":
            return Handler(mod, node, [], name=_fn_name(node))
        if node.type in ("identifier", "member_expression"):
            sym = self.index.resolve_expr(mod, node)
            if sym is None or sym.node is None or sym.node.type == "__param__":
                return Handler(mod, None, [], name=text(node)[:60])
            return self._handler(sym.module, sym.node, depth + 1)
        if node.type != "call_expression":
            return Handler(mod, None, [])
        callee = node.child_by_field_name("function")
        callee_text = text(callee).replace("\n", " ")
        short = callee_text.rsplit(".", 1)[-1]
        if short.endswith("NextAuth") or short in ("toNextJsHandler", "createRouteHandler", "createNextRouteHandler"):
            # Auth.js / better-auth / uploadthing-style handler factories: the sign-in machinery itself
            reason = "Auth.js / NextAuth sign-in endpoints" if short.endswith("NextAuth") else \
                "auth library route handler" if short == "toNextJsHandler" else None
            return Handler(mod, node, [], public_reason=reason, name=callee_text[:60])
        args = node.child_by_field_name("arguments")
        arg_nodes = [a for a in args.named_children if a.type != "comment"] if args is not None else []
        target = next((a for a in arg_nodes if unwrap(a) is not None and
                       unwrap(a).type in (*FUNCS, "identifier", "call_expression", "member_expression")), None)  # type: ignore[union-attr]
        inner = self._handler(mod, target, depth + 1) if target is not None else Handler(mod, None, [])
        g = self._wrapper(mod, node, callee, callee_text, depth)
        if g is not None:
            inner.guards = [g, *inner.guards]
        return inner

    def _wrapper(self, mod: JsModule, call: Node, callee: Node | None, callee_text: str, depth: int) -> Guard | None:
        short = callee_text.rsplit(".", 1)[-1].split("(", 1)[0]
        if short in KNOWN_WRAPPERS:
            return Guard(kind="login", name=short, applied_at="wrapper", location=_loc(mod, call),
                         proof=KNOWN_WRAPPERS[short], confidence="high", verifies_token=True)
        info: GuardInfo | None = None
        where = _loc(mod, call)
        sym = self.index.resolve_expr(mod, callee) if callee is not None and callee.type in (
            "identifier", "member_expression") else None
        defn = unwrap(sym.node) if sym is not None and sym.node is not None and sym.node.type != "__param__" else None
        if defn is not None and defn.type in (*FUNCS, "function_declaration") and sym is not None:
            info = self._wrapper_info(sym.module, defn, depth)
            where = _loc(sym.module, defn)
        elif callee is not None and callee.type == "member_expression":
            # next-safe-action style: `authActionClient.schema(s).action(fn)` -> the client's `.use(mw)` functions
            info = self._client_chain(mod, callee, depth)
        if info is None:
            if defn is None and _AUTHISH.search(short) and not short.lower().startswith(("withcors", "witherror")):
                return Guard(kind="unknown", name=short, applied_at="wrapper", location=_loc(mod, call),
                             proof="a wrapper named like an auth check, defined in a package or code we can't read",
                             confidence="low")
            return None
        return _guard(info, short, "wrapper", where)

    def _wrapper_info(self, mod: JsModule, defn: Node, depth: int) -> GuardInfo | None:
        key = (mod.path, defn.start_byte)
        if key in self._wrapper_cache:
            return self._wrapper_cache[key]
        self._wrapper_cache[key] = None
        info: GuardInfo | None = None
        req_fn = returned_function(defn)
        if req_fn is not None:
            fa = self.guards.analyse(mod, req_fn)
            info, _ = self.guards.verdict(mod, req_fn, fa, where=[_loc(mod, defn)], strong=True)
        else:
            call = returned_call(defn)
            if call is not None and depth < MAX_WRAP_DEPTH:
                # withAdminAuth(h) { return withAuth(async (req, ctx, user) => { if (user.role !== "ADMIN") 403 }) }
                inner = self._handler(mod, call, depth + 1)
                base = next((g for g in inner.guards if g.applied_at == "wrapper"), None)
                fa = self.guards.analyse(mod, inner.fn) if inner.fn is not None else FnAuth()
                role_gate = any(g.kind == "role" for g in fa.gates)
                if base is not None and base.kind in ("login", "role"):
                    kind: GuardKind = "role" if role_gate or base.kind == "role" else "login"
                    proof = base.proof + ("; then checks a role and refuses" if role_gate else "")
                    info = GuardInfo(kind, proof, base.confidence, [_loc(mod, defn), base.location],
                                     base.verifies_token)
                elif inner.fn is not None:
                    info, _ = self.guards.verdict(mod, inner.fn, fa, where=[_loc(mod, defn)], strong=True)
        self._wrapper_cache[key] = info
        return info

    def _client_chain(self, mod: JsModule, callee: Node, depth: int) -> GuardInfo | None:
        base: Node | None = callee
        while base is not None and base.type in ("member_expression", "call_expression"):
            base = base.child_by_field_name("object") if base.type == "member_expression" else \
                base.child_by_field_name("function")
        if base is None or base.type != "identifier":
            return None
        sym = self.index.resolve_expr(mod, base)
        node = unwrap(sym.node) if sym is not None and sym.node is not None and sym.node.type != "__param__" else None
        if node is None or sym is None or node.type != "call_expression":
            return None
        fa = FnAuth()
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type in FUNCS:
                sub = self.guards.analyse(sym.module, n)
                fa.gates += sub.gates
                fa.texts += sub.texts
                fa.helpers += sub.helpers
                continue
            stack.extend(n.named_children)
        if not fa.texts:
            return None
        info, _ = self.guards.verdict(sym.module, node, fa, where=[_loc(sym.module, node)], strong=True)
        return info

    # ------------------------------------------------------------------------------------------ emit
    def _emit(self, h: Handler, kind: RouteKind, method: str, url: str, reg: Location, *,
              method_name: str | None) -> None:
        guards = list(h.guards)
        facts: list[str] = []
        src = ""
        if h.fn is not None and h.public_reason is None:
            fa = self.guards.analyse(h.mod, h.fn)
            if kind == "endpoint" and method != "ALL":
                fa = _for_method(fa, method)
            info, facts = self.guards.verdict(h.mod, h.fn, fa, where=[_loc(h.mod, h.fn)])
            if info is not None:
                guards.append(_guard(info, h.name or method_name or "handler", "route", _loc(h.mod, h.fn)))
            src = fa.all_text[:MAX_SCAN]
            if hit(SIGNATURE_EVIDENCE, tuple(fa.texts)):
                facts.append("verifies_signature")
            role_aware = hit(JS_ROLE_BRANCH, tuple(fa.texts))
            # `supabaseAdmin` / service-role clients are a database-access detail, not an admin-only action
            # and words inside plain strings ("contact a system administrator") are messages, not actions
            code = _PLAIN_STRING.sub('""', SUPA_ADMIN.sub("", text(h.fn)[:MAX_SCAN]))
            if ADMIN_ACTS.search(code) and not role_aware and kind != "page":
                facts.append("acts_as_admin")
        if kind == "action" and (_WRITE_NAME.search(method_name or "") or _WRITE_CODE.search(src)):
            facts.append("writes_data")
        full = (self.base_path + url) if url.startswith("/") and self.base_path else url
        mw = self.middleware
        if mw is not None and mw.guard is not None:
            cov, _why = mw.coverage(url) if kind != "action" else ("no", "")
            if kind == "action":
                facts.append("middleware_not_counted")
            elif cov == "yes":
                guards.append(_guard(mw.guard, mw.name + (" (guest allowed)" if mw.guest else ""), "middleware",
                                     mw.location, cap_medium=mw.conditional))
            elif cov == "unknown":
                facts.append("middleware_coverage_unknown")
        auth = strongest(guards)
        proven = [g for g in guards if g.kind in ("login", "role", "api_key", "deny_all")]
        middleware_only = bool(proven) and all(g.applied_at == "middleware" for g in proven)
        public = h.public_reason
        if kind == "action" and auth == "none" and public is None:
            public = action_reason(method_name or "")
        if kind == "action" and auth == "none" and public is None and h.fn is not None:
            public = _caller_only(h.fn)
        if kind == "page" and auth == "none" and public is None:
            if not ADMIN_PATH.search(paths.canonical(url)):
                public = "page (only admin-looking pages are checked)"
            elif not _page_reads_data(h):
                # OopsSec's /admin renders <AdminClient/>, which calls /api/admin/* (role-checked, mapped separately).
                # Only a page whose own server code reads data is a hole by itself.
                public = "admin page shell: its data comes from API routes (checked separately)"
            else:
                facts.append("page_reads_data")
        if kind == "action":
            rid = f"nextjs:ACTION:{url.removeprefix('action: ')}"
        else:
            rid = paths.route_id("nextjs", method, full)
        handler_loc = _loc(h.mod, h.fn) if h.fn is not None else reg
        self.routes.append(Route(
            id=rid, framework="nextjs", methods=[method], path=full,
            path_params=paths.params(full) if kind != "action" else [], handler=handler_loc,
            handler_name=(h.name or method_name), registered_at=reg, guards=guards, auth=auth,
            public_reason=public, conditional=False, reachable=True, project_root=self.root,
            handler_facts=list(dict.fromkeys(facts)), kind=kind, middleware_only=middleware_only,
            data_access=self.access.analyse(h.mod, h.fn, action=kind == "action") if h.fn is not None else [],
            flows=self.flows.analyse(h.mod, h.fn, mode="action" if kind == "action" else
                                     "page" if kind == "page" else "next") if h.fn is not None else []))


# A server component that reads data itself (database, Supabase, files, secrets, server-side fetch).
_PAGE_DATA = re.compile(r"\bprisma\s*\.|\bdb\s*\.\s*\w+|\bsupabase\b|\bsql\s*`|\.\s*query\s*\(|\.\s*from\s*\(\s*['\"`]|"
                        r"\breadFile\w*\s*\(|\bfetch\s*\(|\bprocess\s*\.\s*env\s*\.\s*(?!NEXT_PUBLIC_)\w+|"
                        r"\bmongoose\b|\.\s*find(?:Many|Unique|First|One)?\s*\(\s*\{|\bget\w*(?:Users|Orders|Data|"
                        r"Stats|Logs|Secrets|Config)\w*\s*\(", re.IGNORECASE)


def _page_reads_data(h: Handler) -> bool:
    if h.fn is None:
        return False
    if _USE_CLIENT.search(text(h.mod.root)[:200]):
        return False                     # a client component: data comes from API routes / Server Actions
    return bool(_PAGE_DATA.search(text(h.fn)[:MAX_SCAN]))


_COOKIE_SET = re.compile(r"\b(?:cookies\s*\(\s*\)\s*\)?|cookieStore|\w*[cC]ookies?\w*)\s*\.\s*(?:set|delete)\s*\(")


_PLAIN_STRING = re.compile(r"'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"")
_COOKIE_VAR = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?cookies\s*\(\s*\)")
_REDIRECT_CALL = re.compile(r"\b(?:permanentRedirect|redirect)\s*\(")
_CALLER_ONLY_CALLS = re.compile(r"\b(?:cookies|headers|String|Number|encodeURIComponent)\s*\(")
_ANY_CALL = re.compile(r"(?<![\w$])(?!(?:if|for|while|switch|return|catch|await|typeof)\b)[\w$]+\s*\(|[\]\)]\s*\(")


def _caller_only(fn: Node) -> str | None:
    """Actions that only touch the caller's own browser: `saveChatModelAsCookie(m) { (await cookies()).set(...) }`,
    `redirectToPath(p) { return redirect(p) }`. Nothing on the server changes; any other call disqualifies it."""
    body = fn.child_by_field_name("body")
    src = text(body)[:MAX_SCAN] if body is not None else ""
    for var in _COOKIE_VAR.findall(src):          # `const c = await cookies(); c.set(...)`
        src = re.sub(r"\b" + re.escape(var) + r"\s*\.\s*(?:set|delete)\s*\(", "cookies().set(", src)
    cookie, redirect = bool(_COOKIE_SET.search(src)), bool(_REDIRECT_CALL.search(src))
    if not (cookie or redirect):
        return None
    rest = _REDIRECT_CALL.sub("", _COOKIE_SET.sub("", src))
    rest = _CALLER_ONLY_CALLS.sub("", rest)
    if _ANY_CALL.search(rest):
        return None
    return "only sets a cookie in the caller's own browser" if cookie else "only redirects the caller"


_USE_CLIENT = re.compile(r"""^\s*(?://[^\n]*\n\s*)*['"]use client['"]""")


def _for_method(fa: FnAuth, method: str) -> FnAuth:
    """Only the gates that run for this method (`if (req.method === "POST") { ...check... }`)."""
    keep = []
    for g in fa.gates:
        ok = True
        for cond, pol in g.conds:
            t = " ".join(text(cond).split()).strip("() ")
            # `req.method === "POST"` on its own (a compound condition can't be split safely)
            m = _METHOD_TEST.search(t) if not re.search(r"&&|\|\||\?", t) else None
            if m is None:
                continue
            want = (m.group(2) or m.group(3) or "").upper()
            op = m.group(1) or m.group(4)
            eq = (method == want) if op in ("===", "==") else (method != want)
            if eq != pol:
                ok = False
        if ok:
            keep.append(g)
    return FnAuth(gates=keep, passes=fa.passes, texts=fa.texts, helpers=fa.helpers)


def _fn_name(fn: Node) -> str | None:
    n = fn.child_by_field_name("name")
    if n is not None:
        return text(n)
    parent = fn.parent
    if parent is not None and parent.type == "variable_declarator":
        return text(parent.child_by_field_name("name")) or None
    if parent is not None and parent.type == "pair":
        return text(parent.child_by_field_name("key")) or None
    return None


def _guard(info: GuardInfo, name: str, applied_at: AppliedAt, where: Location, cap_medium: bool = False) -> Guard:
    conf = info.confidence
    if cap_medium and conf == "high":
        conf = "medium"
    return Guard(kind=info.kind, name=name[:80], applied_at=applied_at, location=where, chain=info.chain,
                 proof=info.proof, confidence=conf, verifies_token=info.verifies_token)


def is_next_file(path: str, prefix: str) -> bool:
    rest = path[len(prefix):] if path.startswith(prefix) else None
    if rest is None:
        return False
    return (bool(ROUTE_FILE.search(rest) or PAGE_FILE.search(rest)) and rest.startswith(("app/", "src/app/"))) or \
        rest.startswith(("pages/api/", "src/pages/api/")) or \
        rest.rsplit(".", 1)[0] in ("middleware", "proxy", "src/middleware", "src/proxy")


_NEXT_IMPORT = re.compile(r"""from\s+['"]next(?:/[\w/-]+)?['"]|require\(\s*['"]next(?:/[\w/-]+)?['"]\s*\)|"""
                          r"""['"]use (?:server|client)['"]""")


def build_nextjs(index: JsIndex, files_by_root: dict[str, list[str]], next_roots: set[str],
                 base_paths: dict[str, str] | None = None) -> tuple[list[Route], list[ParseIssue]]:
    """`files_by_root`: project root -> its JS/TS files. A root is Next.js if the runner said so (package.json
    depends on `next`) or one of its route/page/middleware files imports from `next/...`."""
    routes: list[Route] = []
    issues: list[ParseIssue] = []
    for root, files in sorted(files_by_root.items()):
        prefix = "" if root in (".", "") else root.rstrip("/") + "/"
        if root not in next_roots:
            candidates = [f for f in files if is_next_file(f, prefix)][:50]
            if not any((t := index.text_of(f)) is not None and _NEXT_IMPORT.search(t) for f in candidates):
                continue
        adapter = NextAdapter(index, root, (base_paths or {}).get(root, ""))
        routes += adapter.build(files)
        issues += adapter.issues
    return routes, issues
