"""Next.js middleware (`middleware.ts`, or `proxy.ts` since Next 16): which paths does it run on, and does it refuse?

"The matcher covers this path" is not "protected" (design doc fact 4): taxonomy's matcher covers only pages, the
Supabase template's middleware only refreshes the session, the chatbot's turns a missing login into a guest login,
OopsSec's decodes the token without checking it. So coverage is: the matcher matches the path, no early exit lets the
path through first (`if (pathname.startsWith("/api/auth")) return NextResponse.next()`), and the refusal's own path
conditions hold (`if (isProtectedRoute(req)) await auth.protect()`).

**The app's matcher regexes are never run** (a hostile `(a+)+$` would hang us). Next.js path syntax
(`/dashboard/:path*`, `:id`, `(.*)`, `(api|trpc)`) is translated into a regex we build from safe pieces, and the one
raw-regex form real apps use, `/((?!a|b|c).*)` ("everything except these literal prefixes"), is recognised. Anything
else: coverage unknown, shown and never counted as protection.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

from scanner.engine.appmodel.js_index import JsIndex, JsModule, Node, find_local, string_value, text, unwrap
from scanner.engine.appmodel.nextguards import FUNCS, FnAuth, Gate, NextGuards
from scanner.engine.appmodel.pyguards import GuardInfo
from scanner.shared.findings import Location

NAMES = ("middleware", "proxy")
EXTS = ("ts", "js", "mjs", "tsx", "jsx")
MAX_MATCHER = 400
MAX_EVAL_DEPTH = 8
Coverage = Literal["yes", "no", "unknown"]
Tri = bool | None            # True / False / unknown
NA = "na"                    # a condition that isn't about the path (`!token`)

_LITERAL = re.compile(r"[\w\-.~@/]+")
_PARAM = re.compile(r":([A-Za-z_]\w*)([*+?]?)")
_EXTENSION_ALT = re.compile(r"^(?:\.\*|\[\^\?\]\*|\[\^/\]\*)?\\?\.")       # `.*\.png$`, `[^?]*\.(?:html?|css)`
_PATHISH = re.compile(r"pathname|nextUrl|\burl\b|\bpath\b|\broute\b", re.IGNORECASE)


def files_for(root: str) -> list[str]:
    """Where Next.js looks for middleware/proxy in a project: the root or src/."""
    prefix = "" if root in (".", "") else root.rstrip("/") + "/"
    return [f"{prefix}{d}{n}.{e}" for d in ("", "src/") for n in ("proxy", "middleware") for e in EXTS]


# ------------------------------------------------------------------------------------------------ matchers
def _split_top(s: str) -> list[str] | None:
    """Split on `|` outside (), [] — None if the brackets don't balance."""
    out, depth, cur, i = [], 0, [], 0
    in_class = False
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            cur.append(s[i:i + 2])
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return None
        elif c == "|" and depth == 0:
            out.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    if depth != 0 or in_class:
        return None
    out.append("".join(cur))
    return out


def _close(s: str, start: int) -> int | None:
    """Index of the `)` matching the `(` at `start`."""
    depth, i, in_class = 0, start, False
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _literal_alt(alt: str) -> str | None:
    """A literal prefix like `_next/static` or `favicon\\.ico` -> escaped regex; None if it isn't literal."""
    plain = alt.replace("\\.", ".").replace("\\/", "/")
    if plain and _LITERAL.fullmatch(plain):
        return re.escape(plain)
    return None


def _group(inner: str) -> str | None:
    """Our own regex for one `( ... )` group of a matcher, or None if we don't recognise it."""
    if inner in (".*", ".+"):
        return inner
    if inner.startswith("(?!"):
        end = _close(inner, 0)
        if end is None or inner[end + 1:] not in (".*", ".+", ""):
            return None
        alts = _split_top(inner[3:end])
        if alts is None:
            return None
        parts = []
        for a in alts:
            lit = _literal_alt(a)
            if lit is not None:
                parts.append(lit)
            elif _EXTENSION_ALT.match(a):
                parts.append(r"[^?]*\.[A-Za-z0-9]+$")      # "...any path ending in a file extension"
            else:
                return None
        return "(?!" + "|".join(parts) + ")" + (inner[end + 1:] or "")
    alts = _split_top(inner)
    if alts is None:
        return None
    lits = [_literal_alt(a) for a in alts]
    if all(x is not None for x in lits):
        return "(?:" + "|".join(x for x in lits if x is not None) + ")"
    return None


def compile_matcher(src: str) -> re.Pattern[str] | None:
    """Next.js matcher -> a regex built only from safe pieces, or None (coverage unknown)."""
    s = src.replace("\\\\", "\\")
    if not s.startswith("/") or len(s) > MAX_MATCHER:
        return None
    out, i = ["^"], 0
    while i < len(s):
        c = s[i]
        if c == ":":
            m = _PARAM.match(s, i)
            if m is None:
                return None
            mod = m.group(2)
            nxt = m.end()
            if nxt < len(s) and s[nxt] == "(":                   # `:id(\\d+)`: a custom regex, not ours to run
                return None
            slash = out[-1] == "/"
            if slash and mod in ("*", "?", "+"):
                out.pop()
                out.append({"*": "(?:/[^/]+)*", "?": "(?:/[^/]+)?", "+": "(?:/[^/]+)+"}[mod])
            else:
                out.append({"": "[^/]+", "*": "(?:[^/]+(?:/[^/]+)*)?", "?": "(?:[^/]+)?",
                            "+": "[^/]+(?:/[^/]+)*"}[mod])
            i = nxt
        elif c == "(":
            end = _close(s, i)
            if end is None:
                return None
            piece = _group(s[i + 1:end])
            if piece is None:
                return None
            out.append(piece)
            i = end + 1
            if i < len(s) and s[i] in "*+?":                     # `(foo)*` — not something we translate
                return None
        elif c in "/-._~@" or c.isalnum():
            out.append(re.escape(c) if c != "/" else "/")
            i += 1
        elif c == "\\" and i + 1 < len(s) and s[i + 1] in "./-":
            out.append(re.escape(s[i + 1]))
            i += 2
        else:
            return None
    out.append("/?$")
    try:
        return re.compile("".join(out))
    except re.error:
        return None


def concrete(path: str) -> str:
    """A route path as a request path: parameters become a plain value."""
    return re.sub(r"\{[^}]*\}", "_p_", path) or "/"


@dataclass
class Matcher:
    pattern: str
    regex: re.Pattern[str] | None
    conditional: bool = False         # has/missing: only for some requests

    def test(self, path: str) -> Tri:
        if self.regex is None:
            return None
        return bool(self.regex.match(concrete(path)))


def _matcher_entries(node: Node | None) -> list[Matcher] | None:
    """`config.matcher`: a string, an array of strings / `{ source, has, missing }`. None = not literal."""
    node = unwrap(node)
    if node is None:
        return None
    value = string_value(node)
    if value is not None:
        return [Matcher(value, compile_matcher(value))]
    if node.type == "array":
        out: list[Matcher] = []
        for el in node.named_children:
            if el.type == "comment":
                continue
            sv = string_value(el)
            if sv is not None:
                out.append(Matcher(sv, compile_matcher(sv)))
            elif el.type == "object":
                props = _props(el)
                src = string_value(props.get("source"))
                if src is None:
                    return None
                out.append(Matcher(src, compile_matcher(src), conditional="has" in props or "missing" in props))
            else:
                return None
        return out
    return None


def _props(obj: Node) -> dict[str, Node]:
    out: dict[str, Node] = {}
    for p in obj.named_children:
        if p.type == "pair":
            k, v = p.child_by_field_name("key"), p.child_by_field_name("value")
            if k is not None and v is not None:
                out[(string_value(k) or text(k)).strip("'\"")] = v
        elif p.type == "method_definition":
            n = p.child_by_field_name("name")
            if n is not None:
                out[text(n)] = p
        elif p.type == "shorthand_property_identifier":
            out[text(p)] = p
    return out


# ------------------------------------------------------------------------------------------------ path tests
class PathEval:
    """Evaluate an if-condition for one request path: True / False / None (can't tell) / NA (not about the path)."""

    def __init__(self, index: JsIndex, mod: JsModule) -> None:
        self.index = index
        self.mod = mod

    def eval(self, node: Node | None, path: str, depth: int = 0) -> Tri | str:
        node = unwrap(node)
        if node is None or depth > MAX_EVAL_DEPTH:
            return None
        t = node.type
        if t == "parenthesized_expression":
            return self.eval(node.named_children[0] if node.named_children else None, path, depth + 1)
        if t == "unary_expression" and text(node).lstrip().startswith("!"):
            v = self.eval(node.named_children[0] if node.named_children else None, path, depth + 1)
            return v if v is None or v == NA else not v
        if t == "binary_expression":
            op = text(node.child_by_field_name("operator"))
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if op in ("&&", "||"):
                a, b = self.eval(left, path, depth + 1), self.eval(right, path, depth + 1)
                return _combine(op, a, b)
            if op in ("===", "==", "!==", "!="):
                lit, other = (string_value(right), left) if string_value(right) is not None else \
                    (string_value(left), right)
                if lit is None or other is None or not self._pathish(other, depth):
                    return NA if not self._pathish(left, depth) and not self._pathish(right, depth) else None
                if not lit.startswith("/"):
                    return None
                eq = concrete(path).rstrip("/") == lit.rstrip("/") or (lit == "/" and path == "/")
                return eq if op in ("===", "==") else not eq
            return NA if not _PATHISH.search(text(node)) else None
        if t == "call_expression":
            return self._call(node, path, depth)
        if t == "identifier":
            local = find_local(node, text(node))
            if local is None:
                local = self.mod.decls.get(text(node))
            if local is not None and local.type != "__param__":
                if local.type == "variable_declarator":
                    local = local.child_by_field_name("value")
                return self.eval(local, path, depth + 1)
            return None if _PATHISH.search(text(node)) or re.search(r"public|protected|private|auth|admin",
                                                                       text(node), re.I) else NA
        return None if _PATHISH.search(text(node)) else NA

    def _pathish(self, node: Node | None, depth: int) -> bool:
        node = unwrap(node)
        if node is None:
            return False
        if _PATHISH.search(text(node)):
            return True
        if node.type == "identifier" and depth < MAX_EVAL_DEPTH:
            local = find_local(node, text(node))
            if local is not None and local.type != "__param__":
                return bool(_PATHISH.search(text(local)))
        return False

    def _strings(self, node: Node | None, depth: int) -> list[str] | None:
        node = unwrap(node)
        if node is None or depth > MAX_EVAL_DEPTH:
            return None
        if node.type == "array":
            vals = [string_value(c) for c in node.named_children if c.type != "comment"]
            return [v for v in vals if v is not None] if all(v is not None for v in vals) else None
        if node.type == "identifier":
            local = find_local(node, text(node)) or self.mod.decls.get(text(node))
            if local is not None and local.type == "variable_declarator":
                local = local.child_by_field_name("value")
            if local is not None and local.type != "__param__":
                return self._strings(local, depth + 1)
            sym = self.index.resolve_name(self.mod, text(node))
            if sym is not None and sym.node is not None and sym.node.type != "__param__":
                return self._strings(sym.node, depth + 1)
        if node.type == "call_expression" and text(node.child_by_field_name("function")).endswith("Object.keys"):
            return None
        return None

    def _call(self, node: Node, path: str, depth: int) -> Tri | str:
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        arg_nodes = [a for a in args.named_children if a.type != "comment"] if args is not None else []
        req = concrete(path)
        if fn is not None and fn.type == "member_expression":
            obj, prop = fn.child_by_field_name("object"), text(fn.child_by_field_name("property"))
            first = arg_nodes[0] if arg_nodes else None
            lit = string_value(first)
            if prop in ("startsWith", "endsWith", "includes") and lit is not None and self._pathish(obj, depth):
                return {"startsWith": req.startswith(lit), "endsWith": req.endswith(lit),
                        "includes": lit in req}[prop]
            if prop in ("includes", "has") and first is not None and self._pathish(first, depth):
                vals = self._strings(obj, depth + 1)
                return None if vals is None else req in vals or req.rstrip("/") in vals
            if prop in ("some", "find", "every") and first is not None and first.type in FUNCS:
                vals = self._strings(obj, depth + 1)
                body = text(first)
                if vals is None or not _PATHISH.search(body):
                    return None if _PATHISH.search(body) else NA
                if re.search(r"\.startsWith\s*\(", body):
                    hits = [req.startswith(v) for v in vals]
                elif re.search(r"===|==", body):
                    hits = [req == v for v in vals]
                elif re.search(r"\.includes\s*\(", body):
                    hits = [v in req for v in vals]
                else:
                    return None
                return all(hits) if prop == "every" else any(hits)
            if prop == "test" or prop == "match":
                return None if any(self._pathish(a, depth) for a in [obj, *arg_nodes]) else NA
        # Clerk: `isProtectedRoute(req)` where `const isProtectedRoute = createRouteMatcher([...])`
        if fn is not None and fn.type == "identifier":
            target = find_local(fn, text(fn)) or self.mod.decls.get(text(fn))
            if target is not None and target.type == "variable_declarator":
                target = target.child_by_field_name("value")
            target = unwrap(target)
            if target is not None and target.type == "call_expression" and \
                    text(target.child_by_field_name("function")).endswith("createRouteMatcher"):
                a = target.child_by_field_name("arguments")
                pats = self._strings(a.named_children[0] if a is not None and a.named_children else None, depth)
                if pats is None:
                    return None
                results = [Matcher(p, compile_matcher(p)).test(path) for p in pats]
                if any(r is True for r in results):
                    return True
                return None if any(r is None for r in results) else False
        # `const token = await getToken({ req })`: reading the caller's identity is not a test of the path
        if fn is not None and _IDENTITY_CALL.search(text(fn).rsplit(".", 1)[-1]):
            return NA
        return None if _PATHISH.search(text(node)) or "req" in text(args) else NA


_IDENTITY_CALL = re.compile(r"^(?:getToken|getServerSession|getSession|getUser|getClaims|currentUser|auth|"
                            r"jwtVerify|verify|decode|decrypt|unseal\w*|getIronSession|cookies|headers)$")


def _combine(op: str, a: Tri | str, b: Tri | str) -> Tri | str:
    if a == NA and b == NA:
        return NA
    if op == "&&":
        if a is False or b is False:
            return False
        if a == NA:
            return b
        if b == NA:
            return a
        return None if a is None or b is None else True
    if a is True or b is True:
        return True
    if a == NA or b == NA:
        return None                     # `isPublic || !token`: can't split identity from path
    return None if a is None or b is None else False


# ------------------------------------------------------------------------------------------------ middleware
@dataclass
class Middleware:
    path: str
    location: Location
    name: str                               # "proxy.ts", "middleware.ts"
    guard: GuardInfo | None                 # None: it never refuses (refresh-only, logging ...)
    matchers: list[Matcher] | None          # None = no config.matcher: runs on every path
    matcher_unknown: bool = False           # config.matcher exists but isn't literal
    gates: list[Gate] = field(default_factory=list)
    passes: list[Gate] = field(default_factory=list)
    evaluator: PathEval | None = None
    guest: bool = False
    package_refuses: bool = False           # next-auth withAuth / Clerk authMiddleware refuse on their own
    excluded: list[str] = field(default_factory=list)       # authMiddleware({ publicRoutes })

    @property
    def conditional(self) -> bool:
        return bool(self.matchers) and any(m.conditional for m in self.matchers or [])

    def matcher_test(self, path: str) -> Tri:
        if self.matcher_unknown:
            return None
        if self.matchers is None:
            return True
        results = [m.test(path) for m in self.matchers]
        if any(r is True for r in results):
            return True
        return None if any(r is None for r in results) else False

    def coverage(self, path: str) -> tuple[Coverage, str]:
        """Does this middleware refuse an unauthenticated request to `path`? (answer, why)"""
        if self.guard is None:
            return "no", "middleware never refuses"
        m = self.matcher_test(path)
        if m is False:
            return "no", "matcher doesn't include this path"
        if m is None:
            return "unknown", "can't tell whether the matcher includes this path"
        if self.excluded:
            ex = [Matcher(p, compile_matcher(p)).test(path) for p in self.excluded]
            if any(r is True for r in ex):
                return "no", "listed as a public route"
            if any(r is None for r in ex):
                return "unknown", "can't tell whether a public-route pattern includes this path"
        if self.package_refuses and not self.gates:
            return "yes", "auth package middleware"
        ev = self.evaluator
        if ev is None:
            return "unknown", "middleware logic not read"
        verdict: Coverage = "no"
        for g in sorted(self.gates, key=lambda g: g.node.start_byte):
            applies = _applies(ev, g, path)
            if applies is False:
                continue
            blocked = _passed_before(ev, self.passes, g, path)
            if blocked is True:
                return "no", "the middleware lets this path through before checking"
            if applies is None or blocked is None:
                verdict = "unknown"
                continue
            return "yes", "middleware refuses without a login"
        if self.package_refuses:
            return "yes", "auth package middleware"
        return verdict, ("can't tell which paths the middleware's check applies to" if verdict == "unknown"
                         else "the middleware's check doesn't apply to this path")


def _applies(ev: PathEval, g: Gate, path: str) -> Tri:
    out: Tri = True
    for cond, pol in g.conds:
        v = ev.eval(cond, path)
        if v == NA:
            continue
        v2 = v if pol or v is None else not v
        if v2 is False:
            return False
        if v2 is None:
            out = None
    return out


def _passed_before(ev: PathEval, passes: list[Gate], gate: Gate, path: str) -> Tri:
    """Is there an early `return NextResponse.next()` (or similar) for this path before the gate?
    Only exits whose every condition is about the path count: `if (token) return next()` is the accept branch."""
    result: Tri = False
    for p in passes:
        if p.node.start_byte >= gate.node.start_byte or not p.conds:
            continue
        vals: list[Tri] = []
        for cond, pol in p.conds:
            v = ev.eval(cond, path)
            if v == NA or isinstance(v, str):
                vals = []
                break
            vals.append(v if pol or v is None else not v)
        if not vals:
            continue
        if all(v is True for v in vals):
            return True
        if not any(v is False for v in vals):
            result = None
    return result


class MiddlewareReader:
    def __init__(self, index: JsIndex, guards: NextGuards) -> None:
        self.index = index
        self.guards = guards

    def read(self, path: str) -> Middleware | None:
        mod = self.index.module(path)
        if mod is None:
            return None
        base = path.rsplit("/", 1)[-1]
        loc = Location(path=path, line=1)
        value = None
        for name in ("default", *NAMES):
            sym = self.index.export(mod, name) if name != "default" or mod.default is not None else None
            if sym is not None and sym.node is not None and sym.node.type != "__param__":
                value = sym
                break
        matchers, unknown = self._config(mod)
        mw = Middleware(path, loc, base, None, matchers, matcher_unknown=unknown)
        if value is None:
            return mw
        vmod, node = value.module, unwrap(value.node)
        if node is None:
            return mw
        mw.location = Location(path=vmod.path, line=node.start_point.row + 1)
        fns: list[tuple[JsModule, Node, bool]] = []          # (module, request function, false_rejects)
        self._functions(vmod, node, fns, mw, 0)
        combined = FnAuth()
        for fmod, fn, false_rejects in fns:
            fa = self.guards.analyse(fmod, fn, false_rejects=false_rejects)
            combined.gates += fa.gates
            combined.passes += fa.passes
            combined.texts += fa.texts
            combined.helpers += fa.helpers
            mw.evaluator = PathEval(self.index, fmod)
        mw.gates, mw.passes = combined.gates, combined.passes
        if combined.texts:
            info, _ = self.guards.verdict(vmod, node, combined, where=[mw.location], strong=True)
        else:
            info = None
        if mw.package_refuses and info is None:
            info = GuardInfo("login", "auth package middleware refuses requests without a session", "high",
                             [mw.location], True)
        if info is not None and info.kind in ("login", "role"):
            mw.guest = any(re.search(r"guest|anonymous", text(g.node), re.I) for g in mw.gates)
            if mw.guest:
                info = GuardInfo(info.kind, info.proof + " — guest allowed: a missing login becomes an anonymous "
                                 "guest login", "medium", info.chain, info.verifies_token)
            mw.guard = info
        elif info is not None and info.kind == "unknown":
            mw.guard = None
        return mw

    def _config(self, mod: JsModule) -> tuple[list[Matcher] | None, bool]:
        cfg = mod.exports.get("config")
        cfg = unwrap(cfg.child_by_field_name("value") if cfg is not None and cfg.type == "variable_declarator"
                     else cfg)
        if cfg is None:
            return None, False
        if cfg.type != "object":
            return None, True
        props = _props(cfg)
        if "matcher" not in props:
            return None, False
        entries = _matcher_entries(props["matcher"])
        return entries, entries is None

    def _functions(self, mod: JsModule, node: Node, out: list[tuple[JsModule, Node, bool]], mw: Middleware,
                   depth: int) -> None:
        """The request functions behind a middleware export: a function, `withAuth(fn, opts)`,
        `clerkMiddleware(fn)`, `auth(fn)`, or Auth.js's `auth` itself (its `authorized` callback decides)."""
        node = unwrap(node)  # type: ignore[assignment]
        if node is None or depth > 4:
            return
        if node.type in FUNCS:
            delegate = self._delegate(mod, node)
            if delegate is not None and depth < 4:
                # `middleware(req) { return await updateSession(req) }` (the Supabase template): the helper IS the
                # middleware, and its path conditions (`!user && pathname.startsWith("/dashboard")`) must be kept
                self._functions(delegate[0], delegate[1], out, mw, depth + 1)
                return
            out.append((mod, node, False))
            return
        if node.type in ("identifier", "member_expression"):
            sym = self.index.resolve_expr(mod, node)
            if sym is not None and sym.node is not None and sym.node.type != "__param__":
                self._functions(sym.module, sym.node, out, mw, depth + 1)
            return
        if node.type != "call_expression":
            return
        callee = text(node.child_by_field_name("function"))
        short = callee.rsplit(".", 1)[-1]
        args = node.child_by_field_name("arguments")
        arg_nodes = [a for a in args.named_children if a.type != "comment"] if args is not None else []
        if short == "NextAuth" or short.endswith("NextAuth"):
            cb = _find_authorized(self.index, mod, arg_nodes[0] if arg_nodes else None)
            if cb is not None:
                out.append((cb[0], cb[1], True))
            return
        if short == "withAuth" and self._imported_from(mod, callee, "next-auth"):
            opts = next((a for a in arg_nodes if unwrap(a) is not None and unwrap(a).type == "object"), None)  # type: ignore[union-attr]
            cb = _find_authorized(self.index, mod, opts) if opts is not None else None
            if cb is None:
                mw.package_refuses = True        # default: redirect to sign-in without a token
            else:
                out.append((cb[0], cb[1], True))
        if short == "authMiddleware":            # older Clerk: everything protected except publicRoutes
            opts = unwrap(arg_nodes[0]) if arg_nodes else None
            mw.package_refuses = True
            if opts is not None and opts.type == "object":
                pub = _props(opts).get("publicRoutes")
                vals = PathEval(self.index, mod)._strings(pub, 0) if pub is not None else []
                mw.excluded = vals or []
            return
        for a in arg_nodes:
            ua = unwrap(a)
            if ua is not None and ua.type in FUNCS:
                out.append((mod, ua, False))
            elif ua is not None and ua.type == "identifier":
                sym = self.index.resolve_expr(mod, ua)
                if sym is not None and sym.node is not None and unwrap(sym.node) is not None and \
                        unwrap(sym.node).type in FUNCS:  # type: ignore[union-attr]
                    out.append((sym.module, unwrap(sym.node), False))  # type: ignore[arg-type]
        # `export default auth((req) => ...)` where auth = NextAuth(config): the callback decides, plus `authorized`
        sym = self.index.resolve_expr(mod, node.child_by_field_name("function"))
        if sym is not None and sym.node is not None and unwrap(sym.node) is not None:
            target = unwrap(sym.node)
            if target is not None and target.type == "call_expression":
                t_short = text(target.child_by_field_name("function")).rsplit(".", 1)[-1]
                if t_short.endswith("NextAuth"):
                    self._functions(sym.module, target, out, mw, depth + 1)

    def _delegate(self, mod: JsModule, fn: Node) -> tuple[JsModule, Node] | None:
        """A middleware whose whole body is `return [await] helper(request)`: the helper, if it's our own code."""
        body = fn.child_by_field_name("body")
        if body is None:
            return None
        stmts = [s for s in body.named_children if s.type != "comment"] if body.type == "statement_block" else []
        if body.type == "statement_block":
            if len(stmts) != 1 or stmts[0].type != "return_statement" or not stmts[0].named_children:
                return None
            call = unwrap(stmts[0].named_children[0])
        else:
            call = unwrap(body)
        if call is None or call.type != "call_expression":
            return None
        callee = call.child_by_field_name("function")
        if callee is None or callee.type not in ("identifier", "member_expression"):
            return None
        sym = self.index.resolve_expr(mod, callee)
        target = unwrap(sym.node) if sym is not None and sym.node is not None and sym.node.type != "__param__" \
            else None
        if sym is None or target is None or target.type not in FUNCS:
            return None
        return sym.module, target

    def _imported_from(self, mod: JsModule, callee: str, package: str) -> bool:
        imp = mod.imports.get(callee.split(".", 1)[0])
        return imp is not None and imp[0].startswith(package)


def _find_authorized(index: JsIndex, mod: JsModule, node: Node | None, depth: int = 0) -> tuple[JsModule, Node] | None:
    """`callbacks: { authorized({ auth, request }) { ... } }` anywhere in an Auth.js config object."""
    node = unwrap(node)
    if node is None or depth > 4:
        return None
    if node.type == "identifier":
        sym = index.resolve_expr(mod, node)
        if sym is None or sym.node is None or sym.node.type == "__param__":
            return None
        return _find_authorized(index, sym.module, sym.node, depth + 1)
    if node.type == "variable_declarator":
        return _find_authorized(index, mod, node.child_by_field_name("value"), depth + 1)
    if node.type != "object":
        return None
    for p in node.named_children:
        if p.type == "spread_element" and p.named_children:
            found = _find_authorized(index, mod, p.named_children[0], depth + 1)
            if found:
                return found
        key = p.child_by_field_name("key") if p.type == "pair" else p.child_by_field_name("name")
        name = text(key).strip("'\"") if key is not None else ""
        if name == "authorized":
            fn = p if p.type == "method_definition" else unwrap(p.child_by_field_name("value"))
            return (mod, fn) if fn is not None and fn.type in FUNCS else None
        if name == "callbacks" and p.type == "pair":
            found = _find_authorized(index, mod, p.child_by_field_name("value"), depth + 1)
            if found:
                return found
    return None


Covers = Callable[[str], tuple[Coverage, str]]
