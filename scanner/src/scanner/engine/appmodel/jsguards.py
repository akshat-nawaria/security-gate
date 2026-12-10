"""Decide what an Express middleware is (login check, role check, API key, deny-all, nothing) from its code.

Evidence, strongest first:
  * a known auth package doing the rejecting for us: express-jwt, passport.authenticate('jwt'), requiresAuth() ...
  * our own code verifying a token (jwt.verify, verifyIdToken, auth.getUser) AND rejecting/throwing
  * our own code reading the session / credentials AND rejecting (401/403, redirect to /login)
  * a role/permission test plus a rejection on top of any of the above -> role
Code that verifies but never rejects (Juice Shop's `updateAuthenticatedUsers`) is NOT a guard: it lets everyone through.
Names are only a low-confidence fallback for code we cannot read (installed packages).
"""

from __future__ import annotations

from scanner.engine.appmodel.js_index import JsIndex, JsModule, JsSym, Node, string_value, text, unwrap
from scanner.engine.appmodel.pyguards import GuardInfo
from scanner.engine.appmodel.vocab import (
    API_KEY_NAME,
    AUTH_NAME,
    DENY_NAME,
    JS_AUTH_CALLS,
    JS_AUTH_PACKAGES,
    JS_CREDS,
    JS_DECODE_ONLY,
    JS_ENFORCES,
    JS_ESTABLISHES,
    JS_REJECT,
    JS_ROLE_CHECK,
    JS_SELF_ENFORCING,
    JS_SESSION_CHECK,
    JS_VERIFY,
    JS_VERIFY_LOCAL,
    ROLE_NAME,
)
from scanner.shared.appmodel import AUTH_STRENGTH
from scanner.shared.findings import Location

MAX_DEPTH = 8
MAX_BODY = 20_000          # classify at most this much text of one middleware (bigger = not a small guard)
_FUNC_TYPES = frozenset({"function_declaration", "function_expression", "arrow_function", "function",
                         "method_definition", "class_declaration", "class"})
NOT_AUTH_PACKAGES = frozenset({
    "helmet", "cors", "csurf", "express-rate-limit", "morgan", "compression", "body-parser", "cookie-parser",
    "express-session", "cookie-session", "serve-index", "serve-static", "multer", "express-validator", "hpp",
    "express-mongo-sanitize", "xss-clean", "connect-flash", "method-override", "express-robots-txt", "nocache",
    "express-ipfilter", "response-time", "swagger-ui-express", "express-security.txt", "errorhandler",
})
_LOGIN_ENDPOINT_STRATEGIES = frozenset({"local", "local-signup", "local-login", "signup", "login"})


def loc(mod: JsModule, node: Node | None) -> Location:
    return Location(path=mod.path, line=(node.start_point.row + 1) if node is not None else 1)


def classify_text(name: str, body: str, where: list[Location], *, in_handler: bool = False) -> GuardInfo | None:
    """What a piece of JS does, judged from its text."""
    body = body[:MAX_BODY]
    self_enforcing = bool(JS_SELF_ENFORCING.search(body))
    verify = bool(JS_VERIFY.search(body) or JS_VERIFY_LOCAL.search(body))
    decode_only = not verify and bool(JS_DECODE_ONLY.search(body))
    rejects = bool(JS_REJECT.search(body))
    enforces = rejects or bool(JS_ENFORCES.search(body)) or self_enforcing
    session = bool(JS_SESSION_CHECK.search(body))
    creds = bool(JS_CREDS.search(body))
    role = bool(JS_ROLE_CHECK.search(body))
    if not in_handler and DENY_NAME.search(name) and (enforces or verify):
        return GuardInfo("deny_all", f"{name} rejects every request", "medium", where)
    if not verify and not self_enforcing and not creds and JS_ESTABLISHES.search(body):
        # Sets the session / signs a token from a submitted form: the login or signup handler itself. Code that
        # first reads the caller's EXISTING token (`req.cookies.token`, Authorization) and refuses without it is
        # still a check, even if it re-issues the token afterwards (Juice Shop's POST /profile).
        return None
    # `next(new Error('Blocked'))` / `throw` after reading the session/credentials refuses the request too
    refuses = rejects or bool(JS_ENFORCES.search(body))
    login = (verify and enforces) or (decode_only and (rejects or creds)) or ((session or creds) and refuses)
    # A role middleware placed after the login one (`requireAuth, requireAdmin`) often never reads the session
    # itself; checking a role and answering 401/403 explicitly is enough evidence on its own.
    role_gate = not in_handler and role and rejects
    if (login and role and refuses) or role_gate:
        proof = "checks a role/permission and rejects"
        return GuardInfo("role", proof, "medium" if in_handler else "high", where,
                         False if decode_only else (True if verify else None))
    if login:
        if decode_only:
            return GuardInfo("login", "decodes the token WITHOUT verifying its signature", "high", where, False)
        if verify:
            return GuardInfo("login", "verifies a token" + (" (auth package)" if self_enforcing else " and rejects"),
                             "medium" if in_handler else "high", where, True)
        return GuardInfo("login", "reads the session/credentials and rejects (401/403 or redirect to login)",
                         "medium", where)
    if not in_handler and API_KEY_NAME.search(body) and rejects:
        return GuardInfo("api_key", "compares an API key and rejects", "medium", where)
    return None


def _strongest(infos: list[GuardInfo | None]) -> GuardInfo | None:
    best: GuardInfo | None = None
    for i in infos:
        if i is not None and (best is None or AUTH_STRENGTH[i.kind] > AUTH_STRENGTH[best.kind]):
            best = i
    return best


class JsGuards:
    def __init__(self, index: JsIndex) -> None:
        self.index = index
        self._cache: dict[tuple[str, int, int], GuardInfo | None] = {}

    def of_middleware(self, mod: JsModule, node: Node | None, depth: int = 0) -> GuardInfo | None:
        node = unwrap(node)
        if node is None or depth > MAX_DEPTH:
            return None
        key = (mod.path, node.start_byte, node.end_byte)
        if key in self._cache:
            return self._cache[key]
        self._cache[key] = None
        info = self._of(mod, node, depth)
        self._cache[key] = info
        return info

    def _of(self, mod: JsModule, node: Node, depth: int) -> GuardInfo | None:
        here = loc(mod, node)
        if node.type == "array":
            return _strongest([self.of_middleware(mod, c, depth + 1) for c in node.named_children])
        if node.type in _FUNC_TYPES:                                  # inline (req, res, next) => {...}
            return classify_text("inline middleware", text(node), [here])
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            fname = text(fn).replace(" ", "")
            short = fname.rsplit(".", 1)[-1]
            if short == "authenticate" and "passport" in fname.lower():
                args = node.child_by_field_name("arguments")
                first = args.named_children[0] if args is not None and args.named_children else None
                strategy = string_value(first) or ""
                if strategy.lower() in _LOGIN_ENDPOINT_STRATEGIES:
                    return None  # passport.authenticate('local') IS the login endpoint, not a guard
                return GuardInfo("login", f"passport.authenticate('{strategy or '?'}')", "high", [here], True)
            sym = self.index.resolve_expr(mod, fn)
            if sym is None or sym.node is None:
                return self._external(mod, fn, fname, here)
            return self._of_sym(sym, short, here, depth)
        if node.type in ("identifier", "member_expression"):
            sym = self.index.resolve_expr(mod, node)
            name = text(node).replace(" ", "")
            if sym is None or sym.node is None or sym.node.type == "__param__":
                return self._external(mod, node, name, here)
            return self._of_sym(sym, name.rsplit(".", 1)[-1], here, depth)
        return None

    def _of_sym(self, sym: JsSym, name: str, here: Location, depth: int) -> GuardInfo | None:
        node = unwrap(sym.node)
        if node is None:
            return None
        defined = loc(sym.module, node)
        if node.type in _FUNC_TYPES:
            info = classify_text(name, text(node), [here, defined])
            if info is None and AUTH_NAME.search(name):
                return GuardInfo("unknown", f"{name} is named like a login check, but no check that rejects "
                                            "requests was found in it", "low", [here, defined])
            return info
        if node.type in ("call_expression", "identifier", "member_expression", "array", "new_expression"):
            inner = self.of_middleware(sym.module, node, depth + 1)   # const auth = expressJwt({...})
            if inner is not None:
                return GuardInfo(inner.kind, inner.proof, inner.confidence, [here, *inner.chain],
                                 inner.verifies_token)
        return None

    def _external(self, mod: JsModule, node: Node | None, name: str, here: Location) -> GuardInfo | None:
        """Code we can't read. The package it comes from is decent evidence; its name alone is weak."""
        base = name.split(".", 1)[0].split("(", 1)[0]
        short = name.rsplit(".", 1)[-1].split("(", 1)[0]
        spec = mod.imports.get(base, ("", ""))[0]
        pkg = "/".join(spec.split("/")[:2]) if spec.startswith("@") else spec.split("/")[0]
        if pkg in NOT_AUTH_PACKAGES:
            return None                                   # helmet.frameguard() is a header, not a guard
        if pkg in JS_AUTH_PACKAGES:
            if DENY_NAME.search(short):
                return GuardInfo("deny_all", f"{name} from {pkg}", "medium", [here])
            return GuardInfo("login", f"{name} from the {pkg} package", "high", [here], True)
        if spec and not spec.startswith(".") and short in JS_AUTH_CALLS:
            return GuardInfo("login", f"{name} from {spec}", "medium", [here])
        if DENY_NAME.search(short):
            return GuardInfo("deny_all", f"named {name}", "low", [here])
        if ROLE_NAME.search(short) and AUTH_NAME.search(short):
            return GuardInfo("role", f"named {name} (code not available)", "low", [here])
        if API_KEY_NAME.search(short):
            return GuardInfo("api_key", f"named {name} (code not available)", "low", [here])
        if AUTH_NAME.search(short):
            return GuardInfo("login", f"named {name} (code not available)", "low", [here])
        return None

    def in_handler(self, mod: JsModule, fn: Node) -> GuardInfo | None:
        """Checks written inside the final route handler. Body evidence only, medium confidence."""
        return classify_text("", text(fn), [loc(mod, fn)], in_handler=True)
