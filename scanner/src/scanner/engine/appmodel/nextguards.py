"""Is a Next.js handler / wrapper / Server Action / middleware protected? Judged from what its code does.

Next.js code rarely says "401" the way Express does. Real apps (fact 8 of the design doc) refuse with
`return new Response(null, {status: 403})`, `new ChatbotError("unauthorized:chat").toResponse()`, a silent
`return []`, `redirect("/login")`, `notFound()`, `auth.protect()`, or a helper that throws. So instead of searching for
status codes, this module finds every **gate**: a place where the function stops before doing its work (return /
throw / redirect / notFound / unauthorized / forbidden / protect / a helper that does one of those), and reads the
conditions around it:

  if (!session?.user?.id) return [];                -> login gate (the caller's identity is missing)
  if (payload.role !== "ADMIN") return redirect(..)  -> role gate
  if (chat.userId !== session.user.id) return 403    -> ownership gate (per-record access)

A function is protected when it reads the caller's identity (auth(), getServerSession, getToken, cookies().get('token'),
Supabase getUser ...) AND has a gate. Local helper functions it calls are read too (depth-limited), because that's
where real apps keep the check (`getAuthenticatedUser(request)` -> `decodeWeakJWT` -> HMAC compare).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache

from scanner.engine.appmodel.js_index import JsIndex, JsModule, Node, text, unwrap
from scanner.engine.appmodel.pyguards import GuardInfo
from scanner.engine.appmodel.vocab import (
    JS_CREDS,
    JS_DECODE_ONLY,
    JS_ESTABLISHES,
    JS_SESSION_CHECK,
    JS_VERIFY,
    SIGNATURE_EVIDENCE,
)
from scanner.shared.findings import Confidence, Location

MAX_HELPER_DEPTH = 4
MAX_TEXT = 60_000
FUNCS = frozenset({"function_declaration", "function_expression", "arrow_function", "function",
                   "generator_function_declaration", "method_definition"})

# Reading the caller's identity.
IDENTITY = re.compile(
    r"\bauth\s*\(\s*\)|\bgetServerSession\s*\(|\bgetToken\s*\(|\bcurrentUser\s*\(|\bauth\s*(?:\(\s*\))?\s*\.\s*protect\b|"
    r"\.\s*auth\s*\.\s*(?:getUser|getClaims|getSession)\s*\(|\bgetSession\s*\(|\bgetIronSession\s*\(|"
    r"\bauth\s*\.\s*api\s*\.\s*getSession\s*\(|\bvalidateRequest\s*\(|\bgetAuth\s*\(|\bgetUser\s*\(|"
    r"cookies\s*(?:\(\s*\))?\s*\.\s*get\s*\(\s*['\"`][\w.-]*(?:token|session|auth|jwt|sid)[\w.-]*['\"`]|"
    r"headers\s*(?:\(\s*\))?\s*\.\s*get\s*\(\s*['\"`]authorization['\"`]|\breq(?:uest)?\s*\.\s*auth\b|"
    r"\bwithAuth\b|\bverifySession\s*\(|\brequireUser\s*\(|\bgetCurrentUser\s*\(",
    re.IGNORECASE)
VERIFIED = re.compile(
    r"\bauth\s*\(\s*\)|\bgetServerSession\s*\(|\bgetToken\s*\(|\bcurrentUser\s*\(|\.\s*protect\s*\(|"
    r"\.\s*auth\s*\.\s*(?:getUser|getClaims)\s*\(|\bgetIronSession\s*\(|\bauth\s*\.\s*api\s*\.\s*getSession\s*\(|"
    r"\bcreateHmac\s*\(|\bjwtVerify\s*\(|\bverifyIdToken\s*\(|\btimingSafeEqual\s*\(|\bverifyToken\s*\(|"
    r"\bjwt\s*\.\s*verify\s*\(|\bvalidateRequest\s*\(|\bverifySession\s*\(",
    re.IGNORECASE)
# Reads a token's contents without checking its signature (anyone can write their own token).
UNVERIFIED = re.compile(
    r"\.\s*auth\s*\.\s*getSession\s*\(|\batob\s*\(|Buffer\s*\.\s*from\s*\([^)]*['\"]base64(?:url)?['\"]\s*\)",
    re.IGNORECASE)
# Package helpers that refuse on their own (no `if` needed in our code).
SELF_ENFORCING = re.compile(r"\.\s*protect\s*\(|\bredirectToSignIn\s*\(|\brequireAuth\s*\(|\bensureAuth\w*\s*\(",
                            re.IGNORECASE)
EXIT_CALLS = frozenset({"redirect", "permanentRedirect", "notFound", "unauthorized", "forbidden",
                        "redirectToSignIn", "redirectToLogin"})

_IDENT_WORD = (r"(?:session|user|userId|user_id|token|claims|payload|auth|authUser|currentUser|isAuth\w*|"
               r"isLoggedIn|loggedIn|isSignedIn|signedIn|viewer|jwt|decoded|me|account|principal|caller)")
# `!session`, `!session?.user?.id`, `!(await auth())`, `session == null`
NEG_IDENT = re.compile(r"!\s*\(*\s*(?:await\s+)?[\w$.?()\[\]]*?\b" + _IDENT_WORD + r"\b"
                       r"|\b" + _IDENT_WORD + r"\b[\w$.?\[\]]*\s*===?\s*(?:null|undefined)\b", re.IGNORECASE)
POS_IDENT = re.compile(r"^\s*\(*\s*(?:await\s+)?[\w$.?()\[\]]*?\b" + _IDENT_WORD + r"\b[\w$.?\[\]]*\s*\)*\s*$",
                       re.IGNORECASE)
ROLE_COND = re.compile(r"\b(?:role|roles|isAdmin|is_admin|admin|permissions?|scopes?|isStaff|isSuperuser|"
                       r"plan|tier|privilege)\b", re.IGNORECASE)
OWNERSHIP_COND = re.compile(r"\b\w*(?:user|owner|author|creator|created_?by|customer|member|seller|buyer)_?[iI]d\b"
                            r"[^&|]{0,80}!==?|"
                            r"!==?\s*[\w$.?\[\]]*\b(?:session|user|currentUser|me)\b[\w$.?\[\]]*\.id\b|"
                            # reversed: `session.user.id !== chat.userId` (vercel/chatbot)
                            r"\b(?:session|user|currentUser|me)\b[\w$.?\[\]]*\.id\s*!==?\s*[\w$.?\[\]]*"
                            r"(?:user|owner|author|creator|customer|member|seller|buyer)_?[iI]d\b",
                            re.IGNORECASE)

# Supabase: protection can live in the database instead of the code (design doc fact 9).
SUPA_ADMIN = re.compile(r"SERVICE_ROLE|service_?role|serviceRole|supabaseAdmin|createAdminClient|"
                        r"auth\s*\.\s*admin\s*\.", re.IGNORECASE)
SUPA_USER_CLIENT = re.compile(r"createServerClient|createRouteHandlerClient|createServerActionClient|"
                              r"createServerComponentClient|createMiddlewareClient")
SUPA_SELF_CALL = re.compile(r"\.\s*auth\s*\.\s*(?:updateUser|reauthenticate|mfa\s*\.|unlinkIdentity|"
                            r"linkIdentity)\s*\(")
SUPA_TABLE = re.compile(r"\.\s*from\s*\(\s*['\"`][\w.-]+['\"`]\s*\)|\.\s*rpc\s*\(\s*['\"`]")
ESTABLISHES = re.compile(r"\bsignIn\s*\(|\bsignUp\s*\(|\.\s*auth\s*\.\s*sign(?:In|Up)\w*\s*\(|"
                         r"\bsetAuthCookie\s*\(|\bcreate\w*(?:JWT|Token|Session)\s*\(|\bcookies\s*\(\s*\)\s*\.\s*set\s*\(",
                         re.IGNORECASE)
# Helpers worth reading: anything touching identity, tokens, signatures or refusals (OopsSec's HMAC compare sits
# three calls deep: withAuth -> getAuthenticatedUser -> decodeWeakJWT -> signHS256).
_HELPER_WORTH = re.compile(IDENTITY.pattern + r"|supabase|jwt|token|session|unauthori[sz]ed|forbidden|"
                           r"\bredirect\s*\(|\bthrow\b|cookies|hmac|signature|\bverify|timingSafeEqual|"
                           r"crypto\.subtle|\bsign\w*\s*\(", re.IGNORECASE)


# Speed: these patterns are long case-insensitive alternations (~1 MB/s in Python's re). Each alternative contains
# at least one of the listed words, so a plain substring test (C speed) rules most texts out first.
# KEEP IN SYNC when an alternative is added (tests/test_appmodel_nextjs.py::test_prefilters_cover_every_alternative).
_PREFILTER: dict[str, tuple[str, ...]] = {
    IDENTITY.pattern: ("auth", "session", "token", "currentuser", "validaterequest", "getuser", "cookies",
                       "requireuser"),
    VERIFIED.pattern: ("auth", "session", "token", "currentuser", "protect", "hmac", "verify", "timingsafeequal",
                       "validaterequest"),
    SIGNATURE_EVIDENCE.pattern: ("event", "signature", "verify", "digest", "timingsafeequal", "webhook", "svix"),
}


@dataclass
class Gate:
    kind: str                                   # "login" | "role" | "ownership"
    node: Node
    conds: list[tuple[Node, bool]]              # enclosing if-conditions, True = inside the `then` branch
    how: str                                    # "returns early" / "redirect()" / "auth.protect()" / "helper x()"


@dataclass
class FnAuth:
    """Everything found about one function (plus the helpers it calls)."""

    gates: list[Gate] = field(default_factory=list)
    passes: list[Gate] = field(default_factory=list)   # early returns that are NOT refusals (middleware exclusions)
    texts: list[str] = field(default_factory=list)     # own text + relevant helper texts
    helpers: list[Location] = field(default_factory=list)

    @property
    def all_text(self) -> str:
        return "\n".join(self.texts)[:MAX_TEXT * 2]


def lead_chars(pattern: str) -> str | None:
    """The characters every top-level alternative of `pattern` must start with (after an optional `\\b`), or None
    if any alternative starts with something we can't read simply (a group, a class, an optional char ...)."""
    alts, depth, cur, i, in_class = [], 0, "", 0, False
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            cur += pattern[i:i + 2]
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
        elif c == "|" and depth == 0:
            alts.append(cur)
            cur = ""
            i += 1
            continue
        cur += c
        i += 1
    alts.append(cur)
    lead: set[str] = set()
    for alt in alts:
        a = alt.removeprefix("\\b")
        if len(a) >= 2 and a[0] == "\\" and a[1] == ".":
            first, rest = ".", a[2:]
        elif a[:1].isalpha():
            first, rest = a[0], a[1:]
        else:
            return None
        if rest[:1] in ("?", "*", "{"):
            return None
        lead.add(first.lower())
        lead.add(first.upper())
    return "".join(sorted(re.escape(c) for c in lead))


@lru_cache(maxsize=256)
def _accelerated(pattern: re.Pattern[str]) -> re.Pattern[str]:
    """Same matches, ~5x faster: a leading `(?=[...])` lets Python's re skip positions that can't start a match
    (long `\\b`-prefixed alternations otherwise try every alternative at every character)."""
    lead = lead_chars(pattern.pattern)
    return re.compile(f"(?=[{lead}])(?:{pattern.pattern})", pattern.flags) if lead else pattern


@lru_cache(maxsize=32768)
def _hit_one(pattern: re.Pattern[str], piece: str) -> bool:
    keys = _PREFILTER.get(pattern.pattern)
    if keys is not None:
        low = piece.lower()
        if not any(k in low for k in keys):
            return False          # every alternative of the pattern contains one of these words
    return _accelerated(pattern).search(piece) is not None


def hit(pattern: re.Pattern[str], texts: tuple[str, ...]) -> bool:
    """`pattern` found in any of the texts. The same helper text is part of many routes' evidence (every route
    wrapped by withAuth carries withAuth's text), so results are cached per text, not per route."""
    return any(_hit_one(pattern, t) for t in texts)


def _loc(mod: JsModule, node: Node) -> Location:
    return Location(path=mod.path, line=node.start_point.row + 1)


def body_of(fn: Node) -> Node | None:
    return fn.child_by_field_name("body")


def returned_function(fn: Node) -> Node | None:
    """`function withAuth(h) { return async (req) => {...} }` / `(h) => async (req) => {...}`: the request function."""
    body = body_of(fn)
    if body is None:
        return None
    if body.type in FUNCS:
        return body
    if body.type == "statement_block":
        for st in body.named_children:
            if st.type == "return_statement" and st.named_children:
                val = unwrap(st.named_children[0])
                if val is not None and val.type in FUNCS:
                    return val
    return None


def returned_call(fn: Node) -> Node | None:
    """`withAdminAuth(h) { return withAuth(async (...) => {...}) }`: a wrapper built on another wrapper."""
    body = body_of(fn)
    if body is None:
        return None
    candidates = [body] if body.type == "call_expression" else []
    if body.type == "statement_block":
        candidates = [c for st in body.named_children if st.type == "return_statement" and st.named_children
                      if (c := unwrap(st.named_children[0])) is not None]
    for c in candidates:
        if c is not None and c.type == "call_expression":
            return c
    return None


def _enclosing_conds(node: Node, stop: Node) -> list[tuple[Node, bool]]:
    out: list[tuple[Node, bool]] = []
    child, cur = node, node.parent
    while cur is not None and cur != stop:
        if cur.type == "if_statement":
            cond = cur.child_by_field_name("condition")
            cons = cur.child_by_field_name("consequence")
            if cond is not None:
                inside_then = cons is not None and \
                    cons.start_byte <= child.start_byte and child.end_byte <= cons.end_byte
                if inside_then:
                    out.append((cond, True))
                elif not (cond.start_byte <= child.start_byte and child.end_byte <= cond.end_byte):
                    out.append((cond, False))
        elif cur.type == "ternary_expression":
            cond = cur.child_by_field_name("condition")
            cons = cur.child_by_field_name("consequence")
            if cond is not None and cons is not None and not (cond.start_byte <= child.start_byte < cond.end_byte):
                out.append((cond, cons.start_byte <= child.start_byte and child.end_byte <= cons.end_byte))
        if cur.type in FUNCS:
            break
        child, cur = cur, cur.parent
    return out


def effective(cond: Node, polarity: bool) -> str:
    t = " ".join(text(cond).split())
    return t if polarity else f"!({t})"


def _callee_name(call: Node) -> str:
    fn = call.child_by_field_name("function")
    return text(fn).replace(" ", "").replace("\n", "") if fn is not None else ""


class NextGuards:
    def __init__(self, index: JsIndex) -> None:
        self.index = index
        self._helper_cache: dict[tuple[str, int], tuple[str, FnAuth] | None] = {}

    # ------------------------------------------------------------------------------------------- analysis
    def analyse(self, mod: JsModule, fn: Node, *, allow_return: bool = True, false_rejects: bool = False,
                depth: int = 0, seen: frozenset[int] = frozenset()) -> FnAuth:
        """Gates of `fn` (a request function). allow_return=False for helpers: their `return null` doesn't stop the
        caller, only throw/redirect/notFound/protect do.
        false_rejects: `return false` refuses (Auth.js `authorized`)."""
        out = FnAuth(texts=[text(fn)[:MAX_TEXT]])
        stack = [c for c in fn.named_children if c.type not in ("formal_parameters", "identifier")] \
            if fn.type in FUNCS else [fn]
        while stack:
            n = stack.pop()
            if n.type in FUNCS and n != fn:
                continue                                  # callbacks (.map(x => ...)) don't stop the request
            if n.type == "return_statement" and allow_return:
                val = unwrap(n.named_children[0]) if n.named_children else None
                vt = text(val).strip() if val is not None else ""
                self._exit(out, mod, n, fn, "returns early", refusal=vt != "true" and not _is_pass(vt)
                           and (not false_rejects or vt == "false"))
            elif n.type == "throw_statement":
                self._exit(out, mod, n, fn, "throws", refusal=True)
            elif n.type == "call_expression":
                name = _callee_name(n)
                short = name.rsplit(".", 1)[-1].split("(", 1)[0]
                if short in EXIT_CALLS:
                    self._exit(out, mod, n, fn, f"{short}()", refusal=True)
                elif SELF_ENFORCING.search(name + "("):
                    out.gates.append(Gate(_protect_kind(n), n, _enclosing_conds(n, fn), f"{name}()"))
                elif re.search(r"\.\s*status\s*$", name) or short == "sendStatus":
                    args = n.child_by_field_name("arguments")
                    if args is not None and re.match(r"\(\s*40[13]\b", text(args)):
                        self._exit(out, mod, n, fn, "res.status(401/403)", refusal=True)
                if depth < MAX_HELPER_DEPTH:
                    self._helper(out, mod, n, fn, depth, seen)
            stack.extend(n.named_children)
        return out

    def _exit(self, out: FnAuth, mod: JsModule, node: Node, fn: Node, how: str, *, refusal: bool) -> None:
        conds = _enclosing_conds(node, fn)
        kind = _gate_kind(conds, node)
        if kind is None and refusal:
            kind = self._helper_cond(mod, conds)
        if kind is not None and refusal:
            out.gates.append(Gate(kind, node, conds, how))
        elif conds:
            out.passes.append(Gate("pass", node, conds, how))

    def _helper_cond(self, mod: JsModule, conds: list[tuple[Node, bool]]) -> str | None:
        """`if (!(await verifyCurrentUserHasAccessToPost(id))) return 403` (taxonomy): the refusal happens when a
        local helper that reads the caller's identity says no. Ownership if the helper compares owners."""
        for cond, pol in conds:
            if not effective(cond, pol).lstrip("(").lstrip().startswith("!"):
                continue
            stack = [cond]
            while stack:
                n = stack.pop()
                if n.type == "call_expression":
                    callee = n.child_by_field_name("function")
                    sym = self.index.resolve_expr(mod, callee) if callee is not None and callee.type in (
                        "identifier", "member_expression") else None
                    ok = sym is not None and sym.node is not None and sym.node.type != "__param__"
                    target = unwrap(sym.node) if ok and sym is not None else None
                    if target is not None and target.type in FUNCS:
                        src = text(target)[:MAX_TEXT]
                        if IDENTITY.search(src):
                            return "ownership" if _OWNER_FIELD.search(src) else "login"
                stack.extend(n.named_children)
        return None

    def _helper(self, out: FnAuth, mod: JsModule, call: Node, fn: Node, depth: int, seen: frozenset[int]) -> None:
        callee = call.child_by_field_name("function")
        if callee is None or callee.type not in ("identifier", "member_expression"):
            return
        sym = self.index.resolve_expr(mod, callee)
        if sym is None or sym.node is None or sym.node.type == "__param__":
            return
        node = unwrap(sym.node)
        if node is None or node.type not in FUNCS or node.id in seen:
            return
        key = (sym.module.path, node.start_byte)
        if key not in self._helper_cache:
            self._helper_cache[key] = None
            src = text(node)[:MAX_TEXT]
            if hit(_HELPER_WORTH, (src,)):
                inner = self.analyse(sym.module, node, allow_return=False, depth=depth + 1, seen=seen | {node.id})
                self._helper_cache[key] = (_callee_name(call), inner)
        cached = self._helper_cache[key]
        if cached is None:
            return
        name, inner = cached
        out.texts.extend(inner.texts)
        out.helpers.append(_loc(sym.module, node))
        if inner.gates and IDENTITY.search(inner.all_text):
            # requireUser() throws/redirects by itself: the call is a gate in the caller, at the caller's position
            kind = "role" if any(g.kind == "role" for g in inner.gates) else "login"
            out.gates.append(Gate(kind, call, _enclosing_conds(call, fn), f"{name}() refuses on its own"))

    # ------------------------------------------------------------------------------------------- verdicts
    def verdict(self, mod: JsModule, fn: Node, fa: FnAuth, *, where: list[Location],
                strong: bool = False) -> tuple[GuardInfo | None, list[str]]:
        """GuardInfo for this function (None = no protection), plus facts (checks_ownership, supabase_*...).
        strong=True for wrappers/middleware (their whole job is the check): higher confidence."""
        src = fa.all_text
        texts = tuple(fa.texts)
        facts: list[str] = []
        identity = bool(hit(IDENTITY, texts) or hit(JS_SESSION_CHECK, texts) or hit(JS_CREDS, texts))
        verified = bool(hit(VERIFIED, texts) or hit(JS_VERIFY, texts))
        unverified = bool(hit(UNVERIFIED, texts) or hit(JS_DECODE_ONLY, texts)) and not verified
        verifies: bool | None = False if unverified else (True if verified else None)
        if hit(SUPA_ADMIN, texts):
            facts.append("supabase_service_role")
        gates = [g for g in fa.gates if g.kind in ("login", "role", "ownership")]
        if any(g.kind == "ownership" for g in gates):
            facts.append("checks_ownership")
        chain = [*where, *fa.helpers[:4]]
        if gates and identity:
            role = any(g.kind == "role" for g in gates)
            how = gates[0].how
            proof = ("checks a role and refuses" if role else "reads the caller's identity and refuses without it") \
                + f" ({how})"
            if unverified:
                proof = "decodes the token WITHOUT verifying its signature; " + proof
            conf: Confidence = "high" if strong and (verified or unverified) else "medium"
            return GuardInfo("role" if role else "login", proof, conf, chain, verifies), facts
        if (not identity and hit(ESTABLISHES, texts)) or (hit(JS_ESTABLISHES, texts) and not identity):
            return None, facts                      # signs a token / sets the session: the login endpoint itself
        if hit(SUPA_SELF_CALL, texts) and (hit(SUPA_USER_CLIENT, texts) or "supabase" in src.lower()) and \
                "supabase_service_role" not in facts:
            facts.append("supabase_user_client")
            return GuardInfo("login", "acts as the signed-in user through Supabase (Supabase enforces it)",
                             "medium", chain, None), facts
        if hit(SUPA_TABLE, texts) and hit(SUPA_USER_CLIENT, texts) and "supabase_service_role" not in facts:
            facts.append("supabase_user_client")
            return GuardInfo("unknown", "relies on database rules (Supabase row-level security), which code can't "
                                        "show", "low", chain, None), facts
        return None, facts


def _is_pass(value: str) -> bool:
    """Returns that let the request through (middleware): NextResponse.next(), undefined."""
    v = value.replace(" ", "")
    return v in ("", "undefined") or v.startswith(("NextResponse.next(", "NextResponse.rewrite("))


def _gate_kind(conds: list[tuple[Node, bool]], node: Node) -> str | None:
    texts = [effective(c, pol) for c, pol in conds]
    if any(OWNERSHIP_COND.search(t) for t in texts):
        return "ownership"
    if any(ROLE_COND.search(t) and ("!" in t or "not" in t.lower()) for t in texts):
        return "role"
    if any(NEG_IDENT.search(t) for t in texts):
        return "login"
    # `if (isLoggedIn) return true; return false;` (Auth.js authorized callback): the refusal follows an
    # identity-affirming early accept in the same block. Only when the final exit looks like a refusal: the guest
    # route's `if (token) return redirect("/"); return signIn("guest")` is the opposite (it logs the caller in).
    if node.type == "return_statement":
        val = text(node.named_children[0]).strip() if node.named_children else ""
        if not _REFUSAL_VALUE.search(val) or _ESTABLISH_VALUE.match(val):
            return None
    prev = node.prev_named_sibling
    while prev is not None:
        if prev.type == "if_statement":
            c = prev.child_by_field_name("condition")
            if c is not None and POS_IDENT.match(text(c).strip()[1:-1] if text(c).startswith("(") else text(c)):
                return "login"
        prev = prev.prev_named_sibling
    return None


_OWNER_FIELD = re.compile(r"(?:author|owner|user|creator)_?[iI]d\s*:", re.IGNORECASE)
_REFUSAL_VALUE = re.compile(r"^false$|\b40[13]\b|unauthori[sz]ed|forbidden|denied|['\"`/](?:login|"
                            r"sign-?in|auth)\b|redirectTo(?:SignIn|Login)|NextResponse\s*\.\s*redirect", re.IGNORECASE)
_ESTABLISH_VALUE = re.compile(r"^(?:await\s+)?(?:signIn|signUp|\w*\.auth\.sign(?:In|Up)\w*)\s*\(", re.IGNORECASE)


def _protect_kind(call: Node) -> str:
    args = call.child_by_field_name("arguments")
    return "role" if args is not None and ROLE_COND.search(text(args)) else "login"
