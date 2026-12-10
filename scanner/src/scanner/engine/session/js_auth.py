"""Feature 8, JavaScript / TypeScript: how the app hashes passwords, signs tokens, sets session cookies, logs and
makes random codes. One walk over each module's syntax tree; facts become `AuthIssue`s, rules judge them.

  crypto.createHash("md5").update(password)                 -> weak_password_hash
  const JWT_SECRET = process.env.JWT_SECRET || "secret"     -> jwt_weak_secret (the fallback is the key)
  res.cookie("token", token)                                -> cookie_flags (no httpOnly, no secure)
  const resetToken = Math.random().toString(36).slice(2)    -> weak_random
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from scanner.engine.appmodel.js_index import JsIndex, JsModule, Node, string_value, text, unwrap
from scanner.engine.appmodel.nextguards import FUNCS
from scanner.engine.secrets.context import CLIENTISH_DIRS
from scanner.engine.session import words as W
from scanner.shared.appmodel import AuthIssue
from scanner.shared.findings import Location
from scanner.shared.redact import mask

_WEAK_ALGOS = re.compile(r"^(?:md5|sha1|sha-1|sha256|sha-256|sha512|sha-512|md4|ripemd160)$", re.I)
_CRYPTOJS = re.compile(r"^CryptoJS\.(MD5|SHA1|SHA256|SHA512|SHA3)$")
_JWT_SIGN_VERIFY = re.compile(r"(?:^|\.)(?:sign|verify)$")
_DB_WRITE = re.compile(r"(?:^|\.)(?:create|createUser|insert|insertOne|insertMany|save|update|updateOne|upsert|"
                       r"findOneAndUpdate|findByIdAndUpdate|add|register|put)$")
_LOGGER = re.compile(r"^(?:console\.(?:log|info|warn|error|debug|trace)|(?:this\.)?(?:logger|log|winston|pino|"
                     r"fastify\.log|req\.log|app\.log)\.(?:log|info|warn|error|debug|trace|fatal|verbose|silly|http))$")
_SECURE_RANDOM = re.compile(r"randomBytes|randomUUID|getRandomValues|randomInt|nanoid|uuid|cuid|crypto\.subtle|"
                            r"generateKey|randomString\w*Secure")
_LCG = re.compile(r"Math\.imul|1103515245|16807|2147483647|6364136223846793005|0x5DEECE66D", re.I)
_TIME = re.compile(r"(?i)\bDate\.now\(|new Date\(|getTime\(|timestamp|\btime\b|\bnow\b|toISOString\(")
_HASHISH = re.compile(r"(?i)md5|sha1|sha256|createHash|hash")
# A file is parsed only when it has a shape one of the rules looks for (WorldMonitor: thousands of UI files).
MAX_PARSE = 400_000        # bigger "source" files are bundles, data or generated scripts, not login code
_STRONG_WORDS = ("CryptoJS", "jsonwebtoken", "express-jwt", "HS256", ".cookie(", "cookies()", "cookies.set",
                 "express-session", "cookie-session", "req.session.", "request.session.", "keyGenerator", "bcrypt",
                 "argon2")
_WEAK_HASH_CALL = re.compile(r"createHash\s*\(\s*['\"](?:md5|sha1|sha-1|sha256|sha512)['\"]", re.I)
_LCG_FN = re.compile(r"(?i)(?:generate|make|create|new|random)\w{0,20}(?:token|code|otp|secret|key|password|pin|"
                     r"voucher|coupon)")
_PW_SHAPES = re.compile(r"\.password\s*[!=]==?|[!=]==?\s*[\w.]+\.password\b|(?:console|logger|log)\.\w+\([^)\n]{0,200}"
                        r"pass|(?:console|logger)\.\w+\(\s*req(?:uest)?\.body\s*\)|\bpassword\s*[,}]|\bpassword\s*:\s*[\w.]+\s*[,}\n]")


_TIME_HASH = re.compile(r"(?:md5|MD5|sha1|SHA1|sha256|[hH]ash)\w{0,20}\s*\([^)\n]{0,120}?(?:Date\.now|getTime|"
                        r"timestamp|new Date)")


_LIMITER_IDS = ("rateLimit", "RateLimit", "rate_limit", "RATE_LIMIT", "ratelimit", "Ratelimit", "limiter", "Limiter",
                "lockout", "Lockout", "loginAttempts", "failedAttempts", "login_attempts", "failed_attempts")
_LIMITER_PKGS = ("express-rate-limit", "rate-limiter-flexible", "@upstash/ratelimit", "express-brute",
                 "express-slow-down", "bottleneck", "@nestjs/throttler", "@arcjet/")
_TOKENISH = re.compile(r"(?i)(?:token|secret|otp|reset|nonce|salt|api_?key|session_?id|gift|coupon|voucher|invite|"
                       r"promo|referral|\bpin)\w{0,30}\s{0,3}[=:(]")


def _line_at(src: str, i: int) -> tuple[str, int]:
    a = src.rfind("\n", 0, i) + 1
    b = src.find("\n", i)
    return src[a:b if b >= 0 else len(src)], i - a


def _in_code(line: str, col: int) -> bool:
    """Not inside a string or a // comment on its line (a cheap check, good enough for evidence)."""
    before = line[:col]
    if "//" in before and not re.search(r"https?://", before):
        return False
    return all(before.count(q) % 2 == 0 for q in ("'", '"', "`"))


def _limiter_in_code(src: str) -> bool:
    """Rate-limit evidence: a limiter package imported, or limiter code (not a word in a string)."""
    for pkg in _LIMITER_PKGS:
        i = src.find(pkg)
        if i >= 0:
            line, _ = _line_at(src, i)
            if ("require(" in line or "import" in line or "from" in line) and not line.lstrip().startswith("//"):
                return True
    for w in _LIMITER_IDS:
        start = 0
        for _ in range(20):
            i = src.find(w, start)
            if i < 0:
                break
            start = i + len(w)
            line, col = _line_at(src, i)
            if _in_code(line, col):
                return True
    return False


def _random_near_token(src: str) -> bool:
    """`Math.random()` in a statement that names a token / secret / code (`const resetToken = ... Math.random`)."""
    start = 0
    for _ in range(200):
        i = src.find("Math.random", start)
        if i < 0:
            return False
        start = i + 11
        a = max(src.rfind(";", 0, i), src.rfind("\n", 0, max(0, i - 160)), i - 200)
        if _TOKENISH.search(src, max(a, 0), i):
            return True
    return False


def _worth_parsing(src: str) -> bool:
    """Cheap gates before parsing: case-sensitive substrings (as real code spells them), then one bounded regex for
    the rule they point at. Lower-casing every file cost seconds on big repos (WorldMonitor: 5,800 JS files)."""
    if any(w in src for w in _STRONG_WORDS) or ("jose" in src and re.search(r"['\"]jose['\"]", src)):
        return True
    pw = "assword" in src or "PASSWORD" in src or "passwd" in src
    if "createHash" in src and (pw or "pwd" in src or len(src) < 8_000) and _WEAK_HASH_CALL.search(src):
        return True
    if ("Math.imul" in src or "1103515245" in src) and _LCG_FN.search(src):
        return True
    if "Math.random" in src and _random_near_token(src):
        return True
    if ("md5" in src or "MD5" in src or "sha1" in src or "Hash" in src) and ("oken" in src or "ode" in src) and \
            ("Date.now" in src or "getTime" in src or "imestamp" in src) and _TIME_HASH.search(src):
        return True
    return pw and _PW_SHAPES.search(src) is not None


_CSRF_TEXT = re.compile(r"^(?![ \t]*//)[^\n]*?(?:require\s*\(|from)\s*['\"](?:csurf|csrf-csrf|lusca|tiny-csrf|"
                        r"csrf-sync|@dr\.pogodin/csurf|csrf|@fastify/csrf-protection)['\"]", re.M)
_HASH_ON_SAVE = re.compile(r"setDataValue\(\s*['\"]password['\"]\s*,\s*[\w.]*(?:hash|bcrypt|argon|crypt)|"
                           r"pre\(\s*['\"]save['\"][\s\S]{0,600}?(?:bcrypt|argon|hash)|"
                           r"@BeforeInsert\(\)[\s\S]{0,300}?(?:bcrypt|argon|hash)|"
                           r"beforeCreate[\s\S]{0,300}?(?:bcrypt|argon|hash)", re.I)


@dataclass
class _Mod:
    mod: JsModule
    issues: list[AuthIssue] = field(default_factory=list)
    client: bool = False                 # browser code (frontend/, components/ ...): not where passwords live
    imports: str = ""                    # the module's import specifiers, joined (looked up per call)


def _loc(mod: JsModule, node: Node) -> Location:
    return Location(path=mod.path, line=node.start_point.row + 1)


def _walk(node: Node) -> list[Node]:
    """Every named node under `node`, in source order (a tree-sitter cursor: much faster than child lists)."""
    out: list[Node] = []
    cur = node.walk()
    while len(out) < 400_000:
        n = cur.node
        if n is not None and n.is_named:
            out.append(n)
        if cur.goto_first_child():
            continue
        while not cur.goto_next_sibling():
            if not cur.goto_parent() or cur.node == node:
                return out
    return out


def code_text(node: Node | None, limit: int = 50_000) -> str:
    """The node's text without its comments: a fix that is commented out is not a fix."""
    if node is None:
        return ""
    t = text(node)[:limit]
    base = node.start_byte
    cuts = sorted((c.start_byte - base, c.end_byte - base) for c in _walk(node) if c.type == "comment"
                  and c.start_byte - base < limit)
    if not cuts:
        return t
    raw = node.text[:limit] if node.text is not None else b""
    out, pos = [], 0
    for a, b in cuts:
        out.append(raw[pos:a])
        pos = b
    out.append(raw[pos:])
    return b"".join(out).decode("utf-8", errors="replace")


def _callee(call: Node) -> str:
    return re.sub(r"\s+|\?(?=\.)", "", text(call.child_by_field_name("function"))[:160])


def _args(call: Node) -> list[Node]:
    a = call.child_by_field_name("arguments")
    return [] if a is None or a.type == "template_string" else [c for c in a.named_children if c.type != "comment"]


def _enclosing_fn(node: Node) -> Node | None:
    cur = node.parent
    while cur is not None and cur.type not in FUNCS:
        cur = cur.parent
    return cur


def _names_in(node: Node) -> list[str]:
    """Identifier-ish names a value is made of: `req.body.password` -> ['req.body.password', 'password']."""
    out = []
    for n in _walk(node):
        if n.type in ("identifier", "shorthand_property_identifier"):
            out.append(text(n))
        elif n.type == "member_expression":
            out.append(re.sub(r"\s+|\?", "", text(n)))
            p = n.child_by_field_name("property")
            if p is not None:
                out.append(text(p))
    return out


def _has_password(node: Node) -> bool:
    return any(W.is_password_name(n) for n in _names_in(node))


def _obj_prop(obj: Node | None, key: str) -> Node | None:
    u = unwrap(obj)
    if u is None or u.type != "object":
        return None
    for c in u.named_children:
        k = c.child_by_field_name("key")
        if c.type == "pair" and (string_value(k) or text(k)) == key:
            return c.child_by_field_name("value")
        if c.type == "shorthand_property_identifier" and text(c) == key:
            return c
    return None


class JsAuth:
    def __init__(self, index: JsIndex) -> None:
        self.index = index

    def run(self, files: list[str], express_writes: bool) -> list[AuthIssue]:
        out: list[AuthIssue] = []
        limiter = False
        csrf = False
        checks: list[Location] = []
        sessions: list[tuple[Location, bool]] = []          # express-session / cookie-session calls: has sameSite
        pending: list[tuple[_Mod, list[Node], dict[str, Node]]] = []   # hash helpers, resolved once all are parsed
        hashes_on_save = False            # a model setter / pre-save hook hashes the password (Juice Shop, Mongoose)
        for path in files:
            src = self.index.text_of(path)
            if src is None:
                continue
            # evidence read from the text (no parse): limiter / CSRF packages and limiter code, hashing setters.
            # Cheap substring gates first: a regex over every big UI file costs seconds (WorldMonitor).
            if not limiter and _limiter_in_code(src):
                limiter = True
            if not csrf and "csrf" in src and _CSRF_TEXT.search(src):
                csrf = True
            if not hashes_on_save and "assword" in src and ("setDataValue" in src or "save" in src or
                                                            "beforeCreate" in src) and _HASH_ON_SAVE.search(src):
                hashes_on_save = True
            if len(src) > MAX_PARSE or not _worth_parsing(src):   # only files with a shape a rule looks for
                continue
            mod = self.index.module(path)
            if mod is None:
                continue
            m = _Mod(mod, client=bool(set(path.lower().split("/")[:-1]) & (CLIENTISH_DIRS | {"codefixes"})) or
                     bool(re.match(r"""\s*['"]use client['"]""", src)))
            nodes = _walk(mod.root)
            specs = [s for s, _ in mod.imports.values()]
            m.imports = " ".join(specs)
            helpers = self._module(m, nodes, src)
            if helpers:
                pending.append((m, nodes, helpers))
            for n in nodes:
                if n.type == "call_expression":
                    c = _callee(n)
                    if re.search(r"(?:^|\.)(?:compare|compareSync|verify)$", c) and \
                            re.match(r"(?:bcrypt|bcryptjs|argon2|argon|scrypt|hasher|passwordHasher)\b", c, re.I):
                        checks.append(_loc(mod, n))
                    elif c in ("session", "expressSession", "cookieSession") and \
                            re.search(r"express-session|cookie-session", " ".join(specs)):
                        a = _args(n)
                        opts = a[0] if a else None
                        cookie = _obj_prop(opts, "cookie")
                        has_same = bool(re.search(r"sameSite\s*:", text(cookie) if cookie is not None else
                                                  (text(opts) if opts is not None and c == "cookieSession" else "")))
                        sessions.append((_loc(mod, n), has_same))
                        self._session_cookie(m, n, c, opts)
                if n.type == "binary_expression" and re.search(r"[!=]==?", text(n.child_by_field_name("operator"))) \
                        and re.search(r"\.\s*password\b", text(n)[:200]) and not m.client:
                    checks.append(_loc(mod, n))
                if n.type == "method_definition" and text(n.child_by_field_name("name")) in ("keyGenerator",
                                                                                            "keyFunc") and \
                        re.search(r"x-forwarded-for|x-real-ip|forwarded", code_text(n, 2000), re.I):
                    m.issues.append(AuthIssue(rule="rate_limit_bypass", location=_loc(mod, n),
                                              detail="the rate limiter keys on a header the client sets",
                                              evidence=re.sub(r"\s+", " ", text(n))[:120]))
            if not m.client:          # browser code and static snippet files don't store passwords or sign tokens
                out += m.issues
        if hashes_on_save:
            out = [i for i in out if not (i.rule == "plaintext_password" and i.detail.startswith("the password is "
                                                                                                   "stored"))]
        # helpers that hash their parameter with a weak hash, called with a password: hashMD5(password)
        for m, nodes, helpers in pending:
            before = len(m.issues)
            self._hash_helper_calls(m, nodes, helpers)
            out += m.issues[before:]
        if checks and not limiter:
            out.append(AuthIssue(rule="no_rate_limit", location=checks[0],
                                 detail="the app checks passwords itself and has no rate limiting",
                                 evidence=f"password check at {checks[0].path}:{checks[0].line}; no limiter package "
                                          "or limiter code found", related=checks[1:6]))
        if sessions and not csrf and express_writes:
            for loc, has_same in sessions:
                if not has_same:
                    out.append(AuthIssue(rule="csrf", location=loc,
                                         detail="cookie sessions with no CSRF protection and no sameSite",
                                         evidence=f"express session at {loc.path}:{loc.line}; no csrf middleware; "
                                                  "state-changing routes exist"))
        return out

    # ------------------------------------------------------------------------------------------ one module
    def _module(self, m: _Mod, nodes: list[Node], src: str) -> dict[str, Node]:
        jwt_module = bool(re.search(r"jsonwebtoken|express-jwt|jose|\"HS256\"|'HS256'|typ:\s*['\"]JWT", src))
        hash_helpers: dict[str, Node] = {}
        for n in nodes:
            t = n.type
            if t == "call_expression":
                c = _callee(n)
                self._hash(m, n, c, hash_helpers)
                self._jwt_call(m, n, c)
                self._cookie(m, n, c)
                self._log(m, n, c)
                self._db_write(m, n, c)
                if c == "Math.random":
                    self._random(m, n)
            elif t == "pair":
                k = text(n.child_by_field_name("key"))
                if k in ("keyGenerator", "key_func", "keyFunc"):
                    v = n.child_by_field_name("value")
                    if v is not None and re.search(r"x-forwarded-for|x-real-ip|forwarded", text(v)[:600], re.I):
                        m.issues.append(AuthIssue(rule="rate_limit_bypass", location=_loc(m.mod, n),
                                                  detail="the rate limiter keys on a header the client sets",
                                                  evidence=re.sub(r"\s+", " ", text(v))[:120]))
            elif t == "assignment_expression":
                self._session_set(m, n)
            elif t == "binary_expression":
                self._plain_compare(m, n)
            elif t in ("function_declaration", "variable_declarator", "method_definition"):
                self._generator(m, n)
        if jwt_module:
            self._jwt_literals(m, nodes)
            self._alg_from_token(m, nodes, src)
        return hash_helpers

    # ------------------------------------------------------------------------------------------ hashing
    def _hash(self, m: _Mod, call: Node, c: str, helpers: dict[str, Node]) -> None:
        algo: str | None = None
        data: Node | None = None
        if c.endswith("createHash"):
            a = _args(call)
            algo = string_value(a[0]) if a else None
            if algo is None or not _WEAK_ALGOS.match(algo):
                return
            parent = call.parent
            if parent is not None and parent.type == "member_expression" and parent.parent is not None and \
                    parent.parent.type == "call_expression" and \
                    text(parent.child_by_field_name("property")) == "update":
                ua = _args(parent.parent)
                data = ua[0] if ua else None
        elif (cm := _CRYPTOJS.match(c)) is not None:
            algo = cm.group(1).lower()
            a = _args(call)
            data = a[0] if a else None
        if algo is None or data is None:
            return
        if _has_password(data):
            m.issues.append(AuthIssue(rule="weak_password_hash", location=_loc(m.mod, call),
                                      detail=f"passwords hashed with {algo} (fast, unsalted)", level=algo,
                                      evidence=f"{algo}({re.sub(r'\s+', ' ', text(data))[:60]})"))
            return
        fn = _enclosing_fn(call)
        ud = unwrap(data)
        if fn is not None and ud is not None and ud.type == "identifier":
            params = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
            if params is not None and re.search(r"(?<![\w$])" + re.escape(text(ud)) + r"\b", text(params)):
                name = _fn_name(fn)
                if name:
                    helpers[name] = call

    def _hash_helper_calls(self, m: _Mod, nodes: list[Node], helpers: dict[str, Node]) -> None:
        """Calls of a hash helper with a password, in this module and in modules that import it."""
        names = list(helpers)
        uses: dict[str, list[Location]] = {}
        for mod_path in [m.mod.path, *self._importers(m.mod, names)]:
            mod = self.index.module(mod_path)
            if mod is None:
                continue
            for n in _walk(mod.root) if mod is not m.mod else nodes:
                if n.type != "call_expression":
                    continue
                c = _callee(n).rsplit(".", 1)[-1]
                if c in names and any(_has_password(a) for a in _args(n)):
                    uses.setdefault(c, []).append(_loc(mod, n))
        for name, locs in uses.items():
            call = helpers[name]
            algo = string_value(_args(call)[0]) if _args(call) else "a fast hash"
            m.issues.append(AuthIssue(rule="weak_password_hash", location=_loc(m.mod, call),
                                      detail=f"passwords hashed with {algo} (fast, unsalted) in {name}()",
                                      level=algo or "", related=locs[:8],
                                      evidence=f"{name}(password) at " + ", ".join(f"{x.path}:{x.line}"
                                                                                for x in locs[:3])))

    def _importers(self, mod: JsModule, names: list[str]) -> list[str]:
        out = []
        for p in self.index.modules:
            other = self.index.modules.get(p)
            if other is None or other is mod:
                continue
            for local, (spec, what) in other.imports.items():
                if what in names or local in names or (what == "*" and spec):
                    path = self.index.file_for(spec, other)
                    if path == mod.path:
                        out.append(p)
                        break
        return out

    # ------------------------------------------------------------------------------------------ plaintext
    def _db_write(self, m: _Mod, call: Node, c: str) -> None:
        if not _DB_WRITE.search(c) or re.match(r"(?:res|response|router|app|map|set|cache|headers|formData|"
                                               r"searchParams|params|Object|Array|Reflect|redis|localStorage)\b", c) \
                or re.search(r"(?i)service|api|http|client|fetch|axios|form", c.rsplit(".", 1)[0]) or m.client:
            return
        for a in _args(call)[:2]:
            for obj in [unwrap(a), unwrap(_obj_prop(a, "data")), self._local_obj(a)]:
                if obj is None or obj.type != "object":
                    continue
                v = _obj_prop(obj, "password")
                if v is None:
                    continue
                uv = unwrap(v)
                if uv is not None and (uv.type in ("identifier", "shorthand_property_identifier") or
                                       uv.type == "member_expression") and _has_password(uv) and \
                        not self._hashed_before(uv):
                    m.issues.append(AuthIssue(rule="plaintext_password", location=_loc(m.mod, v),
                                              detail="the password is stored as received (not hashed)",
                                              evidence=f"{c}(... password: {text(uv)[:40]} ...)"))
                    return

    def _local_obj(self, a: Node) -> Node | None:
        u = unwrap(a)
        if u is None or u.type != "identifier":
            return None
        fn = _enclosing_fn(a)
        while fn is not None:
            for n in _walk(fn):
                if n.type == "variable_declarator" and text(n.child_by_field_name("name")) == text(u):
                    return unwrap(n.child_by_field_name("value"))
            fn = _enclosing_fn(fn)
        return None

    @staticmethod
    def _hashed_before(v: Node) -> bool:
        """`password = await bcrypt.hash(password, 10)` earlier in the function: not plaintext any more."""
        fn = _enclosing_fn(v)
        name = text(v).rsplit(".", 1)[-1]
        if fn is None:
            return False
        return bool(re.search(r"(?<![\w$.])" + re.escape(name) + r"\s*=(?!=)[^;\n]*\b(?:hash|bcrypt|argon|scrypt|"
                              r"pbkdf2|encrypt)", code_text(fn), re.I))

    def _plain_compare(self, m: _Mod, n: Node) -> None:
        op = text(n.child_by_field_name("operator"))
        if op not in ("===", "==", "!==", "!="):
            return
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if left is None or right is None:
            return
        lt, rt = re.sub(r"\s+|\?", "", text(left)), re.sub(r"\s+|\?", "", text(right))
        stored = next((s for s in (lt, rt) if re.search(r"\w\.password$", s)), None)
        given = rt if stored == lt else lt
        if stored is None or not W.is_password_name(given) or (re.search(r"\.password$", given) and
                                                               not re.search(r"(?:body|query|params|input|data|"
                                                                             r"credentials)\.password$", given)):
            return
        gnode = right if stored == lt else left
        if self._hashed_before(gnode):
            return
        m.issues.append(AuthIssue(rule="plaintext_password", location=_loc(m.mod, n),
                                  detail="the stored password is compared with the typed one as plain text",
                                  evidence=f"{lt} {op} {rt}"[:100]))

    # ------------------------------------------------------------------------------------------ JWT
    def _jwt_call(self, m: _Mod, call: Node, c: str) -> None:
        a = _args(call)
        imports = m.imports
        is_jwt = (re.match(r"(?:jwt|jsonwebtoken|JWT|jsonWebToken)\.(?:sign|verify)$", c) is not None or
                  (c in ("sign", "verify") and "jsonwebtoken" in imports))
        is_express_jwt = (c in ("expressJwt", "jwt", "expressjwt", "expressJWT") and "express-jwt" in imports) or \
            c == "expressJwt"
        key: Node | None = None
        opts: Node | None = None
        if is_jwt and len(a) >= 2:
            key, opts = a[1], (a[2] if len(a) > 2 and a[2].type == "object" else None)
        elif is_express_jwt and a:
            key, opts = _obj_prop(a[0], "secret"), a[0]
        else:
            return
        if key is None:
            return
        self._jwt_key(m, key, call)
        if c.endswith("verify") or is_express_jwt:
            algs = _obj_prop(opts, "algorithms") if opts is not None else None
            if algs is not None and re.search(r"['\"]none['\"]", text(algs), re.I):
                m.issues.append(AuthIssue(rule="jwt_algorithm", location=_loc(m.mod, call),
                                          detail="the verifier accepts unsigned tokens (algorithm 'none')",
                                          level="none", evidence=re.sub(r"\s+", " ", text(algs))[:80]))
            elif algs is None and self._public_key(m, key):
                m.issues.append(AuthIssue(rule="jwt_algorithm", location=_loc(m.mod, call),
                                          detail="tokens verified with a public key but no fixed algorithm: an "
                                                 "unsigned token or one signed with HS256 and the public key passes",
                                          level="public_key", evidence=f"{c}(..., {text(key)[:40]}) without "
                                                                       "algorithms"))

    def _public_key(self, m: _Mod, key: Node) -> bool:
        if re.search(r"(?i)public|pub_?key|\bpem\b|cert|jwks", text(key)):
            return True
        lit = self._literal(m, key)
        return lit is not None and "PUBLIC KEY" in lit[0]

    def _literal(self, m: _Mod, node: Node | None, depth: int = 0) -> tuple[str, bool] | None:
        """(value, is_fallback): `"secret"` -> ("secret", False); `env.X || "secret"` -> ("secret", True)."""
        u = unwrap(node)
        if u is None or depth > 4:
            return None
        s = string_value(u)
        if s is not None:
            return s, False
        if u.type == "binary_expression" and text(u.child_by_field_name("operator")) in ("||", "??"):
            right = string_value(unwrap(u.child_by_field_name("right")))
            if right is not None and re.search(r"process\.env|env\.|import\.meta", text(u.child_by_field_name("left"))):
                return right, True
            return None
        if u.type == "identifier":
            sym = self.index.resolve_name(m.mod, text(u), scope=u)
            if sym is not None and sym.node is not None and sym.node.type != "__param__":
                return self._literal(m, sym.node, depth + 1)
        if u.type == "call_expression" and re.search(r"TextEncoder|Buffer\.from|encode", _callee(u)):
            a = _args(u)
            return self._literal(m, a[0], depth + 1) if a else None
        if u.type == "new_expression":
            return None
        return None

    def _jwt_key(self, m: _Mod, key: Node, at: Node) -> None:
        lit = self._literal(m, key)
        if lit is None:
            return
        value, fallback = lit
        if "PUBLIC KEY" in value or "PRIVATE KEY" in value or not value:
            return
        weak = W.weak_secret(value)
        loc = _loc(m.mod, key)
        sym_line = self._decl_line(m, key)
        m.issues.append(AuthIssue(
            rule="jwt_weak_secret", location=sym_line or loc,
            detail=("the JWT signing key falls back to a literal when the environment variable is missing" if fallback
                    else "the JWT signing key is written in the code") + (" and is easy to guess" if weak else ""),
            level="weak" if weak else "strong", evidence=f"key {mask(value)}" + (" (fallback)" if fallback else ""),
            related=[_loc(m.mod, at)]))

    def _decl_line(self, m: _Mod, key: Node) -> Location | None:
        u = unwrap(key)
        if u is None or u.type != "identifier":
            return None
        sym = self.index.resolve_name(m.mod, text(u), scope=u)
        if sym is None or sym.node is None or sym.node.type == "__param__":
            return None
        return Location(path=sym.module.path, line=sym.node.start_point.row + 1)

    def _jwt_literals(self, m: _Mod, nodes: list[Node]) -> None:
        """A hand-written JWT (OopsSec: createHmac("sha256", JWT_SECRET) with an HS256 header): module-level
        constants named like a JWT key, with a literal value or fallback, that the module passes to a call."""
        seen = {i.location.line for i in m.issues if i.rule == "jwt_weak_secret" and i.location.path == m.mod.path}
        for n in m.mod.root.named_children:
            decl = n.child_by_field_name("declaration") if n.type == "export_statement" else n
            if decl is None or decl.type not in ("lexical_declaration", "variable_declaration"):
                continue
            for d in decl.named_children:
                name = text(d.child_by_field_name("name"))
                if d.type != "variable_declarator" or not re.search(r"(?i)jwt|secret|signing|hmac|token_?key|"
                                                                     r"auth_?key", name):
                    continue
                if (d.start_point.row + 1) in seen:
                    continue
                used = any(x.type == "call_expression" and any(text(a) == name for a in _args(x)) for x in nodes)
                lit = self._literal(m, d.child_by_field_name("value"))
                if not used or lit is None or "KEY-----" in lit[0] or not lit[0]:
                    continue
                weak = W.weak_secret(lit[0])
                m.issues.append(AuthIssue(
                    rule="jwt_weak_secret", location=_loc(m.mod, d),
                    detail=("the JWT signing key falls back to a literal when the environment variable is missing"
                            if lit[1] else "the JWT signing key is written in the code") +
                    (" and is easy to guess" if weak else ""),
                    level="weak" if weak else "strong",
                    evidence=f"{name} = {mask(lit[0])}" + (" (fallback)" if lit[1] else "")))

    def _alg_from_token(self, m: _Mod, nodes: list[Node], src: str) -> None:
        """The verifier reads `alg` from the token's own header and picks the check from it (algorithm confusion)."""
        algs = set(re.findall(r"['\"]((?:HS|RS|ES|PS)\d{3})['\"]", src))
        if not (any(a.startswith("HS") for a in algs) and any(not a.startswith("HS") for a in algs)):
            return
        for n in nodes:
            if n.type in ("member_expression",) and text(n.child_by_field_name("property")) == "alg":
                fn = _enclosing_fn(n)
                body = text(fn)[:20_000] if fn is not None else ""
                compared = set(re.findall(r"===?\s*['\"]((?:HS|RS|ES|PS)\d{3})['\"]", body))
                if len(compared) >= 2 or (compared and re.search(r"switch\s*\(", body)):
                    m.issues.append(AuthIssue(rule="jwt_algorithm", location=_loc(m.mod, n),
                                              detail="the token chooses its own algorithm (alg read from its header "
                                                     "decides how it is checked)", level="alg_from_token",
                                              evidence=f"branches on alg: {', '.join(sorted(compared))}"))
                    return

    # ------------------------------------------------------------------------------------------ cookies
    def _cookie(self, m: _Mod, call: Node, c: str) -> None:
        a = _args(call)
        express = re.match(r"(?:res|response|reply|resp|ctx)\.cookie$", c) is not None
        nxt = re.search(r"cookies(?:\(\))?\)?\.set$", c) is not None     # `(await cookies()).set(...)`
        if not (express or nxt) or not a:
            return
        opts: Node | None
        if nxt and a[0].type == "object":
            name, opts = string_value(_obj_prop(a[0], "name")), a[0]
        else:
            name = string_value(a[0])
            opts = a[2] if len(a) > 2 else None
        if name is None or not W.SESSION_COOKIE.search(name):
            return
        if opts is not None and opts.type != "object":
            return                                  # options built elsewhere: can't tell
        missing = _missing_flags(opts)
        if missing:
            self._cookie_issue(m, call, name, missing)

    def _session_cookie(self, m: _Mod, call: Node, c: str, opts: Node | None) -> None:
        cookie = _obj_prop(opts, "cookie") if c != "cookieSession" else opts
        missing = []
        if cookie is None or not re.search(r"\bsecure\s*:\s*(?!false)", text(cookie)):
            missing.append("secure")
        if cookie is not None and re.search(r"httpOnly\s*:\s*false", text(cookie)):
            missing.append("httpOnly")
        if missing:
            self._cookie_issue(m, call, "session cookie (express-session)" if c != "cookieSession" else
                               "session cookie (cookie-session)", missing)

    def _cookie_issue(self, m: _Mod, call: Node, name: str, missing: list[str]) -> None:
        m.issues.append(AuthIssue(rule="cookie_flags", location=_loc(m.mod, call),
                                  detail=f"the {name} cookie is set without {' and '.join(missing)}",
                                  level=",".join(missing), evidence=re.sub(r"\s+", " ", text(call))[:120]))

    # ------------------------------------------------------------------------------------------ sessions
    def _session_set(self, m: _Mod, n: Node) -> None:
        left = re.sub(r"\s+", "", text(n.child_by_field_name("left")))
        if not re.fullmatch(r"req(?:uest)?\.session\.(?:\w*(?:user|uid|account|login|auth|admin|member)\w*)", left,
                            re.I):
            return
        fn = _enclosing_fn(n)
        outer = fn
        while outer is not None:                     # inside a regenerate(() => ...) callback counts
            if re.search(r"\.regenerate\s*\(", code_text(outer)):
                return
            params = outer.child_by_field_name("parameters") or outer.child_by_field_name("parameter")
            if params is not None and re.search(r"\breq(?:uest)?\b", text(params)):
                break                                # the request handler itself: its siblings don't count
            outer = _enclosing_fn(outer)
        if any(i.rule == "session_fixation" and i.location.path == m.mod.path and fn is not None and
               i.related and i.related[0].line == fn.start_point.row + 1 for i in m.issues):
            return
        m.issues.append(AuthIssue(rule="session_fixation", location=_loc(m.mod, n),
                                  detail="the user is stored in the session without a new session id "
                                         "(req.session.regenerate)", evidence=text(n)[:80],
                                  related=[_loc(m.mod, fn)] if fn is not None else []))

    # ------------------------------------------------------------------------------------------ logs
    def _log(self, m: _Mod, call: Node, c: str) -> None:
        if not _LOGGER.match(c):
            return
        for a in _args(call):
            if self._logs_password(a):
                m.issues.append(AuthIssue(rule="password_in_logs", location=_loc(m.mod, call),
                                          detail="a password is written to the log",
                                          evidence=re.sub(r"\s+", " ", text(call))[:100]))
                return
        fn = _enclosing_fn(call)
        if fn is not None and any(re.fullmatch(r"req(?:uest)?\.body|body", re.sub(r"\s+", "", text(a))) for a in
                                  _args(call)) and re.search(r"\bpassword\b", text(fn)[:20_000]):
            m.issues.append(AuthIssue(rule="password_in_logs", location=_loc(m.mod, call),
                                      detail="the whole request body (with the password) is written to the log",
                                      evidence=re.sub(r"\s+", " ", text(call))[:100]))

    @staticmethod
    def _logs_password(a: Node) -> bool:
        for n in _walk(a):
            if n.type == "pair":
                v = n.child_by_field_name("value")
                if W.is_password_name(text(n.child_by_field_name("key")).strip("'\"")) and v is not None and \
                        string_value(v) is None:
                    return True
            elif (n.type == "shorthand_property_identifier" and W.is_password_name(text(n))) or \
                    (n.type == "template_substitution" and _has_password(n)):
                return True
            elif n.type == "binary_expression" and text(n.child_by_field_name("operator")) == "+":
                for side in (n.child_by_field_name("left"), n.child_by_field_name("right")):
                    us = unwrap(side)
                    if us is not None and us.type in ("identifier", "member_expression") and _has_password(us):
                        return True
        u = unwrap(a)
        return u is not None and u.type in ("identifier", "member_expression") and _has_password(u)

    # ------------------------------------------------------------------------------------------ randomness
    def _random(self, m: _Mod, call: Node) -> None:
        name, at = _target_name(call)
        kind = W.token_kind(name) if name else None
        if kind is None:
            return
        m.issues.append(AuthIssue(rule="weak_random", location=_loc(m.mod, at or call),
                                  detail=f"'{name}' is made with Math.random(), which can be predicted",
                                  level=kind, evidence=re.sub(r"\s+", " ", text(at or call))[:100]))

    def _generator(self, m: _Mod, n: Node) -> None:
        """generateGiftCardCode() with a home-made generator (Math.imul LCG), or a token from md5(email + time)."""
        nm = n.child_by_field_name("name")
        value = n.child_by_field_name("value") if n.type == "variable_declarator" else n
        if nm is None or value is None:
            return
        name = text(nm)
        kind = W.token_kind(name)
        if kind is None:
            return
        uv = unwrap(value)
        body = text(uv)[:20_000] if uv is not None else ""
        if uv is not None and uv.type in FUNCS and not _LCG.search(body):
            for callee in set(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(", body)):
                d = unwrap(m.mod.decls.get(callee))
                if d is not None and d.type in FUNCS and _LCG.search(text(d)[:5000]):
                    body += "\n" + text(d)[:5000]
                    break
        if uv is not None and uv.type in FUNCS and _LCG.search(body) and not _SECURE_RANDOM.search(body):
            m.issues.append(AuthIssue(rule="weak_random", location=_loc(m.mod, n),
                                      detail=f"{name}() uses a home-made random generator that can be predicted",
                                      level=kind, evidence="linear congruential generator (Math.imul / constants)"))
        elif n.type == "variable_declarator" and uv is not None and uv.type == "call_expression" and \
                _HASHISH.search(_callee(uv)) and _TIME.search(text(uv.child_by_field_name("arguments"))):
            m.issues.append(AuthIssue(rule="weak_random", location=_loc(m.mod, n),
                                      detail=f"'{name}' is a hash of guessable values (it includes the time)",
                                      level=kind, evidence=re.sub(r"\s+", " ", text(uv))[:100]))


def _missing_flags(opts: Node | None) -> list[str]:
    t = text(opts) if opts is not None else ""
    missing = []
    if not re.search(r"httpOnly\s*:\s*(?!false)", t):
        missing.append("httpOnly")
    if not re.search(r"\bsecure\s*:\s*(?!false)", t):
        missing.append("secure")
    if re.search(r"sameSite\s*:\s*['\"]none['\"]", t, re.I) and "secure" in missing:
        missing.append("secure (required with sameSite none)")
    return missing


def _fn_name(fn: Node) -> str | None:
    nm = fn.child_by_field_name("name")
    if nm is not None:
        return text(nm)
    p = fn.parent
    if p is not None and p.type == "variable_declarator":
        return text(p.child_by_field_name("name"))
    if p is not None and p.type in ("pair", "assignment_expression"):
        k = p.child_by_field_name("key") or p.child_by_field_name("left")
        return text(k).rsplit(".", 1)[-1] if k is not None else None
    return None


def _target_name(node: Node) -> tuple[str | None, Node | None]:
    """Where a value ends up: `const resetToken = ...`, `{ code: ... }`, `return` inside generateToken()."""
    cur: Node | None = node
    while cur is not None and cur.parent is not None:
        p = cur.parent
        if p.type == "variable_declarator":
            return text(p.child_by_field_name("name")), p
        if p.type == "pair":
            return text(p.child_by_field_name("key")).strip("'\""), p
        if p.type == "assignment_expression":
            return re.sub(r"\s+", "", text(p.child_by_field_name("left"))).rsplit(".", 1)[-1], p
        if p.type == "return_statement" or p.type in FUNCS:
            fn = p if p.type in FUNCS else _enclosing_fn(p)
            return (_fn_name(fn) if fn is not None else None), p
        if p.type in ("statement_block", "expression_statement", "program"):
            return None, None
        cur = p
    return None, None
