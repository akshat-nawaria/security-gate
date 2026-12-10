"""Decide what a FastAPI dependency is (login check, role check, API key, nothing) from what its code does.

A dependency counts as a login check only with evidence: it depends on a security scheme (OAuth2PasswordBearer ...),
verifies a token, or reads credentials and rejects with 401/403. A role check is a login check plus a 403 on
role / is_superuser / permissions. Names are a low-confidence fallback for code we can't read (installed packages).
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from scanner.engine.appmodel.python_index import PyIndex, PyModule, Sym, call_name, dotted
from scanner.engine.appmodel.vocab import (
    API_KEY_NAME,
    AUTH_NAME,
    DENY_NAME,
    PY_API_KEY_SCHEMES,
    PY_SCHEMES,
    PY_UNVERIFIED_CALLS,
    PY_VERIFY_CALLS,
    ROLE_NAME,
    TOKENISH_RECEIVER,
)
from scanner.shared.appmodel import AUTH_STRENGTH, GuardKind
from scanner.shared.findings import Confidence, Location

MAX_DEPTH = 8
_REJECT_CODES = {401, 403}
_OWNERSHIP = re.compile(r"owner|user_?id|author|created_by|\.id\b|account_?id|tenant", re.IGNORECASE)


def dotted_text(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except (ValueError, RecursionError):
        return ""


@dataclass
class GuardInfo:
    kind: GuardKind
    proof: str
    confidence: Confidence = "high"
    chain: list[Location] = field(default_factory=list)
    verifies_token: bool | None = None


def _status(node: ast.AST) -> int | None:
    """401 / 403 from `401`, `status.HTTP_401_UNAUTHORIZED`, `HTTPStatus.FORBIDDEN` ..."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    text = dotted(node).upper()
    if "401" in text or "UNAUTHORIZED" in text:
        return 401
    if "403" in text or "FORBIDDEN" in text:
        return 403
    return None


def is_rejection(node: ast.AST) -> bool:
    """`raise HTTPException(401/403)`, `raise Forbidden...`, `return JSONResponse(status_code=401)`."""
    exc: ast.AST | None = None
    if isinstance(node, ast.Raise):
        exc = node.exc
    elif isinstance(node, ast.Return):
        exc = node.value
    if exc is None:
        return False
    if isinstance(exc, (ast.Name, ast.Attribute)):
        return bool(_status(exc)) or bool(DENY_NAME.search(dotted(exc))) or "Auth" in dotted(exc)
    if not isinstance(exc, ast.Call):
        return False
    name = call_name(exc)
    if any(w in name for w in ("Unauthorized", "Unauthorised", "Forbidden", "NotAuthenticated", "PermissionDenied",
                               "AuthError", "AuthenticationError", "AccessDenied")):
        return True
    for a in [*exc.args, *(k.value for k in exc.keywords if k.arg in ("status_code", "status", "code"))]:
        if _status(a) in _REJECT_CODES:
            return True
    return False


def _contains_rejection(nodes: list[ast.stmt]) -> bool:
    return any(is_rejection(n) for st in nodes for n in ast.walk(st))


def _mentions_role(expr: ast.AST) -> bool:
    for n in ast.walk(expr):
        if isinstance(n, ast.Name) and ROLE_NAME.search(n.id):
            return True
        if isinstance(n, ast.Attribute) and ROLE_NAME.search(n.attr):
            return True
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and ROLE_NAME.search(n.value):
            return True
    return False


_TOKEN_FN = re.compile(r"token|jwt", re.IGNORECASE)


def _requires_role(test: ast.AST) -> bool:
    """Is `if <test>: raise 403` rejecting people who LACK a role? `if not user.is_superuser`, `role != "admin"`,
    `"admin" not in roles` -> yes. `if user.is_superuser: raise 403` rejects admins (e.g. "admins can't delete
    themselves") -> no: that route is not admin-only."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _mentions_role(test.operand)
    if isinstance(test, ast.BoolOp):
        return any(_requires_role(v) for v in test.values)
    if isinstance(test, ast.Compare) and _mentions_role(test):
        if any(isinstance(op, (ast.NotEq, ast.NotIn, ast.IsNot)) for op in test.ops):
            return True
        return any(isinstance(c, ast.Constant) and c.value in (False, None) for c in test.comparators)
    return False


def _kw(call: ast.Call, name: str) -> ast.AST | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _decode_unverified(call: ast.Call) -> bool:
    """`jwt.decode(t, options={"verify_signature": False})`, `verify=False`, `algorithms=["none"]`."""
    if call_name(call) in PY_UNVERIFIED_CALLS:
        return True
    opts = _kw(call, "options")
    if isinstance(opts, ast.Dict):
        for k, v in zip(opts.keys, opts.values, strict=False):
            if isinstance(k, ast.Constant) and k.value == "verify_signature" and isinstance(v, ast.Constant) \
                    and v.value is False:
                return True
    verify = _kw(call, "verify")
    if isinstance(verify, ast.Constant) and verify.value is False:
        return True
    algs = _kw(call, "algorithms")
    return isinstance(algs, (ast.List, ast.Tuple)) and any(
        isinstance(e, ast.Constant) and str(e.value).lower() == "none" for e in algs.elts)


def depends_target(node: ast.AST) -> ast.AST | None:
    """`Depends(x)` / `Security(x, scopes=...)` -> x. Returns None for anything else."""
    if isinstance(node, ast.Call) and call_name(node) in ("Depends", "Security"):
        if node.args:
            return node.args[0]
        return _kw(node, "dependency")
    return None


def security_scopes(node: ast.AST) -> bool:
    if isinstance(node, ast.Call) and call_name(node) == "Security":
        scopes = _kw(node, "scopes")
        return isinstance(scopes, (ast.List, ast.Tuple)) and bool(scopes.elts)
    return False


def annotated_deps(index: PyIndex, mod: PyModule, ann: ast.AST | None,
                   depth: int = 0) -> list[tuple[PyModule, ast.AST]]:
    """Depends(...) inside `Annotated[T, Depends(x)]`, following aliases like `CurrentUser = Annotated[...]`."""
    if ann is None or depth > MAX_DEPTH:
        return []
    if isinstance(ann, ast.Subscript) and dotted(ann.value).split(".")[-1] == "Annotated":
        elts = ann.slice.elts if isinstance(ann.slice, ast.Tuple) else [ann.slice]
        return [(mod, e) for e in elts[1:] if depends_target(e) is not None]
    if isinstance(ann, ast.BinOp):  # `CurrentUser | None`
        return annotated_deps(index, mod, ann.left, depth + 1) + annotated_deps(index, mod, ann.right, depth + 1)
    if isinstance(ann, (ast.Name, ast.Attribute)):
        sym = index.resolve_expr(mod, ann)
        if sym is not None and isinstance(sym.node, ast.expr) and sym.node is not ann:
            return annotated_deps(index, sym.module, sym.node, depth + 1)
    return []


def param_deps(index: PyIndex, mod: PyModule,
               fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[tuple[PyModule, ast.AST]]:
    """Every Depends/Security a function's parameters ask for, as (module, Depends-call) pairs."""
    a = fn.args
    positional = [*a.posonlyargs, *a.args]
    defaults: list[ast.expr | None] = [None] * (len(positional) - len(a.defaults)) + list(a.defaults)
    pairs = list(zip(positional, defaults, strict=False)) + list(zip(a.kwonlyargs, a.kw_defaults, strict=False))
    out: list[tuple[PyModule, ast.AST]] = []
    for arg, default in pairs:
        if default is not None and depends_target(default) is not None:
            out.append((mod, default))
        elif isinstance(default, ast.Call) and call_name(default) in ("Depends", "Security") and arg.annotation:
            # `Depends()` with no argument: FastAPI calls the annotation's class
            out.append((mod, ast.Call(func=ast.Name(id="Depends"), args=[arg.annotation], keywords=[])))
        out += annotated_deps(index, mod, arg.annotation)
    return out


@dataclass
class Evidence:
    verify: bool | None = None          # True: verifies a token; False: decodes one WITHOUT verifying
    verify_proof: str = ""
    reads_credentials: bool = False     # Authorization header / API-key header / bearer
    role_check: bool = False            # `if <role-ish condition>: raise 403`
    api_key_check: bool = False
    ownership_check: bool = False       # `if item.owner_id != user.id: raise 403`: per-object access control
    role_condition: bool = False        # any `if <role test>: reject`, either direction: the code deals with roles
    rejects: bool = False               # raises / returns 401 or 403 somewhere


def _is_bytes_decode(call: ast.Call) -> bool:
    """`token.decode("utf-8")` / `raw.decode()` is turning bytes into text, not reading a JWT."""
    return not call.args or (isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str))


_EVIDENCE_CACHE: dict[int, tuple[ast.AST, Evidence]] = {}


def body_evidence(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> Evidence:
    hit = _EVIDENCE_CACHE.get(id(fn))
    if hit is not None and hit[0] is fn:          # keep fn alive in the entry so its id can't be reused
        return hit[1]
    ev = _body_evidence(fn)
    if len(_EVIDENCE_CACHE) > 20_000:
        _EVIDENCE_CACHE.clear()
    _EVIDENCE_CACHE[id(fn)] = (fn, ev)
    return ev


def _body_evidence(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> Evidence:
    ev = Evidence(rejects=_contains_rejection(fn.body))
    for n in ast.walk(fn):
        if isinstance(n, ast.Call):
            cname = call_name(n)
            receiver = dotted(n.func.value) if isinstance(n.func, ast.Attribute) else ""
            if cname == "decode" and _is_bytes_decode(n):
                continue
            if cname in PY_UNVERIFIED_CALLS or (cname == "decode" and TOKENISH_RECEIVER.search(receiver)
                                                and _decode_unverified(n)):
                ev.verify, ev.verify_proof = False, f"{dotted(n.func)}(...) without verifying the signature"
            elif ev.verify is None and cname in PY_VERIFY_CALLS and (
                    TOKENISH_RECEIVER.search(receiver) or _TOKEN_FN.search(cname)):
                # `crud.authenticate(email, password)` is a login *endpoint* checking a password, not a guard:
                # only token-ish receivers (jwt., firebase_auth., supabase.auth.) or token-named functions count.
                ev.verify, ev.verify_proof = True, f"{dotted(n.func)}(...)"
        elif isinstance(n, ast.Constant) and isinstance(n.value, str):
            low = n.value.lower()
            if low in ("authorization", "x-api-key", "api-key", "x-api-token") or low.startswith("bearer"):
                ev.reads_credentials = True
                ev.api_key_check = ev.api_key_check or "api" in low
        elif isinstance(n, (ast.If, ast.IfExp)) and _mentions_role(n.test):
            # The code branches on a role (`if user.is_superuser: everything else: only yours`): it is
            # role-aware, so it's not an admin page that forgot its role check.
            ev.role_condition = True
        if isinstance(n, ast.If) and _contains_rejection(n.body):
            if _OWNERSHIP.search(dotted_text(n.test)):
                ev.ownership_check = True          # "yours, or you're an admin" is ownership, not admin-only
            elif _requires_role(n.test):
                ev.role_check = True
            if any(isinstance(x, (ast.Name, ast.Attribute)) and API_KEY_NAME.search(dotted(x))
                   for x in ast.walk(n.test)):
                ev.api_key_check = True
    return ev


class PyGuards:
    def __init__(self, index: PyIndex) -> None:
        self.index = index
        self._cache: dict[tuple[str, int], GuardInfo | None] = {}

    def of_depends(self, mod: PyModule, dep_call: ast.AST, depth: int = 0) -> GuardInfo | None:
        target = depends_target(dep_call)
        if target is None:
            return None
        info = self.of_callable(mod, target, depth)
        if security_scopes(dep_call):
            base = info or GuardInfo("login", "Security(...)", "medium")
            return GuardInfo("role", base.proof + " + required scopes", base.confidence, base.chain,
                             base.verifies_token)
        return info

    def of_callable(self, mod: PyModule, expr: ast.AST, depth: int = 0) -> GuardInfo | None:
        if depth > MAX_DEPTH:
            return None
        if isinstance(expr, ast.Call):                         # Depends(require_role("admin")) / Depends(Scheme())
            name = call_name(expr)
            if name in PY_SCHEMES:
                return self._scheme(name, Location(path=mod.path, line=expr.lineno))
            inner = self.of_callable(mod, expr.func, depth + 1)
            if inner is not None and inner.kind == "login" and any(_mentions_role(a) for a in expr.args):
                return GuardInfo("role", inner.proof + f" + {dotted(expr)}", inner.confidence, inner.chain,
                                 inner.verifies_token)
            return inner
        sym = self.index.resolve_expr(mod, expr)
        if sym is None:
            return self._by_name(dotted(expr), Location(path=mod.path, line=getattr(expr, "lineno", 1)))
        return self.of_symbol(sym, depth + 1)

    def of_symbol(self, sym: Sym, depth: int = 0) -> GuardInfo | None:
        key = (sym.module.path, id(sym.node))
        if key in self._cache:
            return self._cache[key]
        self._cache[key] = None  # cycle guard: a dependency that (indirectly) depends on itself proves nothing
        info = self._analyze(sym, depth)
        self._cache[key] = info
        return info

    # ---------------------------------------------------------------- analysis
    def _scheme(self, name: str, loc: Location) -> GuardInfo:
        kind: GuardKind = "api_key" if name in PY_API_KEY_SCHEMES else "login"
        return GuardInfo(kind, name, "high", [loc], None)

    def _by_name(self, name: str, loc: Location) -> GuardInfo | None:
        """Code we can't read (an installed package): judge by name, with low confidence."""
        short = name.split(".")[-1]
        if DENY_NAME.search(short):
            return GuardInfo("deny_all", f"named {name}", "low", [loc])
        if ROLE_NAME.search(short) and AUTH_NAME.search(short):
            return GuardInfo("role", f"named {name} (code not available)", "low", [loc])
        if API_KEY_NAME.search(short):
            return GuardInfo("api_key", f"named {name} (code not available)", "low", [loc])
        if AUTH_NAME.search(short):
            return GuardInfo("login", f"named {name} (code not available)", "low", [loc])
        return None

    def _analyze(self, sym: Sym, depth: int) -> GuardInfo | None:
        node, mod = sym.node, sym.module
        here = Location(path=mod.path, line=sym.line)
        if isinstance(node, ast.Call):                        # `oauth2 = OAuth2PasswordBearer(...)` and friends
            name = call_name(node)
            if name in PY_SCHEMES:
                return self._scheme(name, here)
            cls = self.index.resolve_expr(mod, node.func)
            return self.of_symbol(cls, depth + 1) if cls is not None else self._by_name(dotted(node.func), here)
        if isinstance(node, ast.ClassDef):
            if any(dotted(b).split(".")[-1] in PY_SCHEMES for b in node.bases):
                base = next(dotted(b).split(".")[-1] for b in node.bases if dotted(b).split(".")[-1] in PY_SCHEMES)
                return self._scheme(base, here)
            call = next((st for st in node.body if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef))
                         and st.name == "__call__"), None)
            return self._function(mod, call, sym.name, depth) if call is not None else None
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return self._function(mod, node, sym.name, depth)
        if isinstance(node, (ast.Name, ast.Attribute)):        # `get_user = deps.get_current_user`
            return self.of_callable(mod, node, depth + 1)
        return None

    def in_handler(self, mod: PyModule, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> GuardInfo | None:
        """Checks written inside the route handler itself (`if user.role != "admin": raise HTTPException(403)`).
        Body evidence only: a handler's *name* says nothing about protection."""
        ev = body_evidence(fn)
        here = [Location(path=mod.path, line=fn.lineno)]
        if ev.role_check:
            return GuardInfo("role", "the handler checks a role/permission and rejects with 403", "medium", here)
        if ev.verify is not None:
            return GuardInfo("login", ev.verify_proof + " in the handler", "medium", here, ev.verify)
        if ev.reads_credentials and ev.rejects:
            return GuardInfo("login", "the handler reads credentials and rejects with 401/403", "medium", here)
        return None

    def _function(self, mod: PyModule, fn: ast.FunctionDef | ast.AsyncFunctionDef, name: str,
                  depth: int) -> GuardInfo | None:
        here = Location(path=mod.path, line=fn.lineno)
        # 1. What this dependency itself depends on (get_current_active_superuser -> get_current_user -> scheme)
        sub: GuardInfo | None = None
        for m, dep in param_deps(self.index, mod, fn):
            info = self.of_depends(m, dep, depth + 1)
            if info is not None and (sub is None or AUTH_STRENGTH[info.kind] > AUTH_STRENGTH[sub.kind]):
                sub = info
        # 2. What its body does
        ev = body_evidence(fn)
        verify, verify_proof, rejects = ev.verify, ev.verify_proof, ev.rejects
        reads_credentials, role_check, api_key_check = ev.reads_credentials, ev.role_check, ev.api_key_check
        chain = [here, *(sub.chain if sub else [])]
        login = (sub is not None and sub.kind in ("login", "role")) or verify is not None or (
            reads_credentials and rejects)
        if DENY_NAME.search(name) and rejects:
            return GuardInfo("deny_all", f"{name} always rejects", "medium", chain)
        if role_check and (login or rejects):
            proof = f"{name} checks a role/permission and rejects with 403"
            base_proof = sub.proof if sub else verify_proof
            return GuardInfo("role", f"{proof}; identity from {base_proof or 'the request'}",
                             "high" if login else "medium",
                             chain, verify if verify is not None else (sub.verifies_token if sub else None))
        if sub is not None and sub.kind in ("login", "role", "deny_all"):
            # Our own verify/decode evidence wins over what the scheme says (a scheme only fetches the token).
            proof = f"{sub.proof} + {verify_proof}" if verify_proof else sub.proof
            return GuardInfo(sub.kind, proof, sub.confidence, chain,
                             verify if verify is not None else sub.verifies_token)
        if verify is not None:
            return GuardInfo("login", verify_proof, "high", chain, verify)
        if api_key_check and rejects:
            return GuardInfo("api_key", f"{name} compares an API key and rejects with 401/403", "high", chain)
        if sub is not None and sub.kind == "api_key":
            return GuardInfo("api_key", sub.proof, sub.confidence, chain)
        if reads_credentials and rejects:
            return GuardInfo("login", f"{name} reads credentials and rejects with 401/403", "medium", chain)
        if AUTH_NAME.search(name):
            # Named like a login check, code readable, but no evidence it checks anything. Worth a human look.
            return GuardInfo("unknown", f"{name} is named like a login check, but no token/session check was found",
                             "low", chain)
        return None
