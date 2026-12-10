"""Feature 8, Python: the same recognisers as js_auth.py, on Python's syntax tree.

  hashlib.md5(password.encode()).hexdigest()                 -> weak_password_hash
  jwt.encode(payload, "secret", algorithm="HS256")           -> jwt_weak_secret
  response.set_cookie("session", token)                      -> cookie_flags (Starlette: httponly / secure off)
  code = "".join(random.choices(string.digits, k=6))         -> weak_random
"""

from __future__ import annotations

import ast
import re

from scanner.engine.appmodel.pyguards import dotted_text
from scanner.engine.appmodel.python_index import PyIndex, PyModule
from scanner.engine.session import words as W
from scanner.shared.appmodel import AuthIssue
from scanner.shared.findings import Location
from scanner.shared.redact import mask

_WEAK = re.compile(r"^hashlib\.(md5|sha1|sha224|sha256|sha512|blake2b|blake2s)$|^(md5|sha1|sha256)$")
_RANDOM = re.compile(r"^random\.(random|randint|randrange|choice|choices|sample|getrandbits|shuffle|uniform)$")
_LOG = re.compile(r"^(?:logging|logger|log|_logger|LOGGER|self\.logger|app\.logger)\.(?:debug|info|warning|warn|"
                  r"error|exception|critical|log)$|^print$")
_PW_CHECK = re.compile(r"verify_password|checkpw|pwd_context\.verify|password_hash\.verify|\.verify\(|"
                       r"check_password_hash|check_password")


def _names(e: ast.AST) -> list[str]:
    out = []
    for n in ast.walk(e):
        if isinstance(n, ast.Name):
            out.append(n.id)
        elif isinstance(n, ast.Attribute):
            out.append(n.attr)
    return out


def _has_password(e: ast.AST) -> bool:
    return any(W.is_password_name(n) for n in _names(e))


def _flag_off(v: ast.expr | None) -> bool:
    """Starlette's set_cookie: httponly / secure default to False. `secure=settings.X` counts as set."""
    if v is None:
        return True
    return isinstance(v, ast.Constant) and v.value is not True


def _loc(mod: PyModule, node: ast.AST) -> Location:
    return Location(path=mod.path, line=getattr(node, "lineno", None))


class PyAuth:
    def __init__(self, index: PyIndex) -> None:
        self.index = index

    def run(self, files: list[str]) -> list[AuthIssue]:
        out: list[AuthIssue] = []
        checks: list[Location] = []
        limiter = False
        for path in files:
            src = self.index.text(path)
            if src is None:
                continue
            if W.LIMITER_PACKAGES.search(" ".join(re.findall(r"^\s*(?:from|import)\s+([\w.]+)", src, re.M))) or \
                    re.search(r"^\s*(?:def|class)\s+\w*(?:rate_?limit|limiter|throttl)", src, re.M | re.I):
                limiter = True
            if not re.search(r"password|passwd|jwt|cookie|random|hashlib|logging|logger|print\(", src, re.I):
                continue
            mod = self.index.module(path)
            if mod is None:
                continue
            for node in ast.walk(mod.tree):
                if isinstance(node, ast.Call):
                    out += self._call(mod, node)
                    name = dotted_text(node.func)
                    if _PW_CHECK.search(name + "(") and any(_has_password(a) for a in node.args):
                        checks.append(_loc(mod, node))
                elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                    out += self._assign(mod, node)
                elif isinstance(node, ast.Compare):
                    out += self._compare(mod, node)
        if checks and not limiter:
            out.append(AuthIssue(rule="no_rate_limit", location=checks[0],
                                 detail="the app checks passwords itself and has no rate limiting",
                                 evidence=f"password check at {checks[0].path}:{checks[0].line}; no limiter package "
                                          "or limiter code found", related=checks[1:6]))
        return out

    def _call(self, mod: PyModule, call: ast.Call) -> list[AuthIssue]:
        name = dotted_text(call.func)
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        out: list[AuthIssue] = []
        # weak password hash
        if (m := _WEAK.match(name)) is not None and call.args and _has_password(call.args[0]):
            algo = m.group(1) or m.group(2)
            out.append(AuthIssue(rule="weak_password_hash", location=_loc(mod, call), level=algo,
                                 detail=f"passwords hashed with {algo} (fast, unsalted)",
                                 evidence=f"{name}({dotted_text(call.args[0])[:50]})"))
        # plaintext storage: User(password=body.password)
        pw = kw.get("password")
        if pw is not None and isinstance(pw, (ast.Name, ast.Attribute)) and _has_password(pw) and \
                self._is_table(mod, call.func):
            out.append(AuthIssue(rule="plaintext_password", location=_loc(mod, call),
                                 detail="the password is stored as received (not hashed)",
                                 evidence=f"{name}(password={dotted_text(pw)[:40]})"))
        # JWT key and algorithms
        if re.fullmatch(r"(?:jwt|jose\.jwt|pyjwt)\.(?:encode|decode)", name) and len(call.args) >= 2:
            lit = self._literal(mod, call.args[1])
            if lit is not None and lit[0] and "KEY-----" not in lit[0]:
                weak = W.weak_secret(lit[0])
                out.append(AuthIssue(
                    rule="jwt_weak_secret", location=self._decl(mod, call.args[1]) or _loc(mod, call),
                    level="weak" if weak else "strong", related=[_loc(mod, call)],
                    detail=("the JWT signing key falls back to a literal when the environment variable is missing"
                            if lit[1] else "the JWT signing key is written in the code") +
                    (" and is easy to guess" if weak else ""),
                    evidence=f"key {mask(lit[0])}" + (" (fallback)" if lit[1] else "")))
            algs = kw.get("algorithms")
            if name.endswith("decode") and algs is not None and re.search(r"['\"]none['\"]", dotted_text(algs), re.I):
                out.append(AuthIssue(rule="jwt_algorithm", location=_loc(mod, call), level="none",
                                     detail="the verifier accepts unsigned tokens (algorithm 'none')",
                                     evidence=dotted_text(algs)[:60]))
        # cookies: response.set_cookie("session", ...)
        if name.endswith("set_cookie"):
            key = kw.get("key", call.args[0] if call.args else None)
            cname = key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else None
            if cname is not None and W.SESSION_COOKIE.search(cname):
                missing = [flag for flag, arg in (("httpOnly", "httponly"), ("secure", "secure"))
                           if _flag_off(kw.get(arg))]
                if missing:
                    out.append(AuthIssue(rule="cookie_flags", location=_loc(mod, call), level=",".join(missing),
                                         detail=f"the {cname} cookie is set without {' and '.join(missing)}",
                                         evidence=dotted_text(call)[:120]))
        # passwords in logs
        if _LOG.match(name) and any(_has_password(a) for a in [*call.args, *kw.values()]):
            out.append(AuthIssue(rule="password_in_logs", location=_loc(mod, call),
                                 detail="a password is written to the log", evidence=dotted_text(call)[:100]))
        return out

    def _assign(self, mod: PyModule, node: ast.Assign | ast.AnnAssign) -> list[AuthIssue]:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        value = node.value
        if value is None:
            return []
        names = [t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else "" for t in targets]
        kind = next((k for n in names if n and (k := W.token_kind(n)) is not None), None)
        if kind is None:
            return []
        for n in ast.walk(value):
            if isinstance(n, ast.Call) and _RANDOM.match(dotted_text(n.func)):
                return [AuthIssue(rule="weak_random", location=_loc(mod, node), level=kind,
                                  detail=f"'{names[0]}' is made with Python's random module, which can be predicted",
                                  evidence=dotted_text(value)[:100])]
        return []

    def _is_table(self, mod: PyModule, func: ast.expr) -> bool:
        """A database model (SQLModel `table=True`, SQLAlchemy Base, Django / Mongo document), not an input schema."""
        sym = self.index.resolve_expr(mod, func)
        node = sym.node if sym is not None else None
        if not isinstance(node, ast.ClassDef):
            return False
        if any(k.arg == "table" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
            return True
        return any(re.search(r"\bBase\b|DeclarativeBase|db\.Model|models\.Model|Document|^Model$", dotted_text(b))
                   for b in node.bases)

    def _compare(self, mod: PyModule, node: ast.Compare) -> list[AuthIssue]:
        if len(node.comparators) != 1 or not isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            return []
        sides = [node.left, node.comparators[0]]
        texts = [dotted_text(s) for s in sides]
        stored = [t for t in texts if re.search(r"\w\.password$", t)]
        given = [s for s, t in zip(sides, texts, strict=True) if t not in stored and _has_password(s)]
        if stored and given and isinstance(given[0], (ast.Name, ast.Attribute)):
            return [AuthIssue(rule="plaintext_password", location=_loc(mod, node),
                              detail="the stored password is compared with the typed one as plain text",
                              evidence=dotted_text(node)[:100])]
        return []

    def _literal(self, mod: PyModule, e: ast.AST, depth: int = 0) -> tuple[str, bool] | None:
        if depth > 3:
            return None
        if isinstance(e, ast.Constant) and isinstance(e.value, str):
            return e.value, False
        if isinstance(e, ast.Call) and re.fullmatch(r"os\.(?:getenv|environ\.get)", dotted_text(e.func)) and \
                len(e.args) >= 2 and isinstance(e.args[1], ast.Constant) and isinstance(e.args[1].value, str):
            return e.args[1].value, True
        if isinstance(e, ast.BoolOp) and isinstance(e.op, ast.Or) and isinstance(e.values[-1], ast.Constant) and \
                isinstance(e.values[-1].value, str):
            return e.values[-1].value, True
        if isinstance(e, (ast.Name, ast.Attribute)):
            sym = self.index.resolve_expr(mod, e)
            node = sym.node if sym is not None else None
            if isinstance(node, ast.AST) and not isinstance(node, (ast.FunctionDef, ast.ClassDef,
                                                                     ast.AsyncFunctionDef, ast.Module)) and \
                    sym is not None:
                return self._literal(sym.module, node, depth + 1)
        return None

    def _decl(self, mod: PyModule, e: ast.AST) -> Location | None:
        if not isinstance(e, (ast.Name, ast.Attribute)):
            return None
        sym = self.index.resolve_expr(mod, e)
        if sym is None or sym.node is None:
            return None
        return Location(path=sym.module.path, line=sym.line)
