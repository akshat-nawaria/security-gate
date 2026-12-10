"""A small symbol table over a project's Python files, so names can be followed to what they mean.

`current_user: CurrentUser` means nothing on its own; following `CurrentUser` through `from app.api.deps import
CurrentUser` to `Annotated[User, Depends(get_current_user)]` and then to `def get_current_user(...)` is what tells us
the route needs a login. This module does that following, lazily (a file is parsed only when something needs it) and
safely (cycle-proof, depth-limited, never imports or runs the code).
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass, field

from scanner.shared.appmodel import ParseIssue

MAX_DEPTH = 12
Reader = Callable[[str], str | None]


@dataclass
class PyModule:
    path: str                                  # repo path, e.g. "backend/app/api/deps.py"
    tree: ast.Module
    defs: dict[str, ast.AST] = field(default_factory=dict)        # name -> FunctionDef / ClassDef / assigned value
    def_lines: dict[str, int] = field(default_factory=dict)
    imports: dict[str, tuple[str, str | None, int]] = field(default_factory=dict)  # local -> (target, attr, level)
    _parents: dict[int, ast.AST] | None = None

    @property
    def package_dir(self) -> str:
        return self.path.rsplit("/", 1)[0] if "/" in self.path else ""

    def parent_of(self, node: ast.AST) -> ast.AST | None:
        if self._parents is None:
            self._parents = {}
            for parent in ast.walk(self.tree):
                for child in ast.iter_child_nodes(parent):
                    self._parents[id(child)] = parent
        return self._parents.get(id(node))

    def under_condition(self, node: ast.AST) -> bool:
        """Is this statement inside an `if` / `try` (e.g. a router included only in local development)?"""
        cur = self.parent_of(node)
        while cur is not None and not isinstance(cur, ast.Module):
            if isinstance(cur, (ast.If, ast.Try, ast.IfExp, ast.Match)):
                return True
            cur = self.parent_of(cur)
        return False


@dataclass
class Sym:
    """What a name turned out to mean: a function, a class, an assigned value, or a whole module."""

    module: PyModule
    node: ast.AST
    name: str

    @property
    def line(self) -> int:
        return getattr(self.node, "lineno", 1)


def _collect(mod: PyModule, body: list[ast.stmt]) -> None:
    for st in body:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            mod.defs[st.name] = st
            mod.def_lines[st.name] = st.lineno
        elif isinstance(st, ast.Assign) and st.value is not None:
            for t in st.targets:
                if isinstance(t, ast.Name):
                    mod.defs[t.id] = st.value
                    mod.def_lines[t.id] = st.lineno
        elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
            mod.defs[st.target.id] = st.value
            mod.def_lines[st.target.id] = st.lineno
        elif isinstance(st, ast.TypeAlias) and isinstance(st.name, ast.Name):   # `type CurrentUser = Annotated[...]`
            mod.defs[st.name.id] = st.value
            mod.def_lines[st.name.id] = st.lineno
        elif isinstance(st, ast.Import):
            for a in st.names:
                local = a.asname or a.name.split(".")[0]
                mod.imports[local] = (a.name if a.asname else a.name.split(".")[0], None, 0)
        elif isinstance(st, ast.ImportFrom):
            for a in st.names:
                if a.name != "*":
                    mod.imports[a.asname or a.name] = (st.module or "", a.name, st.level)
        elif isinstance(st, (ast.If, ast.Try)):                     # conditional imports / definitions
            _collect(mod, st.body)
            _collect(mod, st.orelse)
            if isinstance(st, ast.Try):
                for h in st.handlers:
                    _collect(mod, h.body)


class PyIndex:
    def __init__(self, py_files: list[str], read: Reader) -> None:
        self.read = read
        self.files = set(py_files)
        self.modules: dict[str, PyModule | None] = {}
        self.issues: list[ParseIssue] = []
        self._texts: dict[str, str | None] = {}
        # dotted suffix -> candidate paths ("api.deps" -> ["backend/app/api/deps.py"])
        self._by_suffix: dict[str, list[str]] = {}
        for p in py_files:
            parts = p[:-3].split("/")
            if parts[-1] == "__init__":
                parts = parts[:-1]
            for i in range(len(parts)):
                self._by_suffix.setdefault(".".join(parts[i:]), []).append(p)

    # ---------------------------------------------------------------- loading
    def text(self, path: str) -> str | None:
        if path not in self._texts:
            self._texts[path] = self.read(path)
        return self._texts[path]

    def module(self, path: str) -> PyModule | None:
        if path in self.modules:
            return self.modules[path]
        self.modules[path] = None  # mark first: a parse that recurses into itself can't loop
        text = self.text(path)
        self._texts.pop(path, None)  # parsed now; the text isn't needed again
        if text is None:
            self.issues.append(ParseIssue(path=path, reason="could not read file"))
            return None
        try:
            tree = ast.parse(text, filename=path)
        except SyntaxError as e:
            self.issues.append(ParseIssue(path=path, reason=f"syntax this Python can't parse: {e.msg}", line=e.lineno))
            return None
        except (RecursionError, MemoryError, ValueError):
            self.issues.append(ParseIssue(path=path, reason="too deeply nested or malformed to parse"))
            return None
        mod = PyModule(path=path, tree=tree)
        _collect(mod, tree.body)
        self.modules[path] = mod
        return mod

    def find_module(self, dotted: str, near: str) -> str | None:
        """Absolute import -> file. Several files can end with the same dotted name (two `utils.py`):
        pick the one sharing the longest folder prefix with the importing file."""
        cands = self._by_suffix.get(dotted)
        if not cands:
            return None
        if len(cands) == 1:
            return cands[0]

        def shared(p: str) -> int:
            a, b = p.split("/"), near.split("/")
            n = 0
            while n < min(len(a), len(b)) and a[n] == b[n]:
                n += 1
            return n

        return max(cands, key=lambda p: (shared(p), -len(p)))

    def _relative(self, mod: PyModule, target: str, level: int) -> str | None:
        base = mod.package_dir.split("/") if mod.package_dir else []
        if level > 1:
            base = base[: max(0, len(base) - (level - 1))]
        parts = [*base, *[t for t in target.split(".") if t]]
        stem = "/".join(parts)
        for cand in (stem + ".py", (stem + "/" if stem else "") + "__init__.py"):
            if cand in self.files:
                return cand
        return None

    def _module_file(self, mod: PyModule, target: str, level: int) -> str | None:
        return self._relative(mod, target, level) if level else self.find_module(target, mod.path)

    # ---------------------------------------------------------------- resolving
    def resolve_name(self, mod: PyModule, name: str, depth: int = 0) -> Sym | None:
        if depth > MAX_DEPTH:
            return None
        if name in mod.defs:
            return Sym(mod, mod.defs[name], name)
        if name not in mod.imports:
            return None
        target, attr, level = mod.imports[name]
        if attr is None:                                   # `import x.y as z` -> the module itself
            path = self._module_file(mod, target, level)
            m = self.module(path) if path else None
            return Sym(m, m.tree, name) if m else None
        # `from pkg import attr`: attr may be a submodule or a name defined in pkg
        sub = self._module_file(mod, f"{target}.{attr}" if target else attr, level)
        if sub is not None and (m := self.module(sub)) is not None:
            return Sym(m, m.tree, attr)
        path = self._module_file(mod, target, level)
        m = self.module(path) if path else None
        if m is None or m is mod:
            return None
        return self.resolve_name(m, attr, depth + 1)

    def resolve_expr(self, mod: PyModule, expr: ast.AST, depth: int = 0) -> Sym | None:
        """Name or dotted attribute -> what it refers to (`deps.get_current_user`, `settings.API_V1_STR`)."""
        if depth > MAX_DEPTH:
            return None
        if isinstance(expr, ast.Name):
            return self.resolve_name(mod, expr.id, depth + 1)
        if isinstance(expr, ast.Attribute):
            base = self.resolve_expr(mod, expr.value, depth + 1)
            if base is None:
                return None
            return self.member(base, expr.attr, depth + 1)
        return None

    def member(self, base: Sym, attr: str, depth: int = 0) -> Sym | None:
        node = base.node
        if isinstance(node, ast.Module):
            return self.resolve_name(base.module, attr, depth + 1)
        if isinstance(node, ast.Call):                     # `settings = Settings()` -> look in class Settings
            cls = self.resolve_expr(base.module, node.func, depth + 1)
            return self.member(cls, attr, depth + 1) if cls else None
        if isinstance(node, ast.ClassDef):
            for st in node.body:
                if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.target.id == attr:
                    return Sym(base.module, st.value, attr) if st.value is not None else None
                if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == attr for t in st.targets):
                    return Sym(base.module, st.value, attr)
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)) and st.name == attr:
                    return Sym(base.module, st, attr)
        return None

    def const_str(self, mod: PyModule, expr: ast.AST | None, depth: int = 0) -> str | None:
        """Best-effort constant string: literals, f-strings and `+` of constants, module constants, settings
        defaults. None when it depends on runtime values (the caller then shows the expression instead)."""
        if expr is None or depth > MAX_DEPTH:
            return None
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return expr.value
        if isinstance(expr, ast.JoinedStr):
            out = []
            for v in expr.values:
                if isinstance(v, ast.Constant):
                    out.append(str(v.value))
                elif isinstance(v, ast.FormattedValue) and (s := self.const_str(mod, v.value, depth + 1)) is not None:
                    out.append(s)
                else:
                    return None
            return "".join(out)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            a, b = self.const_str(mod, expr.left, depth + 1), self.const_str(mod, expr.right, depth + 1)
            return a + b if a is not None and b is not None else None
        if isinstance(expr, (ast.Name, ast.Attribute)):
            sym = self.resolve_expr(mod, expr, depth + 1)
            if sym is not None and isinstance(sym.node, ast.expr) and sym.node is not expr:
                return self.const_str(sym.module, sym.node, depth + 1)
        return None


def dotted(expr: ast.AST) -> str:
    """`a.b.c` -> "a.b.c"; anything else -> its source text (short)."""
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        return f"{dotted(expr.value)}.{expr.attr}"
    if isinstance(expr, ast.Call):
        return dotted(expr.func) + "()"
    try:
        return ast.unparse(expr)[:60]
    except (ValueError, RecursionError):
        return "?"


def call_name(node: ast.AST) -> str:
    """The last part of a call's name: `jwt.decode(...)` -> "decode", `Depends(x)` -> "Depends"."""
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""
