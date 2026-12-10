"""A small symbol table over a project's JS/TS files, built on tree-sitter, so names can be followed to code.

`app.get('/x', isLoggedIn, h)` only means something once `isLoggedIn` is followed through
`const isLoggedIn = sessionHandler.isLoggedInMiddleware` -> `new SessionHandler(db)` -> `require("./session")` ->
`this.isLoggedInMiddleware = (req, res, next) => {...}`. This module does that following: lazily, cycle-proof,
depth-limited, and without running anything. It understands CommonJS (require / module.exports / exports.x) and
ES modules (import / export), which between them cover real Express code.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cache

import tree_sitter as ts
import tree_sitter_javascript as tsjs
import tree_sitter_typescript as tsts

from scanner.shared.appmodel import ParseIssue

MAX_DEPTH = 12
MAX_FILE_BYTES = 2_000_000          # bigger "source" files are bundles / generated code, not app routing
Reader = Callable[[str], str | None]
Node = ts.Node

JS_EXTS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
_FUNCS = frozenset({"function_declaration", "function_expression", "arrow_function", "function",
                    "generator_function_declaration", "method_definition"})
_DECL_STMTS = frozenset({"lexical_declaration", "variable_declaration"})


@cache
def language(ext: str) -> ts.Language:
    if ext == ".tsx":
        return ts.Language(tsts.language_tsx())
    if ext in (".ts", ".mts", ".cts"):
        return ts.Language(tsts.language_typescript())
    return ts.Language(tsjs.language())


@cache
def parser(ext: str) -> ts.Parser:
    return ts.Parser(language(ext))


def ext_of(path: str) -> str:
    dot = path.rfind(".")
    return path[dot:].lower() if dot != -1 else ""


def text(node: Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


def string_value(node: Node | None) -> str | None:
    """'x' / "x" / `x` (no ${} inside) -> x; anything else -> None."""
    if node is None:
        return None
    if node.type == "string":
        return "".join(text(c) for c in node.named_children if c.type in ("string_fragment", "escape_sequence"))
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.named_children):
            return None
        return text(node)[1:-1]
    return None


def unwrap(node: Node | None) -> Node | None:
    """Look through `(x)`, `x as T`, `x!`, `<T>x`, `await x`: they don't change what x is."""
    while node is not None and node.type in ("parenthesized_expression", "as_expression", "non_null_expression",
                                             "type_assertion", "satisfies_expression", "await_expression"):
        nxt = node.named_children[0] if node.named_children else None
        if nxt is None:
            break
        node = nxt
    return node


@dataclass
class JsModule:
    path: str
    root: Node
    decls: dict[str, Node] = field(default_factory=dict)                      # name -> value / function / class
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)         # local -> (specifier, name|*|default)
    exports: dict[str, Node] = field(default_factory=dict)                    # exported name -> node
    reexports: dict[str, tuple[str, str]] = field(default_factory=dict)       # `export { a as b } from './x'`
    star_reexports: list[str] = field(default_factory=list)                   # `export * from './x'`
    default: Node | None = None                                               # ESM `export default X`
    cjs: Node | None = None                                                   # CommonJS `module.exports = X`

    @property
    def dir(self) -> str:
        return self.path.rsplit("/", 1)[0] if "/" in self.path else ""


@dataclass
class JsSym:
    """What a name turned out to mean. `node` None + `namespace` set = a whole module (`import * as x`)."""

    module: JsModule
    node: Node | None
    name: str
    namespace: bool = False

    @property
    def line(self) -> int:
        return (self.node.start_point.row if self.node is not None else 0) + 1


def _require_spec(node: Node | None) -> str | None:
    """`require('x')` -> 'x'."""
    node = unwrap(node)
    if node is None or node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    if fn is None or text(fn) != "require":
        return None
    args = node.child_by_field_name("arguments")
    first = args.named_children[0] if args is not None and args.named_children else None
    return string_value(first)


def require_of(node: Node | None) -> tuple[str, str] | None:
    """`require('x')` -> ('x', 'module'); `require('x').y` -> ('x', 'y'). 'module' = whatever module.exports is."""
    node = unwrap(node)
    if node is None:
        return None
    if (spec := _require_spec(node)) is not None:
        return (spec, "module")
    if node.type == "member_expression":
        prop = node.child_by_field_name("property")
        spec = _require_spec(node.child_by_field_name("object"))
        if spec is not None and prop is not None:
            return (spec, text(prop))
    return None


def _declare(mod: JsModule, decl: Node) -> list[str]:
    """Record a `const/let/var` declaration; return the names it binds."""
    names = []
    for d in decl.named_children:
        if d.type != "variable_declarator":
            continue
        name, value = d.child_by_field_name("name"), d.child_by_field_name("value")
        if name is None:
            continue
        req = require_of(value)
        if name.type == "identifier":
            if req is not None:
                mod.imports[text(name)] = req
            elif value is not None:
                mod.decls[text(name)] = value
            names.append(text(name))
        elif name.type == "object_pattern" and req is not None:     # const { a, b: c } = require('x')
            for prop in name.named_children:
                if prop.type == "shorthand_property_identifier_pattern":
                    mod.imports[text(prop)] = (req[0], text(prop))
                    names.append(text(prop))
                elif prop.type == "pair_pattern":
                    k, v = prop.child_by_field_name("key"), prop.child_by_field_name("value")
                    if k is not None and v is not None and v.type == "identifier":
                        mod.imports[text(v)] = (req[0], text(k))
                        names.append(text(v))
        elif name.type in ("object_pattern", "array_pattern") and value is not None:
            # Auth.js: `export const { handlers: { GET, POST }, auth } = NextAuth(config)`. Each name is bound to
            # the value it was destructured from: enough to know where `auth` / `GET` come from.
            for bound in pattern_names(name):
                mod.decls[bound] = value
                names.append(bound)
    return names


def pattern_names(pattern: Node) -> list[str]:
    """Every name a destructuring pattern binds (`{ a, b: { c }, ...d }` -> a, c, d)."""
    out: list[str] = []
    stack = [pattern]
    while stack:
        n = stack.pop()
        if n.type in ("shorthand_property_identifier_pattern", "identifier"):
            out.append(text(n))
        elif n.type == "pair_pattern":
            v = n.child_by_field_name("value")
            if v is not None:
                stack.append(v)
        elif n.type == "assignment_pattern":
            left = n.child_by_field_name("left")
            if left is not None:
                stack.append(left)
        elif n.type in ("object_pattern", "array_pattern", "rest_pattern", "object_assignment_pattern"):
            stack.extend(reversed(n.named_children))
    return out


def _assignment(mod: JsModule, expr: Node) -> None:
    """module.exports = X / module.exports.x = X / exports.x = X."""
    left, right = expr.child_by_field_name("left"), expr.child_by_field_name("right")
    if left is None or right is None:
        return
    lt = text(left).replace(" ", "")
    if lt == "module.exports":
        right = unwrap(right) or right
        req = require_of(right)
        if req is not None and req[1] == "module":
            mod.star_reexports.append(req[0])
            return
        mod.cjs = right
        if right.type == "object":
            for prop in right.named_children:
                if prop.type == "shorthand_property_identifier":
                    mod.exports[text(prop)] = prop
                elif prop.type == "pair":
                    k, v = prop.child_by_field_name("key"), prop.child_by_field_name("value")
                    if k is not None and v is not None:
                        mod.exports[text(k).strip("'\"")] = v
    elif lt.startswith(("module.exports.", "exports.")):
        mod.exports[lt.rsplit(".", 1)[1]] = right


def _collect(mod: JsModule) -> None:
    for st in mod.root.named_children:
        exported = False
        if st.type == "export_statement":
            exported = True
            src = string_value(st.child_by_field_name("source"))
            decl = st.child_by_field_name("declaration")
            value = st.child_by_field_name("value")
            if decl is not None:
                if any(c.type == "default" for c in st.children):     # export default function Page() {}
                    mod.default = decl
                st = decl
            elif value is not None:                                   # export default <expr>
                mod.default = value
                continue
            else:
                for c in st.named_children:
                    if c.type == "export_clause":
                        for spec in c.named_children:
                            n, a = spec.child_by_field_name("name"), spec.child_by_field_name("alias")
                            if n is None:
                                continue
                            out = text(a or n)
                            if src is not None:
                                mod.reexports[out] = (src, text(n))
                            elif text(n) in mod.decls:
                                mod.exports[out] = mod.decls[text(n)]
                            else:
                                mod.reexports[out] = ("", text(n))     # export { imported } -> resolve by name
                    elif c.type in ("function_declaration", "class_declaration", "identifier") and \
                            "default" in text(st)[:20]:
                        mod.default = c
                if src is not None and not any(c.type == "export_clause" for c in st.named_children):
                    mod.star_reexports.append(src)
                continue
        if st.type in _DECL_STMTS:
            for declared in _declare(mod, st):
                if exported and declared in mod.decls:
                    mod.exports[declared] = mod.decls[declared]
        elif st.type in ("function_declaration", "generator_function_declaration", "class_declaration",
                         "abstract_class_declaration"):
            name = st.child_by_field_name("name")
            if name is not None:
                mod.decls[text(name)] = st
                if exported:
                    mod.exports[text(name)] = st
        elif st.type == "import_statement":
            src = string_value(st.child_by_field_name("source"))
            if src is None:
                continue
            for c in st.named_children:
                if c.type != "import_clause":
                    continue
                for part in c.named_children:
                    if part.type == "identifier":
                        mod.imports[text(part)] = (src, "default")
                    elif part.type == "namespace_import":
                        ident = next((x for x in part.named_children if x.type == "identifier"), None)
                        if ident is not None:
                            mod.imports[text(ident)] = (src, "*")
                    elif part.type == "named_imports":
                        for spec in part.named_children:
                            n, a = spec.child_by_field_name("name"), spec.child_by_field_name("alias")
                            if n is not None:
                                mod.imports[text(a or n)] = (src, text(n))
        elif st.type == "expression_statement":
            e = unwrap(st.named_children[0]) if st.named_children else None
            if e is not None and e.type == "assignment_expression":
                _assignment(mod, e)


@dataclass(frozen=True)
class Alias:
    """One tsconfig/jsconfig `paths` entry: inside `scope` (the config's folder), `@/x` -> `<target>x`."""

    scope: str                   # "" = whole repo
    prefix: str                  # "@/"  (or the full name for an exact alias like "@lib")
    targets: tuple[str, ...]     # repo-relative folder prefixes, e.g. ("", "src/")
    exact: bool = False


class JsIndex:
    def __init__(self, js_files: list[str], read: Reader, aliases: list[Alias] | None = None) -> None:
        self.read = read
        self.files = set(js_files)
        self.modules: dict[str, JsModule | None] = {}
        self.issues: list[ParseIssue] = []
        self._texts: dict[str, str | None] = {}
        # Most specific config first (a sub-project's tsconfig wins over the root one); longest prefix first.
        self.aliases = sorted(aliases or [], key=lambda a: (-len(a.scope), -len(a.prefix)))

    def text_of(self, path: str) -> str | None:
        if path not in self._texts:
            self._texts[path] = self.read(path)
        return self._texts[path]

    def module(self, path: str) -> JsModule | None:
        if path in self.modules:
            return self.modules[path]
        self.modules[path] = None
        src = self.text_of(path)
        self._texts.pop(path, None)
        if src is None:
            self.issues.append(ParseIssue(path=path, reason="could not read file"))
            return None
        data = src.encode("utf-8", errors="replace")
        if len(data) > MAX_FILE_BYTES:
            self.issues.append(ParseIssue(path=path, reason="too large to analyze (likely bundled/generated)"))
            return None
        root = parser(ext_of(path)).parse(data).root_node
        mod = JsModule(path=path, root=root)
        _collect(mod)
        self.modules[path] = mod
        return mod

    # ---------------------------------------------------------------- specifiers -> files
    def file_for(self, spec: str, near: JsModule) -> str | None:
        """'./session' -> 'app/routes/session.js'; '@/lib/auth' -> 'lib/auth.ts' through tsconfig `paths`.
        Packages (no leading . or /, no matching alias) are not ours -> None."""
        if not spec.startswith((".", "/")):
            return self._aliased(spec, near.path)
        return self._resolve(near.dir.split("/") if near.dir else [], spec)

    def _aliased(self, spec: str, from_path: str) -> str | None:
        for a in self.aliases:
            if a.scope and not from_path.startswith(a.scope + "/"):
                continue
            if a.exact:
                if spec != a.prefix:
                    continue
                rest = ""
            elif spec.startswith(a.prefix):
                rest = spec[len(a.prefix):]
            else:
                continue
            for t in a.targets:
                found = self._resolve([p for p in t.split("/") if p], rest) if rest or a.exact else None
                if found is None and a.exact:
                    found = self._resolve([], t)
                if found is not None:
                    return found
        return None

    def _resolve(self, parts: list[str], spec: str) -> str | None:
        parts = list(parts)
        for seg in spec.split("/"):
            if seg in ("", "."):
                continue
            if seg == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(seg)
        stem = "/".join(parts)
        if stem in self.files:
            return stem
        base = stem[: -len(ext_of(stem))] if ext_of(stem) in (".js", ".mjs", ".cjs") else stem  # TS imports './x.js'
        for cand in [base + e for e in JS_EXTS] + [f"{stem}/index{e}" for e in JS_EXTS]:
            if cand in self.files:
                return cand
        return None

    # ---------------------------------------------------------------- resolving
    def export(self, mod: JsModule, name: str, depth: int = 0) -> JsSym | None:
        if depth > MAX_DEPTH:
            return None
        if name == "*":
            return JsSym(mod, None, mod.path, namespace=True)
        if name in ("module", "default"):
            # require('x') gets module.exports; `import x from` gets export default, or module.exports (interop)
            value = (mod.cjs or mod.default) if name == "module" else (mod.default or mod.cjs)
            if value is not None:
                return self.follow(JsSym(mod, value, name), depth + 1)
            return JsSym(mod, None, mod.path, namespace=True)
        if name in mod.exports:
            return self.follow(JsSym(mod, mod.exports[name], name), depth + 1)
        if name in mod.reexports:
            spec, orig = mod.reexports[name]
            if spec == "":
                return self.resolve_name(mod, orig, depth + 1)
            path = self.file_for(spec, mod)
            target = self.module(path) if path else None
            return self.export(target, orig, depth + 1) if target else None
        if mod.cjs is not None and mod.cjs.type in ("object", "identifier"):    # module.exports = { a, b }
            base = self.follow(JsSym(mod, mod.cjs, "module"), depth + 1)
            if base is not None and base.node is not None and base.node.type == "object":
                return self.member(base, name, depth + 1)
        for spec in mod.star_reexports:
            path = self.file_for(spec, mod)
            target = self.module(path) if path else None
            if target is not None and target is not mod and (found := self.export(target, name, depth + 1)):
                return found
        return None

    def follow(self, sym: JsSym, depth: int = 0) -> JsSym:
        """Follow plain aliases: `module.exports = router` -> the `router` declaration."""
        node = unwrap(sym.node)
        if node is not None and node.type in ("identifier", "shorthand_property_identifier") and depth < MAX_DEPTH:
            found = self.resolve_name(sym.module, text(node), depth + 1)
            if found is not None:
                return found
        if node is not None and node is not sym.node:
            return JsSym(sym.module, node, sym.name, sym.namespace)
        return sym

    def resolve_name(self, mod: JsModule, name: str, depth: int = 0, scope: Node | None = None) -> JsSym | None:
        """A name as seen from `scope` (a node inside mod): nearest enclosing declaration, then module level."""
        if depth > MAX_DEPTH:
            return None
        if scope is not None:
            local = find_local(scope, name)
            if local is not None:
                if local.type == "__param__":
                    return JsSym(mod, local, name)
                req = require_of(local)
                if req is not None:
                    return self._import(mod, req, name, depth)
                return self.follow(JsSym(mod, local, name), depth + 1)
        if name in mod.decls:
            return self.follow(JsSym(mod, mod.decls[name], name), depth + 1)
        if name in mod.imports:
            return self._import(mod, mod.imports[name], name, depth)
        return None

    def _import(self, mod: JsModule, imp: tuple[str, str], name: str, depth: int) -> JsSym | None:
        spec, what = imp
        path = self.file_for(spec, mod)
        target = self.module(path) if path else None
        if target is None:
            return None
        return self.export(target, what, depth + 1)

    def resolve_expr(self, mod: JsModule, node: Node | None, depth: int = 0) -> JsSym | None:
        node = unwrap(node)
        if node is None or depth > MAX_DEPTH:
            return None
        if node.type == "identifier":
            return self.resolve_name(mod, text(node), depth + 1, scope=node)
        if node.type == "member_expression":
            base = self.resolve_expr(mod, node.child_by_field_name("object"), depth + 1)
            prop = node.child_by_field_name("property")
            if base is None or prop is None:
                return None
            return self.member(base, text(prop), depth + 1)
        if (req := require_of(node)) is not None:
            return self._import(mod, req, req[1], depth + 1)
        return None

    def member(self, base: JsSym, attr: str, depth: int = 0) -> JsSym | None:
        if depth > MAX_DEPTH:
            return None
        if base.namespace or base.node is None:
            return self.export(base.module, attr, depth + 1)
        node = unwrap(base.node)
        if node is None:
            return None
        if node.type == "object":
            for prop in node.named_children:
                if prop.type == "pair" and text(prop.child_by_field_name("key")).strip("'\"") == attr:
                    return self.follow(JsSym(base.module, prop.child_by_field_name("value"), attr), depth + 1)
                if prop.type == "shorthand_property_identifier" and text(prop) == attr:
                    return self.resolve_name(base.module, attr, depth + 1)
                if prop.type == "method_definition" and text(prop.child_by_field_name("name")) == attr:
                    return JsSym(base.module, prop, attr)
            return None
        if node.type == "new_expression":                     # new SessionHandler(db).isLoggedInMiddleware
            ctor = self.resolve_expr(base.module, node.child_by_field_name("constructor"), depth + 1)
            return self.instance_member(ctor, attr, depth + 1) if ctor else None
        if node.type in ("class_declaration", "class", "function_declaration", "function_expression",
                         "arrow_function", "function"):
            return self.instance_member(base, attr, depth + 1)   # static members / methods: same lookup
        return None

    def instance_member(self, cls: JsSym, attr: str, depth: int = 0) -> JsSym | None:
        """A method on a class, or `this.attr = ...` inside a constructor function / class constructor."""
        node = cls.node
        if node is None or depth > MAX_DEPTH:
            return None
        body = node.child_by_field_name("body")
        if body is None:
            return None
        if node.type in ("class_declaration", "class", "abstract_class_declaration"):
            for m in body.named_children:
                if m.type == "method_definition" and text(m.child_by_field_name("name")) == attr:
                    return JsSym(cls.module, m, attr)
                if m.type in ("public_field_definition", "field_definition") and \
                        text(m.child_by_field_name("name") or m.child_by_field_name("property")) == attr:
                    return self.follow(JsSym(cls.module, m.child_by_field_name("value"), attr), depth + 1)
        # `this.attr = value` anywhere in the body (constructor functions, class constructors)
        stack = [body]
        while stack:
            n = stack.pop()
            if n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                if left is not None and left.type == "member_expression" and \
                        text(left.child_by_field_name("object")) == "this" and \
                        text(left.child_by_field_name("property")) == attr:
                    return self.follow(JsSym(cls.module, n.child_by_field_name("right"), attr), depth + 1)
            if n.type in ("class_declaration", "class") and n is not node:
                continue
            stack.extend(n.named_children)
        return None


_BLOCKS: dict[tuple[int, int, int], tuple[Node, dict[str, Node | None]]] = {}


def _block_decls(block: Node) -> dict[str, Node | None]:
    """name -> declared value for one `{ ... }` block, built once per block (Juice Shop's server.ts has one function
    body with hundreds of statements; rescanning it per lookup was 10% of the map time)."""
    key = (block.id, block.start_byte, block.end_byte)
    hit = _BLOCKS.get(key)
    if hit is not None and hit[0] == block:
        return hit[1]
    decls: dict[str, Node | None] = {}
    for st in block.named_children:
        if st.type in _DECL_STMTS:
            for d in st.named_children:
                if d.type == "variable_declarator":
                    n = text(d.child_by_field_name("name"))
                    decls.setdefault(n, d.child_by_field_name("value"))
        elif st.type == "function_declaration":
            decls.setdefault(text(st.child_by_field_name("name")), st)
    if len(_BLOCKS) > 50_000:
        _BLOCKS.clear()
    _BLOCKS[key] = (block, decls)
    return decls


def find_local(node: Node, name: str) -> Node | None:
    """Nearest declaration of `name` in the blocks/functions enclosing `node` (module level excluded).
    Parameters come back as a synthetic marker so callers know the name is a parameter."""
    cur = node.parent
    while cur is not None and cur.type != "program":
        if cur.type == "statement_block":
            decls = _block_decls(cur)
            if name in decls:
                return decls[name]
        elif cur.type in _FUNCS:
            params = cur.child_by_field_name("parameters") or cur.child_by_field_name("parameter")
            if params is not None and _binds(params, name):
                return _ParamMarker(cur, name)  # type: ignore[return-value]
        cur = cur.parent
    return None


def _binds(params: Node, name: str) -> bool:
    if params.type == "identifier":
        return text(params) == name
    for p in params.named_children:
        target = p.child_by_field_name("pattern") or p
        if target.type == "identifier" and text(target) == name:
            return True
        if p.type == "identifier" and text(p) == name:
            return True
    return False


class _ParamMarker:
    """Stands in for a Node when a name is a function parameter (`(app, db) => { app.get(...) }`)."""

    type = "__param__"

    def __init__(self, fn: Node, name: str) -> None:
        self.fn = fn
        self.name = name
        self.start_point = fn.start_point
        self.start_byte = fn.start_byte
        self.text = name.encode()
        self.named_children: list[Node] = []
        self.parent = fn

    def child_by_field_name(self, _name: str) -> None:
        return None
