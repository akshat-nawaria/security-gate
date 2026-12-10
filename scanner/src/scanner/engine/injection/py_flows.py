"""Feature 7, Python (FastAPI): the same question as js_flows, on Python's own syntax tree.

  @router.get("/items/search")
  def search(q: str, session: SessionDep):                  <- source: a `str` query parameter
      stmt = text(f"SELECT * FROM item WHERE title LIKE '%{q}%'")   <- pasted into SQL text => injection.sql

Typed parameters are protection: `int`, `float`, `bool`, `UUID`, `Literal[...]`, an `Enum` class, `datetime`. A
pydantic body keeps each field's type, so `body.count: int` is safe and `body.name: str` is not.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field, replace

from scanner.engine.appmodel.pyguards import dotted_text
from scanner.engine.appmodel.python_index import PyIndex, PyModule
from scanner.engine.injection import sinks as S
from scanner.shared.appmodel import Flow, FlowKind, FlowSource, FlowVerdict
from scanner.shared.findings import Location

MAX_DEPTH = 3
MAX_HELPER_RUNS = 60
FnDef = ast.FunctionDef | ast.AsyncFunctionDef

_SAFE_TYPE = re.compile(r"^(?:Optional\[|Annotated\[)?\s*(?:Literal\[|(?:int|float|bool|uuid\.UUID|UUID|UUID4|datetime|"
                        r"date|time|Decimal|PositiveInt|NonNegativeInt|conint|condecimal|confloat|datetime\.\w+|"
                        r"timedelta)\b)")
_NOT_INPUT_ANN = re.compile(r"Session|AsyncSession|Response|BackgroundTasks|WebSocket|SessionDep|DbDep|Settings|"
                            r"HTTPAuthorizationCredentials|OAuth2PasswordRequestForm|Security|Depends|CurrentUser|"
                            r"get_current|Connection|Engine")
_NOT_INPUT_CALL = re.compile(r"^(?:int|float|bool|len|UUID|uuid\.UUID|hash|abs|round|min|max|sum|isinstance|"
                             r"hashlib\.\w+|uuid\.uuid4|secrets\.\w+|datetime\.\w+|time\.\w+|bcrypt\.\w+|"
                             r"verify_password|get_password_hash)$")
_IO = re.compile(r"^(?:requests|httpx|session|db|cursor|conn|connection|client|engine|pool|redis|aiohttp)\.|"
                 r"\.(?:execute|exec|fetch\w*|scalars?|first|one\w*|all|get|post|json|read|query|filter\w*)$")


@dataclass(frozen=True, eq=False)
class Origin:
    source: FlowSource
    name: str | None
    loc: tuple[str, int]
    safe: frozenset[str] = frozenset()
    weak: frozenset[str] = frozenset()
    note: str = ""
    unknown: str | None = None
    model: str | None = None            # pydantic class of a body parameter
    steps: tuple[tuple[str, int], ...] = ()
    via: str | None = None


Val = tuple[Origin, ...]
NONE: Val = ()


def _union(*vals: Val) -> Val:
    return tuple(dict.fromkeys(o for v in vals for o in v))[:12]


def _safe(val: Val, kinds: frozenset[str]) -> Val:
    return tuple(replace(o, safe=o.safe | kinds) for o in val)


def _weak(val: Val, kinds: frozenset[str], note: str) -> Val:
    return tuple(replace(o, weak=o.weak | (kinds - o.safe), note=o.note or note) for o in val)


def _cname(call: ast.Call) -> str:
    return dotted_text(call.func)


@dataclass
class _Ctx:
    mod: PyModule
    fn: FnDef
    env: dict[str, Val] = field(default_factory=dict)
    req: set[str] = field(default_factory=set)
    exprs: dict[str, ast.AST] = field(default_factory=dict)
    flows: list[Flow] = field(default_factory=list)
    ret: Val = NONE
    depth: int = 0
    seen: frozenset[int] = frozenset()


class PyFlows:
    def __init__(self, index: PyIndex) -> None:
        self.index = index
        self._runs = 0
        self._cache: dict[tuple[int, int], Val] = {}

    def analyse(self, mod: PyModule, fn: FnDef, path_params: set[str]) -> list[Flow]:
        self._runs = 0
        self._cache = {}
        cx = _Ctx(mod=mod, fn=fn)
        self._params(cx, path_params)
        try:
            self._block(cx, fn.body)
        except RecursionError:
            return []
        seen: set[tuple[str, str, str | None, int | None]] = set()
        out = []
        for f in cx.flows:
            k = (f.kind, f.source, f.source_name, f.location.line)
            if k not in seen:
                seen.add(k)
                out.append(f)
        return out

    def _params(self, cx: _Ctx, path_params: set[str]) -> None:
        a = cx.fn.args
        args = [*a.posonlyargs, *a.args, *a.kwonlyargs]
        defaults = dict(zip([x.arg for x in a.args][-len(a.defaults):] if a.defaults else [], a.defaults,
                            strict=False))
        defaults.update({x.arg: d for x, d in zip(a.kwonlyargs, a.kw_defaults, strict=False) if d is not None})
        for x in args:
            ann = dotted_text(x.annotation) if x.annotation is not None else ""
            default = dotted_text(defaults[x.arg]) if x.arg in defaults else ""
            both = ann + " " + default
            loc = (cx.mod.path, x.lineno)
            if re.search(r"\bRequest\b", ann) and "Depends" not in both:
                cx.req.add(x.arg)
                continue
            if _NOT_INPUT_ANN.search(ann) or "Depends(" in both:
                continue
            inner = re.sub(r"^Annotated\[\s*", "", ann)
            if _SAFE_TYPE.match(inner) or self._is_enum(cx, inner):
                continue
            src: FlowSource
            if "Header(" in both:
                src = "header"
            elif "Cookie(" in both:
                src = "cookie"
            elif "UploadFile" in both or "File(" in both:
                src = "upload"
            elif x.arg in path_params or "Path(" in both:
                src = "path"
            elif "Form(" in both or "Body(" in both:
                src = "body"
            elif ann and ann[:1].isupper() and not re.match(r"(?:Optional|List|Annotated|Union)\b", ann):
                cx.env[x.arg] = (Origin("body", x.arg, loc, model=inner.split("[")[0].split(",")[0].strip()),)
                continue
            else:
                src = "query"
            cx.env[x.arg] = (Origin(src, x.arg, loc),)

    def _is_enum(self, cx: _Ctx, ann: str) -> bool:
        m = re.match(r"^(?:Optional\[)?([A-Z]\w*)", ann)
        if m is None:
            return False
        sym = self.index.resolve_name(cx.mod, m.group(1))
        node = sym.node if sym is not None else None
        return isinstance(node, ast.ClassDef) and any(re.search(r"Enum\b", dotted_text(b)) for b in node.bases)

    # ------------------------------------------------------------------------------------------ statements
    def _block(self, cx: _Ctx, body: list[ast.stmt]) -> None:
        for st in body:
            self._stmt(cx, st)

    def _stmt(self, cx: _Ctx, st: ast.stmt) -> None:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(st, ast.If):
            self._sinks_in(cx, st.test)
            self._if(cx, st)
            return
        if isinstance(st, (ast.For, ast.AsyncFor)):
            self._sinks_in(cx, st.iter)
            self._bind(cx, st.target, self.ev(cx, st.iter))
            self._block(cx, st.body)
            self._block(cx, st.orelse)
            return
        if isinstance(st, (ast.With, ast.AsyncWith)):
            for item in st.items:
                self._sinks_in(cx, item.context_expr)
                if item.optional_vars is not None:
                    self._bind(cx, item.optional_vars, self.ev(cx, item.context_expr))
            self._block(cx, st.body)
            return
        if isinstance(st, ast.Try):
            for b in (st.body, *[h.body for h in st.handlers], st.orelse, st.finalbody):
                self._block(cx, b)
            return
        if isinstance(st, (ast.While,)):
            self._sinks_in(cx, st.test)
            self._block(cx, st.body)
            return
        self._sinks_in(cx, st)
        if isinstance(st, ast.Assign):
            v = self.ev(cx, st.value)
            for t in st.targets:
                self._bind(cx, t, v)
                if isinstance(t, ast.Name):
                    cx.exprs[t.id] = st.value
        elif isinstance(st, ast.AnnAssign) and st.value is not None:
            self._bind(cx, st.target, self.ev(cx, st.value))
            if isinstance(st.target, ast.Name):
                cx.exprs[st.target.id] = st.value
        elif isinstance(st, ast.AugAssign) and isinstance(st.target, ast.Name):
            cx.env[st.target.id] = _union(cx.env.get(st.target.id, NONE), self.ev(cx, st.value))
        elif isinstance(st, ast.Return) and st.value is not None:
            cx.ret = _union(cx.ret, self.ev(cx, st.value))
        elif isinstance(st, ast.Expr):
            self.ev(cx, st.value)            # `save_upload(file)`: follow the helper for the sinks inside it

    def _bind(self, cx: _Ctx, target: ast.AST, v: Val) -> None:
        if isinstance(target, ast.Name):
            cx.env[target.id] = v
        elif isinstance(target, (ast.Tuple, ast.List)):
            for e in target.elts:
                self._bind(cx, e, v)

    def _if(self, cx: _Ctx, st: ast.If) -> None:
        refuses = bool(st.body) and isinstance(st.body[-1], (ast.Raise, ast.Return)) and len(st.body) < 8
        checks = self._checks(cx, st.test)
        saved: dict[str, Val] = {}
        for var, kinds, valid_if_true, note in checks:
            if valid_if_true and var in cx.env:
                saved.setdefault(var, cx.env[var])
                cx.env[var] = _weak(cx.env[var], kinds, note) if note else _safe(cx.env[var], kinds)
        self._block(cx, st.body)
        for k, v in saved.items():
            cx.env[k] = v
        if refuses:
            self._apply(cx, [c for c in checks if not c[2]])
        self._block(cx, st.orelse)

    def _apply(self, cx: _Ctx, checks: list[tuple[str, frozenset[str], bool, str]]) -> None:
        for var, kinds, _valid, note in checks:
            if var in cx.env:
                cx.env[var] = _weak(cx.env[var], kinds, note) if note else _safe(cx.env[var], kinds)

    def _checks(self, cx: _Ctx, test: ast.AST) -> list[tuple[str, frozenset[str], bool, str]]:
        t = dotted_text(test)[:2000]
        out: list[tuple[str, frozenset[str], bool, str]] = []
        for var in [n for n, v in cx.env.items() if v and re.search(r"(?<![\w.])" + re.escape(n) + r"\b", t)]:
            v = re.escape(var)
            vx = v + r"(?:\.(?:hostname|netloc|scheme))?"
            hostish = r"(?:urlparse|urlsplit)\(\s*" + v + r"\s*\)\.(?:hostname|netloc)"
            for m in re.finditer(r"(?:" + vx + r"|" + hostish + r")\s+(not\s+in|in)\s+([\w.\[\]{}'\", ()]+)", t):
                lst = m.group(2)
                if not cx.env.get(lst.split(".")[0].strip("[({")):
                    kinds = frozenset({"ssrf", "redirect"}) if "urlparse" in m.group(0) or "urlsplit" in m.group(0) \
                        else S.ALL
                    out.append((var, kinds, m.group(1) == "in", ""))
            for m in re.finditer(r"""['"](\.\.|/|\\\\)['"]\s+(not\s+in|in)\s+""" + v + r"\b", t):
                out.append((var, frozenset({"path"}), m.group(2) != "in", ""))
            for m in re.finditer(r"(not\s+)?" + v + r"\.(?:isalnum|isdigit|isdecimal|isnumeric|isidentifier)\(\)", t):
                out.append((var, S.ALL, not m.group(1), ""))
            for m in re.finditer(r"(not\s+)?re\.(?:fullmatch|match)\(\s*r?['\"]\^?([^'\"]*)\$?['\"]\s*,\s*" + v, t):
                if not re.search(r"\.[*+]", m.group(2)):
                    out.append((var, S.ALL, not m.group(1), ""))
            sw = re.search(r"(not\s+)?" + v + r"\.startswith\(\s*['\"]/['\"]\s*\)", t)
            if sw:
                double = re.search(v + r"\.startswith\(\s*['\"](?://|\\\\\\\\)['\"]", t)
                out.append((var, frozenset({"redirect"}), not sw.group(1),
                            "" if double else "only checks that it starts with '/': '//evil.com' passes"))
            for m in re.finditer(r"(not\s+)?(?:str\(\s*)?" + v + r"\)?\.(?:startswith|is_relative_to)\(\s*(?:str\()?"
                                 r"([\w.]+)", t):
                if not cx.env.get(m.group(2).split(".")[0]):
                    out.append((var, frozenset({"path"}), not m.group(1), ""))
            for m in re.finditer(r"(not\s+)?([\w.]+)\(\s*" + v + r"\s*[,)]", t):
                name = m.group(2).rsplit(".", 1)[-1]
                if S.CHECK_HELPER.search(name):
                    out.append((var, frozenset(S.ALL), not m.group(1), "" if self._readable(cx, m.group(2)) else
                                f"{name}() could not be read"))
        return out

    def _readable(self, cx: _Ctx, dotted: str) -> bool:
        try:
            expr = ast.parse(dotted, mode="eval").body
        except SyntaxError:
            return False
        sym = self.index.resolve_expr(cx.mod, expr)
        return sym is not None and isinstance(sym.node, (ast.FunctionDef, ast.AsyncFunctionDef))

    # ------------------------------------------------------------------------------------------ values
    def ev(self, cx: _Ctx, e: ast.AST | None, depth: int = 0) -> Val:
        if e is None or depth > 40:
            return NONE
        if isinstance(e, ast.Name):
            return cx.env.get(e.id, NONE)
        if isinstance(e, ast.Await):
            return self.ev(cx, e.value, depth + 1)
        if isinstance(e, ast.Attribute):
            if isinstance(e.value, ast.Name) and e.value.id in cx.req:
                return self._req_attr(cx, e.attr, e)
            return self._prop(cx, self.ev(cx, e.value, depth + 1), e.attr)
        if isinstance(e, ast.Subscript):
            key = e.slice.value if isinstance(e.slice, ast.Constant) and isinstance(e.slice.value, str) else None
            base = self.ev(cx, e.value, depth + 1)
            return tuple(replace(o, name=key or o.name) for o in base)
        if isinstance(e, ast.JoinedStr):
            return _union(*(self.ev(cx, v.value, depth + 1) for v in e.values if isinstance(v, ast.FormattedValue)))
        if isinstance(e, ast.BinOp):
            return _union(self.ev(cx, e.left, depth + 1), self.ev(cx, e.right, depth + 1))
        if isinstance(e, ast.BoolOp):
            return _union(*(self.ev(cx, v, depth + 1) for v in e.values))
        if isinstance(e, ast.IfExp):
            return _union(self.ev(cx, e.body, depth + 1), self.ev(cx, e.orelse, depth + 1))
        if isinstance(e, (ast.List, ast.Tuple, ast.Set)):
            return _union(*(self.ev(cx, v, depth + 1) for v in e.elts))
        if isinstance(e, ast.Dict):
            return _union(*(self.ev(cx, v, depth + 1) for v in e.values))
        if isinstance(e, ast.Starred):
            return self.ev(cx, e.value, depth + 1)
        if isinstance(e, ast.Call):
            return self._call_value(cx, e, depth)
        return NONE

    def _req_attr(self, cx: _Ctx, attr: str, at: ast.AST) -> Val:
        src: dict[str, FlowSource] = {"query_params": "query", "headers": "header", "cookies": "cookie",
                                      "path_params": "path", "url": "query"}
        s = src.get(attr)
        if s is None:
            return NONE
        return (Origin(s, "@url" if attr == "url" else None, (cx.mod.path, getattr(at, "lineno", 0))),)

    def _prop(self, cx: _Ctx, base: Val, attr: str) -> Val:
        out = []
        for o in base:
            if o.name == "@url" and attr in ("hostname", "netloc", "scheme", "port"):
                continue
            if o.model is not None:
                ann = self._field_type(cx, o.model, attr)
                if ann is not None and (_SAFE_TYPE.match(ann) or self._is_enum(cx, ann)):
                    continue
                o = replace(o, model=None)
            out.append(replace(o, name=attr))
        return tuple(out)

    def _field_type(self, cx: _Ctx, cls: str, attr: str, depth: int = 0) -> str | None:
        sym = self.index.resolve_name(cx.mod, cls)
        if sym is None or not isinstance(sym.node, ast.ClassDef) or depth > 3:
            return None
        for st in sym.node.body:
            if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.target.id == attr:
                return dotted_text(st.annotation)
        for b in sym.node.bases:
            if isinstance(b, ast.Name) and b.id not in ("BaseModel", "SQLModel"):
                got = self._field_type(cx, b.id, attr, depth + 1)
                if got is not None:
                    return got
        return None

    def _call_value(self, cx: _Ctx, call: ast.Call, depth: int) -> Val:
        name = _cname(call)
        last = name.rsplit(".", 1)[-1]
        func = call.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in cx.req:
            if last in ("json", "form"):
                return (Origin("body", None, (cx.mod.path, call.lineno)),)
            if last in ("body", "stream"):
                return (Origin("raw_body", None, (cx.mod.path, call.lineno)),)
        if _NOT_INPUT_CALL.match(name):
            return NONE
        args = [*call.args, *(k.value for k in call.keywords)]
        arg_vals = [self.ev(cx, a, depth + 1) for a in args]
        tainted = _union(*arg_vals)
        if isinstance(func, ast.Attribute):
            rv = self.ev(cx, func.value, depth + 1)
            if rv:
                if last in ("get", "getlist", "pop") and call.args and isinstance(call.args[0], ast.Constant):
                    return tuple(replace(o, name=str(call.args[0].value)) for o in rv)
                if last in ("isalnum", "isdigit", "startswith", "endswith", "count", "find", "index",
                            "is_relative_to", "exists", "is_file", "is_dir"):
                    return NONE
                if last == "replace" and len(call.args) >= 2 and isinstance(call.args[0], ast.Constant) and \
                        call.args[0].value == "'" and isinstance(call.args[1], ast.Constant) and \
                        call.args[1].value == "''":
                    return _safe(rv, frozenset({"sql"}))
                if last == "name" or last == "basename":
                    return _safe(rv, frozenset({"path"}))
                return _union(rv, tainted)
            if not tainted:
                return NONE
        elif not tainted:
            return NONE
        if name in ("os.path.basename", "basename", "secure_filename", "werkzeug.utils.secure_filename"):
            return _safe(tainted, frozenset({"path"}))
        if name == "shlex.quote":
            return _safe(tainted, frozenset({"command"}))
        if name in ("str", "repr", "Path", "pathlib.Path", "os.path.join", "os.path.abspath", "os.path.normpath",
                    "urljoin", "format", "json.loads", "json.dumps"):
            return tainted
        ret, readable = self._helper(cx, call, arg_vals)
        if readable:
            return ret
        if _IO.search(name):
            return NONE
        if S.LOOKS_PROTECTIVE.search(last):
            return tuple(replace(o, unknown=last) for o in tainted)
        return tainted

    def _helper(self, cx: _Ctx, call: ast.Call, arg_vals: list[Val]) -> tuple[Val, bool]:
        if (id(call), cx.depth) in self._cache:
            return self._cache[(id(call), cx.depth)], True
        if not any(arg_vals) or cx.depth >= MAX_DEPTH or self._runs >= MAX_HELPER_RUNS:
            return NONE, False
        sym = self.index.resolve_expr(cx.mod, call.func)
        target = sym.node if sym is not None and isinstance(sym.node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
            else None
        if target is None or sym is None or id(target) in cx.seen or target is cx.fn:
            return NONE, False
        self._runs += 1
        hx = _Ctx(mod=sym.module, fn=target, depth=cx.depth + 1, seen=cx.seen | {id(cx.fn)})
        params = [a.arg for a in [*target.args.posonlyargs, *target.args.args, *target.args.kwonlyargs]]
        site = (cx.mod.path, call.lineno)
        for i in range(len(call.args)):
            if i < len(params) and arg_vals[i]:
                hx.env[params[i]] = tuple(replace(o, steps=(*o.steps, site)) for o in arg_vals[i])
        for j, k in enumerate(call.keywords):
            v = arg_vals[len(call.args) + j]
            if k.arg and v:
                hx.env[k.arg] = tuple(replace(o, steps=(*o.steps, site)) for o in v)
        self._block(hx, target.body)
        name = _cname(call).rsplit(".", 1)[-1]
        for f in hx.flows:
            f.via = f.via or name
        cx.flows += hx.flows
        self._cache[(id(call), cx.depth)] = hx.ret
        return hx.ret, True

    # ------------------------------------------------------------------------------------------ sinks
    def _sinks_in(self, cx: _Ctx, node: ast.AST) -> None:
        for n in ast.walk(node):
            if isinstance(n, ast.Call):
                self._call_site(cx, n)
            elif isinstance(n, (ast.Lambda,)):
                continue

    def _call_site(self, cx: _Ctx, call: ast.Call) -> None:
        name = _cname(call)
        parts = name.split(".")
        last = parts[-1]
        recv = parts[-2] if len(parts) > 1 else ""
        a0 = call.args[0] if call.args else None
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        sinks: list[tuple[FlowKind, ast.AST]] = []
        src = (self.index.text(cx.mod.path) or "")[:400_000]
        if a0 is not None:
            sinks += self._py_sinks(name, parts, last, recv, a0, kw, call, src)
        elif "url" in kw and last == "RedirectResponse":
            sinks.append(("redirect", kw["url"]))
        # pathlib methods on a request-chosen path: Path(name).read_text()
        if isinstance(call.func, ast.Attribute) and last in _PATHLIB_OPS and len(parts) != 1 and \
                parts[0] not in ("os", "io", "aiofiles", "shutil"):
            sinks.append(("path", call.func.value))
        for kind, arg in sinks:
            val = self.ev(cx, arg)
            if not val:
                continue
            if kind in ("ssrf", "redirect") and self._fixed_target(cx, arg):
                continue
            self._report(cx, kind, name, call, val)

    @staticmethod
    def _py_sinks(name: str, parts: list[str], last: str, recv: str, a0: ast.expr, kw: dict[str, ast.expr],
                  call: ast.Call, src: str) -> list[tuple[FlowKind, ast.AST]]:
        out: list[tuple[FlowKind, ast.AST]] = []
        # SQL
        built = isinstance(a0, ast.Call) and _cname(a0).rsplit(".", 1)[-1] in ("text", "select", "insert", "update",
                                                                                  "delete")
        sa_text = last == "text" and (len(parts) == 1 or recv in ("sa", "sqlalchemy", "sql"))
        if sa_text or (last in _SQL_METHODS and _SQL_RECV.match(".".join(parts[:-1])) and not built):
            out.append(("sql", a0))
        # Shell
        shell = isinstance(kw.get("shell"), ast.Constant) and getattr(kw.get("shell"), "value", None) is True
        if name in _SHELL_CALLS:
            out.append(("command", a0))
        elif name.startswith("subprocess.") or name == "asyncio.create_subprocess_exec" or \
                (name in ("run", "call", "check_output", "Popen") and "subprocess" in src):
            if shell or not isinstance(a0, (ast.List, ast.Tuple)):
                out.append(("command", a0))
            elif a0.elts:
                out.append(("command", a0.elts[0]))
        # Code
        unsafe_yaml = name == "yaml.load" and not re.search(
            r"Safe", dotted_text(kw.get("Loader", ast.Constant(None))) + "".join(dotted_text(x) for x in call.args[1:]))
        if name in _CODE_CALLS or unsafe_yaml:
            out.append(("code", a0))
        # Files
        if name in _FILE_CALLS:
            out.append(("path", call.args[1] if name == "send_from_directory" and len(call.args) > 1 else a0))
        # Outbound requests
        http = (recv in _HTTP_RECV and last in _HTTP_METHODS) or name in _URLOPEN
        if http and not (recv in ("session", "client") and not re.search(r"httpx|requests|aiohttp", src)):
            out.append(("ssrf", call.args[1] if last == "request" and len(call.args) > 1 else a0))
        # Redirects
        if last in ("RedirectResponse", "redirect"):
            out.append(("redirect", kw.get("url", a0)))
        # XML with entities on
        if last in ("fromstring", "parse", "XML") and recv in ("etree", "ET", "lxml") and S.XML_ENTITIES_ON.search(src):
            out.append(("xxe", a0))
        return out

    def _fixed_target(self, cx: _Ctx, e: ast.AST, depth: int = 0) -> bool:
        if depth > 3:
            return False
        if isinstance(e, ast.Name) and e.id in cx.exprs:
            return self._fixed_target(cx, cx.exprs[e.id], depth + 1)
        if isinstance(e, ast.JoinedStr):
            lead = ""
            for v in e.values:
                if isinstance(v, ast.Constant):
                    lead += str(v.value)
                elif isinstance(v, ast.FormattedValue):
                    if self.ev(cx, v.value):
                        break
                    c = self.index.const_str(cx.mod, v.value)
                    lead += c if c is not None else "\0"
                if len(lead.replace("\0", "")) >= 2:
                    break
            return _fixed_lead(lead)
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            left = e.left
            while isinstance(left, ast.BinOp) and isinstance(left.op, ast.Add):
                left = left.left
            if isinstance(left, ast.Constant) and isinstance(left.value, str):
                return _fixed_lead(left.value)
            return not self.ev(cx, left) and isinstance(e.right, ast.Constant) and \
                str(e.right.value)[:1] in ("/", "?", ":")
        return False

    def _report(self, cx: _Ctx, kind: FlowKind, sink: str, at: ast.AST, val: Val) -> None:
        for o in val:
            if kind in o.safe:
                continue
            verdict: FlowVerdict = "weak_check" if kind in o.weak else "unknown" if o.unknown else "unsafe"
            note = o.note if verdict == "weak_check" else \
                f"goes through {o.unknown}(), which we couldn't read" if verdict == "unknown" else ""
            loc = Location(path=cx.mod.path, line=getattr(at, "lineno", None))
            src = Location(path=o.loc[0], line=o.loc[1])
            cx.flows.append(Flow(kind=kind, source=o.source, source_name=o.name, source_location=src, sink=sink,
                                 location=loc, path=[src, *(Location(path=p, line=ln) for p, ln in o.steps), loc],
                                 verdict=verdict, note=note, via=o.via))

_PATHLIB_OPS = frozenset({"read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir", "iterdir", "open",
                          "rename"})
_SQL_METHODS = frozenset({"execute", "executemany", "executescript", "exec_driver_sql", "raw", "fetch", "fetchrow",
                          "fetchval", "mogrify"})
_SQL_RECV = re.compile(r"^(?:cursor|cur|c|conn|connection|db|session|engine|pool|con|database|self\.\w+)$")
_SHELL_CALLS = frozenset({"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
                          "asyncio.create_subprocess_shell", "commands.getoutput"})
_CODE_CALLS = frozenset({"eval", "exec", "compile", "pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads",
                         "dill.loads", "jsonpickle.decode", "yaml.unsafe_load", "yaml.full_load", "shelve.open"})
_FILE_CALLS = frozenset({"open", "io.open", "aiofiles.open", "FileResponse", "send_file", "os.remove", "os.unlink",
                         "os.listdir", "os.scandir", "os.rmdir", "shutil.rmtree", "shutil.copy", "shutil.copyfile",
                         "shutil.move", "os.rename", "send_from_directory", "StaticFileResponse"})
_HTTP_RECV = frozenset({"requests", "httpx", "client", "session", "http", "http_client", "aiohttp", "async_client"})
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "request", "stream", "options"})
_URLOPEN = frozenset({"urlopen", "urllib.request.urlopen", "request.urlopen"})


def _fixed_lead(lead: str) -> bool:
    if lead.startswith("\0"):
        return lead[1:2] in ("/", ":", "?")
    if lead.startswith("/"):
        return len(lead) > 1 and lead[1] not in "/\\"
    return bool(re.match(r"^[a-z][a-z0-9+.-]*://[^/?#@{}]+[/?#]", lead, re.IGNORECASE))
