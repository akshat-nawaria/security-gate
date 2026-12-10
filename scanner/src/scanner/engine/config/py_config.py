"""Feature 9, Python (FastAPI / Starlette): CORS, debug mode, project-root static files, tracebacks in responses.

  app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)   -> cors (credentials)
  app = FastAPI(debug=True)                                                          -> debug_mode
  app.mount("/", StaticFiles(directory="."))                                         -> exposed_files
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from scanner.engine.appmodel.pyguards import dotted_text
from scanner.engine.appmodel.python_index import PyIndex
from scanner.shared.appmodel import ConfigIssue
from scanner.shared.findings import Location

_GATES = ("CORSMiddleware", "debug=True", "debug = True", "reload=True", "StaticFiles", "format_exc", "print_exc")


def _const(e: ast.AST | None) -> object:
    return e.value if isinstance(e, ast.Constant) else None


class PyConfig:
    def __init__(self, index: PyIndex) -> None:
        self.index = index

    def run(self, files: Iterable[str]) -> list[ConfigIssue]:
        out: list[ConfigIssue] = []
        for path in files:
            src = self.index.text(path)
            if src is None or not any(g in src for g in _GATES):
                continue
            mod = self.index.module(path)
            if mod is None:
                continue
            for node in ast.walk(mod.tree):
                if isinstance(node, ast.Call):
                    out += self._call(path, node)
                elif isinstance(node, ast.Return) and node.value is not None and any(
                        isinstance(n, ast.Call) and dotted_text(n.func).endswith(("format_exc", "format_exception"))
                        for n in ast.walk(node.value)):
                    out.append(ConfigIssue(rule="error_details", location=Location(path=path, line=node.lineno),
                                           level="traceback", detail="responses include the Python traceback",
                                           evidence=dotted_text(node)[:100]))
        return out

    @staticmethod
    def _call(path: str, call: ast.Call) -> list[ConfigIssue]:
        name = dotted_text(call.func)
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        loc = Location(path=path, line=call.lineno)
        out: list[ConfigIssue] = []
        cors = (name.endswith("add_middleware") and bool(call.args) and
                dotted_text(call.args[0]).endswith("CORSMiddleware")) or name.endswith("CORSMiddleware")
        if cors:
            origins = kw.get("allow_origins")
            star = isinstance(origins, (ast.List, ast.Tuple, ast.Set)) and any(_const(e) == "*" for e in origins.elts)
            rx = _const(kw.get("allow_origin_regex"))
            any_rx = isinstance(rx, str) and bool(re.fullmatch(r"\^?(?:https?:?//)?\.[*+]\$?|\^?\.\*\$?|\.\*", rx))
            creds = _const(kw.get("allow_credentials")) is True
            if star or any_rx:
                out.append(ConfigIssue(rule="cors", location=loc, level="credentials" if creds else "any",
                                       detail="CORS allows any website, with the visitor's cookies (Starlette echoes "
                                              "the caller's Origin when credentials are on)" if creds else
                                       "CORS allows any website to read the responses",
                                       evidence=dotted_text(call)[:120]))
        if (name == "FastAPI" or name.endswith(".FastAPI") or name == "Starlette") and _const(kw.get("debug")) is True:
            out.append(ConfigIssue(rule="debug_mode", location=loc, level="debug",
                                   detail="the app runs in debug mode (tracebacks are sent to clients)",
                                   evidence=dotted_text(call)[:100]))
        if name in ("uvicorn.run", "run") and (_const(kw.get("reload")) is True or _const(kw.get("debug")) is True):
            out.append(ConfigIssue(rule="debug_mode", location=loc, level="reload",
                                   detail="the server is started with reload / debug on (a development server)",
                                   evidence=dotted_text(call)[:100]))
        if name.endswith("StaticFiles"):
            d = _const(kw.get("directory", call.args[0] if call.args else None))
            if isinstance(d, str) and d.strip() in (".", "./", ""):
                out.append(ConfigIssue(rule="exposed_files", location=loc, level="project_root",
                                       detail="the whole project folder is served as static files (source, .env)",
                                       evidence=dotted_text(call)[:100]))
        return out
