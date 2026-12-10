"""Build the App Model for a snapshot: run every adapter over the files that could hold routes, then label each
route with its project, public-on-purpose reason and final auth. Pure: the caller supplies a reader."""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping

from scanner.engine.access.finalize import finalize_access
from scanner.engine.appmodel.express import build_express
from scanner.engine.appmodel.fastapi import build_fastapi
from scanner.engine.appmodel.js_index import JS_EXTS, JsIndex, ext_of
from scanner.engine.appmodel.nextjs import build_nextjs
from scanner.engine.appmodel.public import public_reason
from scanner.engine.appmodel.python_index import PyIndex
from scanner.engine.appmodel.tsconfig import aliases_from
from scanner.engine.config.files import config_file_issues, public_file_issues
from scanner.engine.config.js_config import JsConfig
from scanner.engine.config.py_config import PyConfig
from scanner.engine.injection.client import client_redirects
from scanner.engine.session.js_auth import JsAuth
from scanner.engine.session.py_auth import PyAuth
from scanner.shared.appmodel import AppModel, Route

Reader = Callable[[str], str | None]
JS_LANGS = frozenset({"javascript", "jsx", "typescript", "tsx"})


def project_of(path: str, roots: Iterable[str]) -> str:
    """The deepest project root containing `path` ("." when none does)."""
    best = "."
    for r in roots:
        inside = r in (".", "") or path.startswith(r.rstrip("/") + "/")
        if inside and (best == "." or len(r) > len(best)):
            best = r if r else "."
    return best


def build_app_model(files: Iterable[tuple[str, str]], read: Reader, project_roots: Iterable[str] = (".",), *,
                    configs: Mapping[str, str] | None = None, next_roots: Iterable[str] = (),
                    next_base_paths: Mapping[str, str] | None = None,
                    framework_versions: Mapping[str, str] | None = None,
                    schema_texts: Mapping[str, str] | Callable[[], Mapping[str, str]] | None = None,
                    config_texts: Mapping[str, str] | None = None,
                    all_paths: Iterable[str] = ()) -> AppModel:
    """`files` = (repo path, language) of application source files (tests/vendor/fixtures already excluded).
    `configs`: tsconfig.json / jsconfig.json texts (import aliases). `next_roots`: projects whose package.json
    depends on `next`; `framework_versions`: project root -> installed (or declared) Next.js version.
    `schema_texts`: schema-ish files (Prisma, SQL migrations, model files) for Feature 6's owned tables."""
    started = time.perf_counter()
    roots = list(project_roots) or ["."]
    py_files, js_files = [], []
    for path, lang in files:
        if lang == "python" and path.endswith(".py"):
            py_files.append(path)
        elif lang in JS_LANGS and ext_of(path) in JS_EXTS and not path.endswith(".d.ts"):
            js_files.append(path)

    routes: list[Route] = []
    model = AppModel()
    py_index: PyIndex | None = None
    js_index: JsIndex | None = None
    if py_files:
        py_index = PyIndex(py_files, read)
        fa_routes, unresolved = build_fastapi(py_index, py_files, ".")
        routes += fa_routes
        model.unresolved += unresolved
        model.parse_issues += py_index.issues
        model.stats["python_files_parsed"] = sum(1 for m in py_index.modules.values() if m is not None)
    if js_files:
        js_index = JsIndex(js_files, read, aliases_from(configs or {}))
        ex_routes, unresolved = build_express(js_index, js_files, ".")
        routes += ex_routes
        model.unresolved += unresolved
        by_root: dict[str, list[str]] = {}
        for p in js_files:
            by_root.setdefault(project_of(p, roots), []).append(p)
        nx_routes, nx_issues = build_nextjs(js_index, by_root, set(next_roots), dict(next_base_paths or {}))
        routes += nx_routes
        model.parse_issues += nx_issues
        model.framework_versions = dict(framework_versions or {})
        model.client_flows = client_redirects(js_index, js_files)          # Feature 7, question 4
        model.parse_issues += js_index.issues
        model.stats["js_files_parsed"] = sum(1 for m in js_index.modules.values() if m is not None)

    seen: set[tuple[str, str, int]] = set()
    for r in routes:
        key = (r.id, r.registered_at.path, r.registered_at.line or 0)
        if key in seen:                      # the same registration reached twice (e.g. a router mounted twice
            continue                         # under the same prefix): list it once
        seen.add(key)
        if r.framework != "nextjs":
            r.project_root = project_of(r.registered_at.path, roots)
        if r.auth == "none" and r.public_reason is None:
            r.public_reason = public_reason(r)
        model.routes.append(r)

    model.routes.sort(key=lambda r: (r.project_root, r.framework, r.registered_at.path, r.registered_at.line,
                                     r.methods[0]))
    model.frameworks = sorted({r.framework for r in model.routes})
    finalize_access(model, schema_texts or {})
    # Feature 8: passwords, tokens and session cookies, read from every source file (not only route handlers)
    writes = any(r.framework == "express" and r.methods[0] in ("POST", "PUT", "PATCH", "DELETE")
                 for r in model.routes)
    if js_index is not None:
        model.auth_issues += JsAuth(js_index).run(js_files, writes)
    if py_index is not None:
        model.auth_issues += PyAuth(py_index).run(py_files)
    # Feature 9: configuration (server code, next.config / Dockerfiles / vercel.json, files in public folders)
    issues, header_roots, next_configs = config_file_issues(config_texts or {})
    model.config_issues += issues + public_file_issues(all_paths)
    next_roots_used = sorted({r.project_root for r in model.routes if r.framework == "nextjs"})
    if js_index is not None:
        model.config_issues += JsConfig(js_index).run(js_files, next_roots_used, header_roots, next_configs)
    if py_index is not None:
        model.config_issues += PyConfig(py_index).run(py_files)
    by_auth = Counter(r.auth for r in model.routes)
    model.stats.update({"routes": len(model.routes), **{f"auth_{k}": v for k, v in sorted(by_auth.items())},
                        "public_on_purpose": sum(1 for r in model.routes if r.auth == "none" and r.public_reason),
                        "unresolved": len(model.unresolved), "parse_issues": len(model.parse_issues),
                        "milliseconds": int((time.perf_counter() - started) * 1000)})
    return model
