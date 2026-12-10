"""Routes check: read app source files -> App Model (engine) -> route findings (engine)."""

from __future__ import annotations

import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from scanner.engine.access.schema import SCHEMA_PATH
from scanner.engine.appmodel.build import JS_LANGS, build_app_model
from scanner.engine.appmodel.express import uses_express
from scanner.engine.appmodel.tsconfig import CONFIG_NAMES
from scanner.engine.checks.config import check_config
from scanner.engine.checks.routes import check_routes
from scanner.engine.checks.session import check_session
from scanner.engine.deps.collect import collect
from scanner.engine.inventory.classify import in_app_code
from scanner.runner.deps_check import package_texts
from scanner.runner.secrets_check import read_text
from scanner.shared.appmodel import AppModel, ParseIssue
from scanner.shared.findings import CheckResult, CheckStatus, Finding
from scanner.shared.models import FileEntry, Snapshot

LANGS = JS_LANGS | {"python"}


PREFETCH_MAX_BYTES = 2_000_000      # bigger files are bundles the JS index refuses anyway
READ_THREADS = 32


def prefetch(snap: Snapshot, entries: list[FileEntry]) -> dict[str, str | None]:
    """Read every candidate file in parallel threads. On Windows the FIRST open of a .js/.ts file can cost
    10-30 ms (antivirus scans it); one by one that was 117 s of a 122 s WorldMonitor map. In parallel the waits
    overlap: 600 cold files in 0.3 s."""
    small = [e for e in entries if e.size <= PREFETCH_MAX_BYTES]
    if not small:
        return {}
    with ThreadPoolExecutor(max_workers=min(READ_THREADS, len(small))) as pool:
        texts = pool.map(lambda e: read_text(snap.root, e), small)
        return {e.path: t for e, t in zip(small, texts, strict=True)}


def build_model(snap: Snapshot) -> AppModel:
    entries = {f.path: f for f in snap.files
               if f.role == "source" and f.language in LANGS and not f.minified and in_app_code(f.path)}
    texts = prefetch(snap, list(entries.values()))

    def read(path: str) -> str | None:
        if path in texts:
            return texts.pop(path)          # each file is read once; free the text as soon as it's handed over
        entry = entries.get(path)
        return read_text(snap.root, entry) if entry is not None else None

    nx = next_facts(snap)
    model = build_app_model([(f.path, f.language) for f in entries.values()], read, snap.project_roots,
                            configs=nx.configs, next_roots=nx.roots, next_base_paths=nx.base_paths,
                            framework_versions=nx.versions, schema_texts=lambda: schema_texts(snap),
                            config_texts=config_texts(snap), all_paths=[f.path for f in snap.files])
    model.parse_issues += hidden_route_files(snap)
    model.unresolved += nx.notes
    return model


MAX_SCHEMA_FILES = 300
_CONFIG_NAME = re.compile(r"^(?:Dockerfile(?:\..+)?|.+\.Dockerfile|Containerfile|\.dockerignore|"
                          r"next\.config\.(?:js|mjs|cjs|ts)|vercel\.json)$")


def config_texts(snap: Snapshot) -> dict[str, str]:
    """Feature 9: Dockerfiles, .dockerignore, next.config.*, vercel.json (read as text, never run)."""
    out: dict[str, str] = {}
    for f in snap.files:
        if not _CONFIG_NAME.match(f.path.rsplit("/", 1)[-1]) or f.size > PREFETCH_MAX_BYTES or not in_app_code(f.path):
            continue
        t = read_text(snap.root, f)
        if t:
            out[f.path] = t
        if len(out) >= 200:
            break
    return out


def schema_texts(snap: Snapshot) -> dict[str, str]:
    """Files that may declare tables (Feature 6): every .prisma, .sql migrations, and model/schema source files.
    Read as text only, never run."""
    out: dict[str, str] = {}
    for f in snap.files:
        low = f.path.lower()
        wanted = low.endswith(".prisma") or low.endswith(".sql") or (
            f.role == "source" and f.language in LANGS and not f.minified and SCHEMA_PATH.search(f.path) is not None)
        if not wanted or f.size > PREFETCH_MAX_BYTES or not in_app_code(f.path):
            continue
        t = read_text(snap.root, f)
        if t:
            out[f.path] = t
        if len(out) >= MAX_SCHEMA_FILES:
            break
    return out


@dataclass
class NextFacts:
    configs: dict[str, str] = field(default_factory=dict)       # tsconfig/jsconfig texts (import aliases)
    roots: set[str] = field(default_factory=set)                # projects whose package.json depends on `next`
    versions: dict[str, str] = field(default_factory=dict)      # root -> "15.2.2" (lockfile) or "^14.0.0" (range)
    base_paths: dict[str, str] = field(default_factory=dict)    # root -> literal basePath from next.config.*
    notes: list[ParseIssue] = field(default_factory=list)


_BASE_PATH = re.compile(r"""\bbasePath\s*:\s*(?:(['"`])(/[\w./-]*)\1|([^,}\n]+))""")
NEXT_CONFIGS = ("next.config.js", "next.config.mjs", "next.config.ts", "next.config.cjs")


def next_facts(snap: Snapshot) -> NextFacts:
    """Everything the Next.js adapter needs from files that aren't source: import aliases, which projects use Next.js,
    its installed version (Feature 3's lockfile parsers) and basePath. next.config.* is code: it is only read as text,
    never run, and a basePath that isn't a plain string is reported, not guessed."""
    out = NextFacts()
    by_path = {f.path: f for f in snap.files}
    for f in snap.files:
        base = f.path.rsplit("/", 1)[-1]
        if base in CONFIG_NAMES and in_app_code(f.path) and f.size <= PREFETCH_MAX_BYTES:
            t = read_text(snap.root, f)
            if t is not None:
                out.configs[f.path] = t
    roots = sorted(set(snap.project_roots) | {"."})
    for root in roots:
        prefix = "" if root == "." else root + "/"
        pkg = by_path.get(prefix + "package.json")
        text = read_text(snap.root, pkg) if pkg is not None else None
        if not text:
            continue
        try:
            data = json.loads(text)
        except ValueError:
            continue
        deps = {**(data.get("devDependencies") or {}), **(data.get("dependencies") or {})} \
            if isinstance(data, dict) else {}
        if "next" not in deps:
            continue
        out.roots.add(root)
        spec = deps.get("next")
        if isinstance(spec, str):
            out.versions[root] = spec
        for name in NEXT_CONFIGS:
            cfg = by_path.get(prefix + name)
            ctext = read_text(snap.root, cfg) if cfg is not None else None
            m = _BASE_PATH.search(ctext or "")
            if m and m.group(2):
                out.base_paths[root] = m.group(2)
            elif m:
                out.notes.append(ParseIssue(path=prefix + name, reason="basePath is computed when the app is built "
                                            f"({m.group(3).strip()[:60]}); paths are shown without it",
                                            partial=True))
    if out.roots:
        texts = {p: t for p, t in package_texts(snap).items()
                 if any(p == (r + "/" if r != "." else "") + p.rsplit("/", 1)[-1] for r in out.roots)}
        found = collect(texts, sorted(out.roots))
        for d in found.deps:
            if d.ecosystem == "npm" and d.name == "next" and d.version and d.project in out.roots:
                out.versions[d.project] = d.version
    return out


BUILD_OUTPUT_DIRS = frozenset({"dist", "build", "out", ".next", ".output", ".nuxt", ".svelte-kit"})


def hidden_route_files(snap: Snapshot) -> list[ParseIssue]:
    """App files that look minified (very long lines) are skipped as third-party code, but one that creates an
    Express app may hold the routes: say so instead of passing silently. Real libraries don't import express;
    bundles in build-output folders are copies of source we do read."""
    out = []
    for f in snap.files:
        if not (f.minified and f.language in JS_LANGS and in_app_code(f.path)) or f.size > PREFETCH_MAX_BYTES:
            continue
        base = f.path.rsplit("/", 1)[-1].lower()
        if ".min." in base or any(d in BUILD_OUTPUT_DIRS for d in f.path.lower().split("/")[:-1]):
            continue
        text = read_text(snap.root, f)
        if text is not None and uses_express(text):
            out.append(ParseIssue(path=f.path, reason="looks minified (very long lines) but creates an Express "
                                                      "app; its routes weren't mapped"))
    return out


def run_routes(snap: Snapshot, model: AppModel | None = None) -> tuple[list[Finding], CheckResult, AppModel]:
    started = time.perf_counter()
    model = model or build_model(snap)
    findings = check_routes(model)
    blocking_gaps = [u for u in model.unresolved if not u.partial] + model.parse_issues
    status: CheckStatus = "ok"
    warnings = [f"{u.path}{':' + str(u.line) if u.line else ''}: {u.reason}" for u in blocking_gaps[:10]]
    if not model.routes and blocking_gaps:
        # The only route files may be the ones we couldn't read: never a silent PASS.
        status, message = "incomplete", (f"no routes mapped, but {len(blocking_gaps)} file(s) that may define "
                                         "routes couldn't be read")
    elif not model.routes:
        status, message = "skipped", ("no FastAPI, Express or Next.js routes found "
                                      "(other frameworks come in later features)")
    else:
        by = model.stats
        message = (f"{len(model.routes)} routes ({', '.join(model.frameworks)}): "
                   f"login {by.get('auth_login', 0)}, role {by.get('auth_role', 0)}, "
                   f"api key {by.get('auth_api_key', 0)}, deny-all {by.get('auth_deny_all', 0)}, "
                   f"unclear {by.get('auth_unknown', 0)}, open {by.get('auth_none', 0)} "
                   f"({by.get('public_on_purpose', 0)} on purpose)")
        if blocking_gaps:
            # Code we couldn't read or follow may hold unprotected routes: never a silent PASS.
            status = "incomplete"
            message += f"; {len(blocking_gaps)} route source(s) couldn't be followed"
    stats = {k: v for k, v in model.stats.items() if k != "milliseconds"}
    return findings, CheckResult(name="routes", status=status, message=message,
                                 seconds=round(time.perf_counter() - started, 2), stats=stats,
                                 warnings=warnings), model


def run_auth(snap: Snapshot, model: AppModel | None = None) -> tuple[list[Finding], CheckResult]:
    """Feature 8: passwords, tokens and session cookies, from every source file the App Model read."""
    started = time.perf_counter()
    model = model or build_model(snap)
    findings = check_session(model)
    parsed = model.stats.get("js_files_parsed", 0) + model.stats.get("python_files_parsed", 0)
    status: CheckStatus = "ok" if parsed or model.routes else "skipped"
    message = (f"{len(findings)} login / session issue(s)" if status == "ok" else
               "no JavaScript / TypeScript / Python application code found")
    return findings, CheckResult(name="auth", status=status, message=message,
                                 seconds=round(time.perf_counter() - started, 2),
                                 stats={"issues": len(model.auth_issues)})


def run_config(snap: Snapshot, model: AppModel | None = None) -> tuple[list[Finding], CheckResult]:
    """Feature 9: CORS, security headers, debug mode, Dockerfiles, files served publicly."""
    started = time.perf_counter()
    model = model or build_model(snap)
    findings = check_config(model)
    return findings, CheckResult(name="config", status="ok", message=f"{len(findings)} configuration issue(s)",
                                 seconds=round(time.perf_counter() - started, 2),
                                 stats={"issues": len(model.config_issues)})
