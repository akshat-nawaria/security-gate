"""Does this file reach the browser? (BLUEPRINT B8)

A secret in server code is bad; the same secret in code that is bundled and sent to every visitor is worse.
We decide per file, from the project's frameworks (its package.json) and the framework's own server-only
conventions. When unsure we say "no": escalating a server file by mistake would cry wolf.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Literal

from scanner.engine.inventory.hints import js_deps

FrontKind = Literal["client", "nextjs", "meta", "mixed"]

CLIENT_PACKAGES = {
    "react", "react-dom", "vite", "vue", "svelte", "@angular/core", "preact", "solid-js", "gatsby", "expo",
    "react-native", "@builder.io/qwik", "lit",
}
META_PACKAGES = {"nuxt", "@sveltejs/kit", "astro", "@remix-run/react", "@remix-run/node"}  # full-stack frameworks
SERVER_PACKAGES = {"express", "fastify", "koa", "@nestjs/core", "hono", "@hapi/hapi", "restify", "@adonisjs/core"}

CLIENT_ENV_PREFIXES = ("VITE_", "NEXT_PUBLIC_", "REACT_APP_", "EXPO_PUBLIC_", "NUXT_PUBLIC_", "GATSBY_", "PUBLIC_")
_SENSITIVE = re.compile(r"SECRET|PRIVATE|SERVICE_?ROLE|PASSWORD|PASSWD|DB_PASS|DATABASE_URL|ADMIN_(?:KEY|TOKEN)")
_AI_KEY = re.compile(r"(?:OPENAI|ANTHROPIC|CLAUDE|GROQ|MISTRAL|COHERE|REPLICATE|HUGGING_?FACE|HF|DEEPSEEK|XAI|GROK|"
                     r"PERPLEXITY|OPENROUTER|ELEVENLABS|TOGETHER|FIREWORKS)_?(?:API_?)?(?:KEY|TOKEN|SECRET)")
_PUBLIC_ON_PURPOSE = re.compile(r"PUBLISHABLE|PUBLIC_KEY|SITE_KEY|ANON|CLIENT_ID|_PK$|MEASUREMENT_ID|APP_ID")

JS_LANGS = frozenset({"javascript", "jsx", "typescript", "tsx", "vue", "svelte", "astro", "html"})
STATIC_DIRS = frozenset({"public", "static", "www", "wwwroot"})
CLIENTISH_DIRS = frozenset({"client", "frontend", "front-end", "web-client", "components", "hooks", "public", "static",
                            "www", "ui", "pages", "views-client", "spa"})
SERVER_DIRS = frozenset({"server", "api", "backend", "functions", "lambda", "lambdas", "scripts", "tools", "bin",
                         "migrations", "seed", "seeds", "cron", "workers", "worker", "edge-functions"})
_SERVER_FILE = re.compile(r"(?:^|/)(?:middleware|instrumentation)\.[jt]sx?$|\.server\."
                          r"|(?:^|/)\+(?:page|layout)?\.?server\."
                          r"|(?:^|/)\+server\.|(?:^|/)hooks\.server\.|(?:^|/)route\.[jt]sx?$|\.config\.[cm]?[jt]s$")
_DIRECTIVE = re.compile(r"""['"](use client|use server)['"]""")


def directive(head: str) -> str | None:
    """'use client' / 'use server' if the file starts with one (after comments and blank lines).

    A loop, not a regex: the obvious regex `(?:comment\\s*)*` backtracks exponentially on files that start
    with many comments (found on a real 10k-file repo, where it hung the scan).
    """
    i, n = 0, len(head)
    while i < n:
        if head[i].isspace():
            i += 1
        elif head.startswith("//", i):
            j = head.find("\n", i)
            i = n if j == -1 else j + 1
        elif head.startswith("/*", i):
            j = head.find("*/", i + 2)
            if j == -1:
                return None
            i = j + 2
        else:
            break
    m = _DIRECTIVE.match(head, i)
    return m.group(1) if m else None


_SECRETISH_NAME = re.compile(r"KEY|SECRET|TOKEN|PASS|PWD|CREDENTIAL|AUTH|PRIVATE|DSN|DATABASE_URL|_URI$|CONN|SALT")


def public_on_purpose(name: str) -> bool:
    """Names of values that are meant to be public (publishable keys, anon keys, site keys, client ids)."""
    return bool(_PUBLIC_ON_PURPOSE.search(name.upper()))


def secretish_env_name(name: str) -> bool:
    return bool(_SECRETISH_NAME.search(name.upper())) and not public_on_purpose(name)


def is_client_env_name(name: str) -> bool:
    return name.startswith(CLIENT_ENV_PREFIXES)


def sensitive_client_env(name: str) -> Literal["service_role", "ai", "secret"] | None:
    """Why a client-exposed variable name looks like it holds a server secret (None = looks fine)."""
    if not is_client_env_name(name) or _PUBLIC_ON_PURPOSE.search(name):
        return None
    if re.search(r"SERVICE_?ROLE", name):
        return "service_role"
    if _AI_KEY.search(name):
        return "ai"
    if _SENSITIVE.search(name):
        return "secret"
    return None


def frontend_roots(package_jsons: Mapping[str, str]) -> dict[str, FrontKind | None]:
    """`package_jsons` maps a project root ("." or "web") to its package.json text. None = not a front end."""
    kinds: dict[str, FrontKind | None] = {}
    for root, text in package_jsons.items():
        deps = js_deps(text)
        if "next" in deps:
            kinds[root] = "nextjs"
        elif deps & META_PACKAGES:
            kinds[root] = "meta"
        elif deps & CLIENT_PACKAGES:
            kinds[root] = "mixed" if deps & SERVER_PACKAGES else "client"
        else:
            kinds[root] = None
    return kinds


def _root_of(path: str, roots: Mapping[str, FrontKind | None]) -> tuple[str, FrontKind | None] | None:
    """The deepest project root containing `path` (a nested backend/ package beats the repo root)."""
    matches = [(r, k) for r, k in roots.items() if r == "." or path.startswith(r + "/")]
    if not matches:
        return None
    return max(matches, key=lambda rk: -1 if rk[0] == "." else len(rk[0]))


def reaches_browser(path: str, language: str, roots: Mapping[str, FrontKind | None], head: str) -> bool:
    """`head` = the first ~2 KB of the file (for 'use client' / 'use server' directives)."""
    if language not in JS_LANGS and not path.endswith(".map"):
        return False
    lower = path.lower()
    parts = lower.split("/")
    dirs = parts[:-1]
    mode = directive(head)
    if _SERVER_FILE.search(lower) or mode == "use server":
        return False
    if "pages" in dirs and "api" in dirs[dirs.index("pages") + 1:]:
        return False  # Next.js pages/api/** runs on the server
    if any(d in STATIC_DIRS for d in dirs):
        return True   # served as-is
    found = _root_of(lower, {k.lower(): v for k, v in roots.items()})
    if found is None or found[1] is None:
        return False
    root, kind = found
    rel_dirs = (lower[len(root) + 1:] if root != "." else lower).split("/")[:-1]
    if any(d in SERVER_DIRS for d in rel_dirs):
        return False
    if mode == "use client":
        return True
    if kind == "client":
        return True
    if kind == "nextjs":
        if "app" in rel_dirs:
            return False  # app router: server components unless 'use client' (checked above)
        return bool({"pages", "components", "hooks"} & set(rel_dirs))
    if kind == "meta":
        return True
    return bool(CLIENTISH_DIRS & set(rel_dirs))  # mixed server+client package: only client-ish folders
