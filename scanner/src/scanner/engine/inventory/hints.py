"""Cheap project hints: where the sub-projects are, which frameworks they probably use,
and which package managers are in play.

These are hints, not conclusions. The route-reading features confirm them from the code.
The caller passes in manifest contents (this module never opens files itself).
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterable, Mapping

from scanner.engine.inventory.classify import in_app_code
from scanner.shared.models import FileEntry

ROOT_MARKERS = ("package.json", "pyproject.toml", "requirements.txt", "setup.py", "pipfile")
HINT_ROLES = frozenset({"manifest", "lockfile"})

JS_FRAMEWORKS = {
    "next": "nextjs", "react": "react", "vite": "vite", "express": "express", "fastify": "fastify",
    "koa": "koa", "@nestjs/core": "nestjs", "hono": "hono", "vue": "vue", "nuxt": "nuxt",
    "svelte": "svelte", "@sveltejs/kit": "sveltekit", "@remix-run/node": "remix", "astro": "astro",
    "@supabase/supabase-js": "supabase", "@supabase/ssr": "supabase", "firebase": "firebase",
    "firebase-admin": "firebase", "mongodb": "mongodb", "mongoose": "mongodb", "prisma": "prisma",
    "@prisma/client": "prisma", "drizzle-orm": "drizzle", "pg": "postgres", "mysql2": "mysql",
    "sequelize": "sequelize", "jsonwebtoken": "jwt", "next-auth": "next-auth", "@clerk/nextjs": "clerk",
    "stripe": "stripe", "openai": "openai", "@anthropic-ai/sdk": "anthropic",
}
PY_FRAMEWORKS = {
    "fastapi": "fastapi", "flask": "flask", "django": "django", "starlette": "starlette",
    "sqlalchemy": "sqlalchemy", "sqlmodel": "sqlalchemy", "supabase": "supabase",
    "firebase-admin": "firebase", "pymongo": "mongodb", "motor": "mongodb", "psycopg": "postgres",
    "psycopg2": "postgres", "psycopg2-binary": "postgres", "asyncpg": "postgres", "pyjwt": "jwt",
    "python-jose": "jwt", "stripe": "stripe", "openai": "openai", "anthropic": "anthropic",
    "streamlit": "streamlit", "gradio": "gradio",
}
PACKAGE_MANAGERS = {
    "package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "yarn", "pnpm-lock.yaml": "pnpm",
    "bun.lock": "bun", "bun.lockb": "bun", "poetry.lock": "poetry", "uv.lock": "uv", "pipfile.lock": "pipenv",
    "pdm.lock": "pdm", "requirements.txt": "pip",
}
_PY_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def project_roots(files: Iterable[FileEntry]) -> list[str]:
    roots: set[str] = set()
    for f in files:
        if f.role not in HINT_ROLES or not in_app_code(f.path):
            continue
        folder, _, base = f.path.rpartition("/")
        if base.lower() in ROOT_MARKERS:
            roots.add(folder or ".")
    return sorted(roots, key=lambda r: (r != ".", r))


def package_managers(files: Iterable[FileEntry]) -> list[str]:
    found = {PACKAGE_MANAGERS[b] for f in files if (b := f.path.rsplit("/", 1)[-1].lower()) in PACKAGE_MANAGERS}
    return sorted(found)


def js_deps(text: str) -> set[str]:
    """Lower-cased dependency names from a package.json (all sections). Empty on bad JSON."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return set()
    if not isinstance(data, dict):
        return set()
    names: set[str] = set()
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        section = data.get(key)
        if isinstance(section, dict):
            names.update(str(k).lower() for k in section)
    return names


def _req_name(line: str) -> str | None:
    line = line.split("#", 1)[0].strip()
    if not line or line.startswith("-"):
        return None
    m = _PY_REQ_NAME.match(line)
    return m.group(1).lower().replace("_", "-") if m else None


def _py_deps_requirements(text: str) -> set[str]:
    return {n for line in text.splitlines() if (n := _req_name(line))}


def _py_deps_pyproject(text: str) -> set[str]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return set()
    names: set[str] = set()
    project = data.get("project", {})
    for dep in project.get("dependencies", []) or []:
        if isinstance(dep, str) and (n := _req_name(dep)):
            names.add(n)
    for group in (project.get("optional-dependencies", {}) or {}).values():
        for dep in group or []:
            if isinstance(dep, str) and (n := _req_name(dep)):
                names.add(n)
    poetry = data.get("tool", {}).get("poetry", {})
    for key in ("dependencies", "dev-dependencies"):
        section = poetry.get(key, {})
        if isinstance(section, dict):
            names.update(str(k).lower() for k in section)
    return names


def framework_hints(manifests: Mapping[str, str]) -> list[str]:
    """`manifests` maps repo path -> text for package.json / requirements*.txt / pyproject.toml / Pipfile."""
    hints: set[str] = set()
    for path, text in manifests.items():
        if not in_app_code(path):
            continue  # a vendored package.json says nothing about the app's own frameworks
        base = path.rsplit("/", 1)[-1].lower()
        if base == "package.json":
            hints.update(JS_FRAMEWORKS[d] for d in js_deps(text) if d in JS_FRAMEWORKS)
        elif base == "pyproject.toml":
            hints.update(PY_FRAMEWORKS[d] for d in _py_deps_pyproject(text) if d in PY_FRAMEWORKS)
        elif base.startswith("requirements") and base.endswith(".txt"):
            hints.update(PY_FRAMEWORKS[d] for d in _py_deps_requirements(text) if d in PY_FRAMEWORKS)
        elif base == "pipfile":
            # Pipfile is TOML with [packages] / [dev-packages]
            try:
                data = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                continue
            for key in ("packages", "dev-packages"):
                for d in (data.get(key) or {}):
                    if str(d).lower() in PY_FRAMEWORKS:
                        hints.add(PY_FRAMEWORKS[str(d).lower()])
    return sorted(hints)


def is_hint_source(path: str) -> bool:
    base = path.rsplit("/", 1)[-1].lower()
    return base in {"package.json", "pyproject.toml", "pipfile"} or (
        base.startswith("requirements") and base.endswith(".txt")
    )
