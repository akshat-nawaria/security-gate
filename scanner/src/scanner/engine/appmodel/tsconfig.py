"""Import aliases from tsconfig.json / jsconfig.json (`"paths": {"@/*": ["./*"]}`), so `@/lib/auth` can be followed.

Every real Next.js app imports its own code this way; without it a route's `withAuth` or `auth()` would look like a
package we can't read. tsconfig is "JSON with comments": comments and trailing commas are allowed, and `"@/*"`
contains `/*` inside a string, so comments are stripped by a small scanner that knows about strings.
"""

from __future__ import annotations

import json
import posixpath
from collections.abc import Mapping

from scanner.engine.appmodel.js_index import Alias

CONFIG_NAMES = ("tsconfig.json", "jsconfig.json")
MAX_EXTENDS = 4


def strip_jsonc(src: str) -> str:
    """Remove // and /* */ comments outside strings, and trailing commas before } or ]."""
    out: list[str] = []
    i, n = 0, len(src)
    in_str = False
    while i < n:
        c = src[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j == -1 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            i = n if j == -1 else j + 2
        else:
            out.append(c)
            i += 1
    text = "".join(out)
    # trailing commas: `,` followed only by whitespace and a closing bracket (outside strings: comments are gone and
    # a string can't contain a raw newline+bracket in valid JSON, so a simple scan is enough)
    cleaned: list[str] = []
    in_str = False
    k = 0
    while k < len(text):
        ch = text[k]
        if in_str:
            cleaned.append(ch)
            if ch == "\\" and k + 1 < len(text):
                cleaned.append(text[k + 1])
                k += 2
                continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            cleaned.append(ch)
        elif ch == ",":
            m = k + 1
            while m < len(text) and text[m] in " \t\r\n":
                m += 1
            if m >= len(text) or text[m] not in "}]":
                cleaned.append(ch)
        else:
            cleaned.append(ch)
        k += 1
    return "".join(cleaned)


def _load(src: str) -> dict[str, object] | None:
    try:
        data = json.loads(strip_jsonc(src))
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _norm(*parts: str) -> str:
    p = posixpath.normpath(posixpath.join(*[x for x in parts if x])) if any(parts) else "."
    return "" if p in (".", "") else p.lstrip("/")


def _compiler_options(path: str, configs: Mapping[str, str], depth: int = 0) -> tuple[dict[str, object], str]:
    """compilerOptions with local `extends` merged in (child wins), plus the folder its baseUrl is relative to."""
    data = _load(configs.get(path, "")) or {}
    here = posixpath.dirname(path)
    opts: dict[str, object] = {}
    base_dir = here
    ext = data.get("extends")
    if isinstance(ext, str) and ext.startswith(".") and depth < MAX_EXTENDS:
        parent = _norm(here, ext if ext.endswith(".json") else ext + ".json")
        if parent in configs:
            opts, base_dir = _compiler_options(parent, configs, depth + 1)
    own = data.get("compilerOptions")
    if isinstance(own, dict):
        if "baseUrl" in own or "paths" in own:
            base_dir = here                      # paths/baseUrl are relative to the config that sets them
        opts = {**opts, **own}
    return opts, base_dir


def aliases_from(configs: Mapping[str, str]) -> list[Alias]:
    """`configs`: repo path -> text of every tsconfig.json / jsconfig.json."""
    out: list[Alias] = []
    for path in configs:
        if path.rsplit("/", 1)[-1] not in CONFIG_NAMES:
            continue
        opts, base_dir = _compiler_options(path, configs)
        scope = posixpath.dirname(path)
        base_url = opts.get("baseUrl")
        root = _norm(base_dir, base_url) if isinstance(base_url, str) else _norm(base_dir)
        paths = opts.get("paths")
        if isinstance(paths, dict):
            for key, targets in paths.items():
                if not isinstance(key, str) or not isinstance(targets, list):
                    continue
                tgts = [t for t in targets if isinstance(t, str)]
                if key.endswith("/*"):
                    prefixes = tuple(_dir_prefix(root, t[:-1] if t.endswith("*") else t) for t in tgts)
                    out.append(Alias(scope, key[:-1], prefixes))
                elif key.endswith("*"):
                    out.append(Alias(scope, key[:-1], tuple(_dir_prefix(root, t.rstrip("*")) for t in tgts)))
                else:
                    out.append(Alias(scope, key, tuple(_norm(root, t) for t in tgts), exact=True))
        if isinstance(base_url, str):
            # `"baseUrl": "."` also lets code import `lib/auth` bare; only real files ever match, so packages don't
            out.append(Alias(scope, "", (root + "/" if root else "",)))
    return out


def _dir_prefix(root: str, target: str) -> str:
    p = _norm(root, target)
    return p + "/" if p else ""
