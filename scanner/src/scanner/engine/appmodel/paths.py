"""URL path helpers shared by every adapter: joining prefixes, normalising parameters, Express-style matching.

One canonical form is used for ids, fingerprints and comparisons: parameters become `{name}`, so FastAPI's
`/users/{user_id}` and Express's `/users/:userId` are written the same way.
"""

from __future__ import annotations

import re
from functools import lru_cache

_EXPRESS_PARAM = re.compile(r":([A-Za-z_$][\w$]*)(?:\([^)]*\))?\??")
_FASTAPI_PARAM = re.compile(r"\{([A-Za-z_]\w*)(?::[^}]*)?\}")
_EXPRESS_SPLAT = re.compile(r"(?<=/)\*(\w*)")


def join(prefix: str, path: str) -> str:
    """Join URL pieces the way routers do: exactly one slash between them; '' and '/' add nothing."""
    if not prefix or prefix == "/":
        return path if path.startswith("/") or not path else "/" + path
    if not path:
        return prefix
    return prefix.rstrip("/") + "/" + path.lstrip("/") if path != "/" else prefix.rstrip("/") + "/"


@lru_cache(maxsize=8192)
def canonical(path: str) -> str:
    """`/api/Users/:id(\\d+)?/` -> `/api/users/{id}`: lower-case, params as {name}, no trailing slash."""
    p = _FASTAPI_PARAM.sub(lambda m: "{" + m.group(1) + "}", path)
    p = _EXPRESS_PARAM.sub(lambda m: "{" + m.group(1) + "}", p)
    p = _EXPRESS_SPLAT.sub(lambda m: "{" + (m.group(1) or "rest") + "}", p)
    p = p.lower()
    if len(p) > 1:
        p = p.rstrip("/")
    return p or "/"


def shape(path: str) -> str:
    """`/users/{userId}/posts` -> `/users/{}/posts`: what fingerprints use, so renaming a parameter (`:id` ->
    `:userId`) doesn't turn an accepted finding into a "new" one."""
    return re.sub(r"\{[^}]*\}", "{}", canonical(path))


def params(path: str) -> list[str]:
    return re.findall(r"\{([^}]+)\}", canonical_keep_case(path))


def canonical_keep_case(path: str) -> str:
    p = _FASTAPI_PARAM.sub(lambda m: "{" + m.group(1) + "}", path)
    return _EXPRESS_PARAM.sub(lambda m: "{" + m.group(1) + "}", p)


def segments(path: str) -> list[str]:
    return list(_segments(path))


@lru_cache(maxsize=8192)
def _segments(path: str) -> tuple[str, ...]:
    return tuple(s for s in canonical(path).split("/") if s)


def _seg_match(pattern: str, actual: str) -> bool:
    return pattern == actual or pattern.startswith("{") or actual.startswith("{") or pattern == "*"


def use_matches(use_path: str, route_path: str) -> bool:
    """Does `app.use(use_path, mw)` run for requests to `route_path`? Express matches whole leading segments:
    '/api' covers '/api' and '/api/x' but not '/apix'; a parameter segment matches any segment."""
    up, rp = segments(use_path), segments(route_path)
    if len(up) > len(rp):
        return False
    return all(_seg_match(a, b) for a, b in zip(up, rp, strict=False))


def route_id(framework: str, method: str, path: str) -> str:
    return f"{framework}:{method.upper()}:{canonical(path)}"
