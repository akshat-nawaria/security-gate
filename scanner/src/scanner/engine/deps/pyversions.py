"""Python package names and versions (PEP 503 / PEP 440), on top of the `packaging` library pip itself uses."""

from __future__ import annotations

import re

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

_NAME = re.compile(r"^([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$")


def normalize_name(name: str) -> str:
    """PEP 503: `Django_REST.framework` -> `django-rest-framework` (how PyPI and OSV compare names)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def valid_name(name: str) -> bool:
    return bool(_NAME.match(name))


def parse(version: str) -> Version | None:
    try:
        return Version(version)
    except InvalidVersion:
        return None


def compare(a: str, b: str) -> int | None:
    va, vb = parse(a), parse(b)
    if va is None or vb is None:
        return None
    return (va > vb) - (va < vb)


def pinned_version(spec: str) -> str | None:
    """`==1.2.3` or `===1.2.3` -> "1.2.3"; anything looser (ranges, `==1.2.*`) -> None."""
    try:
        specs = list(SpecifierSet(spec))
    except InvalidSpecifier:
        return None
    if len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version:
        return specs[0].version
    return None


def satisfies(version: str, spec: str) -> bool | None:
    v = parse(version)
    if v is None:
        return None
    try:
        return SpecifierSet(spec).contains(v, prereleases=True)
    except InvalidSpecifier:
        return None


def lowest_allowed(spec: str) -> str | None:
    """Smallest version a specifier set allows, for scanning unpinned projects. None = no lower bound / unknown."""
    try:
        specs = list(SpecifierSet(spec))
    except InvalidSpecifier:
        return None
    lows: list[Version] = []
    for s in specs:
        v = parse(s.version.replace(".*", ".0"))
        if v is None:
            continue
        if s.operator in (">=", "==", "===", "~="):
            lows.append(v)
        elif s.operator == ">":
            lows.append(Version(f"{v.base_version}.post0"))  # just above v
    return str(max(lows)) if lows else None


def poetry_to_pep440(spec: str) -> str:
    """Poetry's `^1.2.3` / `~1.2` / `1.2.*` / `*` -> a PEP 440 specifier string."""
    spec = spec.strip()
    if spec in ("", "*"):
        return ""
    out: list[str] = []
    for part in spec.split(","):
        part = part.strip()
        m = re.match(r"^([\^~])\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?", part)
        if not m:
            out.append(part if re.match(r"^[<>=!~]", part) else f"=={part}")
            continue
        op, major, minor, patch = m.group(1), int(m.group(2)), m.group(3), m.group(4)
        low = ".".join(x for x in (str(major), minor, patch) if x is not None)
        if op == "^":
            if major > 0 or minor is None:
                high = f"{major + 1}"
            elif int(minor) > 0 or patch is None:
                high = f"0.{int(minor) + 1}"
            else:
                high = f"0.0.{int(patch) + 1}"
        else:  # ~
            high = f"{major + 1}" if minor is None else f"{major}.{int(minor) + 1}"
        out += [f">={low}", f"<{high}"]
    return ",".join(out)
