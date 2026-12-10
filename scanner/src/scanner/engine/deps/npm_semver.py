"""npm-style semantic versions and ranges (the subset of node-semver we need), pure Python.

Used to (a) compare an installed version with an advisory's "fixed" version, (b) test whether a version is inside
a declared range, and (c) find the lowest version a range allows (for projects without a lockfile).

Precedence follows semver 2.0: 1.0.0-alpha < 1.0.0-alpha.1 < 1.0.0-beta < 1.0.0; build metadata (+...) is ignored.
Ranges: `^1.2.3`, `~1.2`, `1.x`, `*`, `1.2.3 - 2.0.0`, `>=1 <2`, `a || b`. As in node-semver, a prerelease version
only satisfies a comparator set that mentions a prerelease of the same major.minor.patch.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering

_VERSION = re.compile(
    r"^\s*[v=]?\s*(\d{1,9})(?:\.(\d{1,9}))?(?:\.(\d{1,9}))?"
    r"(?:-([0-9A-Za-z\-]+(?:\.[0-9A-Za-z\-]+)*))?(?:\+[0-9A-Za-z\-.]+)?\s*$"
)
_PARTIAL = re.compile(r"^[v=]?\s*(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z\-.]+))?(?:\+\S+)?$")


@total_ordering
@dataclass(frozen=True)
class SemVer:
    major: int
    minor: int
    patch: int
    pre: tuple[int | str, ...] = ()

    @classmethod
    def parse(cls, text: str) -> SemVer | None:
        m = _VERSION.match(text)
        if not m or m.group(2) is None or m.group(3) is None:
            return None
        pre = tuple(int(p) if p.isdigit() else p for p in m.group(4).split(".")) if m.group(4) else ()
        return cls(int(m.group(1)), int(m.group(2)), int(m.group(3)), pre)

    @property
    def release(self) -> tuple[int, int, int]:
        return (self.major, self.minor, self.patch)

    def _pre_key(self) -> tuple[tuple[int, int | str], ...]:
        # numeric identifiers sort before alphanumeric ones
        return tuple((0, p) if isinstance(p, int) else (1, p) for p in self.pre)

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        if self.release != other.release:
            return self.release < other.release
        if not self.pre or not other.pre:
            return bool(self.pre) and not other.pre  # a prerelease is lower than the release
        return self._pre_key() < other._pre_key()

    def __str__(self) -> str:
        core = f"{self.major}.{self.minor}.{self.patch}"
        return core + ("-" + ".".join(str(p) for p in self.pre) if self.pre else "")


def parse(text: str) -> SemVer | None:
    return SemVer.parse(text)


def compare(a: str, b: str) -> int | None:
    """-1 / 0 / 1, or None if either isn't a valid version."""
    va, vb = SemVer.parse(a), SemVer.parse(b)
    if va is None or vb is None:
        return None
    return (va > vb) - (va < vb)


# ---------------------------------------------------------------- ranges

Comparator = tuple[str, SemVer]   # (op, version) with op in <, <=, >, >=, =


def _partial(text: str) -> tuple[int | None, int | None, int | None, tuple[int | str, ...]] | None:
    m = _PARTIAL.match(text.strip())
    if not m:
        return None

    def num(g: str | None) -> int | None:
        return None if g is None or g in "xX*" else int(g)

    pre = tuple(int(p) if p.isdigit() else p for p in m.group(4).split(".")) if m.group(4) else ()
    return num(m.group(1)), num(m.group(2)), num(m.group(3)), pre


def _expand(token: str) -> list[Comparator] | None:
    """One range token -> comparators. None if we don't understand it (tags like 'latest', URLs ...)."""
    op = ""
    for candidate in (">=", "<=", ">", "<", "=", "^", "~>", "~"):
        if token.startswith(candidate):
            op, token = candidate, token[len(candidate):].strip()
            break
    if token in ("", "*", "x", "X") and op in ("", "="):
        return []
    p = _partial(token)
    if p is None:
        return None
    major, minor, patch, pre = p
    if major is None:
        return [] if op in ("", "=", ">=", "<=") else None
    lo = SemVer(major, minor or 0, patch or 0, pre)
    if op in ("", "="):
        if minor is None:
            return [(">=", lo), ("<", SemVer(major + 1, 0, 0, (0,)))]
        if patch is None:
            return [(">=", lo), ("<", SemVer(major, minor + 1, 0, (0,)))]
        return [("=", lo)]
    if op == "^":
        if major > 0 or minor is None:
            hi = SemVer(major + 1, 0, 0, (0,))
        elif minor > 0 or patch is None:
            hi = SemVer(0, minor + 1, 0, (0,))
        else:
            hi = SemVer(0, 0, patch + 1, (0,))
        return [(">=", lo), ("<", hi)]
    if op in ("~", "~>"):
        hi = SemVer(major + 1, 0, 0, (0,)) if minor is None else SemVer(major, minor + 1, 0, (0,))
        return [(">=", lo), ("<", hi)]
    if op == ">" and (minor is None or patch is None):  # >1.2 means >=1.3.0
        nxt = SemVer(major + 1, 0, 0) if minor is None else SemVer(major, minor + 1, 0)
        return [(">=", nxt)]
    if op == "<=" and (minor is None or patch is None):  # <=1.2 means <1.3.0
        nxt = SemVer(major + 1, 0, 0, (0,)) if minor is None else SemVer(major, minor + 1, 0, (0,))
        return [("<", nxt)]
    return [(op, lo)]


def parse_range(spec: str) -> list[list[Comparator]] | None:
    """`a || b` -> [[comparators of a], [comparators of b]]. None if any part is not a version range."""
    sets: list[list[Comparator]] = []
    for part in spec.split("||"):
        part = part.strip()
        hyphen = re.match(r"^(\S+)\s+-\s+(\S+)$", part)
        if hyphen:
            lo, hi = _expand(">=" + hyphen.group(1)), _expand("<=" + hyphen.group(2))
            if lo is None or hi is None:
                return None
            sets.append(lo + hi)
            continue
        part = re.sub(r"(>=|<=|>|<|=|\^|~>|~)\s+", r"\1", part)  # ">= 1.2" -> ">=1.2"
        comps: list[Comparator] = []
        for token in part.split():
            c = _expand(token)
            if c is None:
                return None
            comps += c
        sets.append(comps)
    return sets


def _test(op: str, v: SemVer, bound: SemVer) -> bool:
    return {"<": v < bound, "<=": v <= bound, ">": v > bound, ">=": v >= bound, "=": v == bound}[op]


def satisfies(version: str, spec: str) -> bool | None:
    v = SemVer.parse(version)
    sets = parse_range(spec)
    if v is None or sets is None:
        return None
    for comps in sets:
        if not all(_test(op, v, b) for op, b in comps):
            continue
        if v.pre and not any(b.pre and b.release == v.release for _, b in comps if b.pre != (0,)):
            continue  # prereleases only match ranges that opt into that exact prerelease line
        return True
    return False


def lowest_allowed(spec: str) -> str | None:
    """The smallest release a range allows (what an old install could have). None if unbounded/unknown."""
    sets = parse_range(spec)
    if not sets:
        return None
    candidates: list[SemVer] = []
    for comps in sets:
        lows = [b for op, b in comps if op in (">=", "=")]
        lows += [SemVer(b.major, b.minor, b.patch + 1) for op, b in comps if op == ">"]
        if not comps:
            return "0.0.0"  # "*" allows anything
        if lows:
            candidates.append(max(lows))
        elif all(op in ("<", "<=") for op, _ in comps):
            candidates.append(SemVer(0, 0, 0))
    return str(min(candidates)) if candidates else None
