"""Made-up, typo-squatted and suspicious packages (BLUEPRINT C19). Pure: registry facts come in as PackageMeta.

Why this matters for AI-built apps: models invent package names, and attackers register the popular invented
ones ("slopsquatting"). So the first question is simply "does this package exist?"; typos and newness come next.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import UTC, datetime
from functools import lru_cache
from importlib import resources

from pydantic import JsonValue

from scanner.engine.deps import pyversions
from scanner.shared.deps import Dependency, PackageMeta
from scanner.shared.findings import Finding, Location, Severity, fingerprint

OWASP = ["A06:2021-Vulnerable and Outdated Components", "A08:2021-Software and Data Integrity Failures"]
NEW_DAYS = 30
LOW_DOWNLOADS = 1_000   # per week (npm)
REGISTRY_NAME = {"npm": "npm", "PyPI": "PyPI"}


# ---------------------------------------------------------------- popular names


@lru_cache(maxsize=2)
def popular(ecosystem: str) -> frozenset[str]:
    fname = "popular-npm.txt" if ecosystem == "npm" else "popular-pypi.txt"
    text = resources.files("scanner.engine.deps").joinpath("data", fname).read_text(encoding="utf-8")
    names = (line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#"))
    if ecosystem == "PyPI":
        return frozenset(pyversions.normalize_name(n) for n in names)
    return frozenset(n.lower() for n in names)


def osa_distance(a: str, b: str, limit: int) -> int:
    """Damerau-Levenshtein (optimal string alignment): edits incl. swapping two neighbours. Stops above `limit`."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def _deletions(word: str) -> set[str]:
    return {word[:i] + word[i + 1:] for i in range(len(word))}


class TypoIndex:
    """Find popular names within a small edit distance without comparing against all of them.

    Every popular name is stored under itself and its one-character deletions. Two names within one substitution,
    swap or insertion share at least one such key, so a lookup touches a handful of candidates, not 5,000.
    """

    def __init__(self, names: frozenset[str]) -> None:
        self.names = names
        self.by_key: dict[str, set[str]] = defaultdict(set)
        self.by_squashed: dict[str, str] = {}
        for n in names:
            self.by_key[n].add(n)
            for d in _deletions(n):
                self.by_key[d].add(n)
            self.by_squashed.setdefault(_squash(n), n)

    def near(self, name: str) -> str | None:
        """A popular name this one could be a typo of (None if it IS popular or nothing is close)."""
        if name in self.names:
            return None
        squashed = self.by_squashed.get(_squash(name))
        if squashed and squashed != name:
            return squashed  # react_dom vs react-dom, @types/node vs types-node
        bare = name.split("/", 1)[-1] if name.startswith("@") else name
        if len(bare) < 5:
            return None  # short names are all within 2 edits of something: pure noise
        limit = 1 if len(bare) <= 7 else 2
        candidates = set(self.by_key.get(name, ()))
        for d in _deletions(name):
            candidates |= self.by_key.get(d, set())
        best: tuple[int, str] | None = None
        for c in candidates:
            dist = osa_distance(name, c, limit)
            if dist <= limit and (best is None or (dist, c) < best):
                best = (dist, c)
        return best[1] if best else None


def _squash(name: str) -> str:
    return re.sub(r"[-_.@/]", "", name.lower())


@lru_cache(maxsize=2)
def typo_index(ecosystem: str) -> TypoIndex:
    return TypoIndex(popular(ecosystem))


# ---------------------------------------------------------------- judging


def _finding(dep: Dependency, rule: str, title: str, sev: Severity, evidence: str, why: str, fix: str,
             details: dict[str, JsonValue], tags: list[str], confidence: str = "high") -> Finding:
    return Finding(
        check="deps", rule_id=rule, title=title, severity=sev, confidence=confidence,  # type: ignore[arg-type]
        location=Location(path=dep.path, line=dep.line), evidence=evidence,
        fingerprint=fingerprint(rule, dep.ecosystem, dep.name), cwe=["CWE-1357", "CWE-829"], owasp=OWASP,
        tags=tags, explanation=why, fix=fix,
        details={"ecosystem": dep.ecosystem, "package": dep.name, "version": dep.version, **details},
    )


def _age_days(created: str | None, now: datetime) -> float | None:
    if not created:
        return None
    try:
        t = datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=UTC)
    return (now - t).total_seconds() / 86400


def judge(dep: Dependency, meta: PackageMeta | None, *, extra_index: bool = False,
          now: datetime | None = None) -> list[Finding]:
    """Findings for one DIRECT dependency. `meta` None = registry not consulted (offline / private / popular)."""
    now = now or datetime.now(UTC)
    reg = REGISTRY_NAME[dep.ecosystem]
    typo = typo_index(dep.ecosystem).near(dep.name)
    out: list[Finding] = []
    if meta is not None and meta.exists is False:
        if dep.ecosystem == "PyPI" and extra_index:
            out.append(_finding(
                dep, "deps.dependency_confusion", f"Dependency confusion risk: {dep.name}", "high",
                f"{dep.name} is not on public PyPI, and pip is configured with --extra-index-url",
                "pip looks in BOTH the private and the public index and installs the highest version it finds. "
                "Anyone can publish this name on PyPI with a big version number and it will be installed instead.",
                "Use --index-url (one private index that proxies PyPI) instead of --extra-index-url, or register "
                "the name on PyPI yourself, and pin hashes (--require-hashes).", {}, ["dependency-confusion"]))
            return out
        why = (f"{dep.name} does not exist on {reg}. AI assistants often invent plausible package names; attackers "
               "watch for those names and publish malware under them (\"slopsquatting\"), so the next install could "
               "run their code.")
        if typo:
            why += f" It looks like a typo of the popular package '{typo}'."
        out.append(_finding(
            dep, "deps.missing_package", f"Package does not exist on {reg}: {dep.name}", "critical",
            f"{reg} returned 404 for '{dep.name}'" + (f" (did you mean '{typo}'?)" if typo else ""), why,
            "Remove the dependency or replace it with the real package you meant. Never install it to \"see\".",
            {"did_you_mean": typo}, ["made-up-package"] + (["typo"] if typo else [])))
        return out
    reasons: list[str] = []
    age = _age_days(meta.created, now) if meta else None
    low_downloads = meta is not None and meta.weekly_downloads is not None and meta.weekly_downloads < LOW_DOWNLOADS
    if age is not None and age < NEW_DAYS:
        reasons.append(f"first published {int(age)} day(s) ago")
    if typo:
        reasons.append(f"name is very close to the popular package '{typo}'")
    installs = bool(meta and dep.version and dep.version in meta.install_script_versions)
    if installs:
        reasons.append("runs an install script (code executes on `npm install`)")
    if low_downloads and meta is not None:
        reasons.append(f"only {meta.weekly_downloads} downloads last week")
    strong = (age is not None and age < NEW_DAYS) or low_downloads
    # An install script on its own is normal (esbuild, sqlite3, sharp ...): it only counts for barely-used packages.
    if reasons and (typo or (age is not None and age < NEW_DAYS) or (installs and low_downloads)):
        if typo and strong:
            sev: Severity = "high"
        elif len([r for r in reasons if "downloads" not in r]) >= 2 or (installs and strong):
            sev = "high"
        elif age is not None and age < NEW_DAYS:
            sev = "medium"
        else:
            sev = "low"
        title = (f"Possible typo-squat: {dep.name} (vs '{typo}')" if typo
                 else f"Suspicious package: {dep.name}")
        out.append(_finding(
            dep, "deps.suspicious_package", title, sev, "; ".join(reasons),
            "Packages that are brand new, barely used, named like a popular package, or that run code at install "
            "time are how most npm/PyPI supply-chain attacks start.",
            (f"Check you meant '{typo}'. " if typo else "") + "Look at the package's repository, owner and code "
            "before installing it; prefer well-known alternatives.",
            {"reasons": list[JsonValue](reasons), "did_you_mean": typo,
             "weekly_downloads": meta.weekly_downloads if meta else None},
            ["suspicious"] + (["typo"] if typo else []), confidence="medium" if meta is None else "high"))
    if meta is not None and meta.exists and dep.version and meta.versions and dep.version not in meta.versions:
        out.append(_finding(
            dep, "deps.version_not_published", f"{dep.name} {dep.version} is not published on {reg}", "medium",
            f"{reg} lists {len(meta.versions)} versions of {dep.name}, but not {dep.version}",
            "The locked version doesn't exist (any more): it was removed, yanked for a reason, or invented.",
            "Re-resolve the dependency with your package manager and commit the new lockfile.", {}, []))
    if meta is not None and dep.version and dep.version in meta.deprecated_versions:
        out.append(_finding(
            dep, "deps.deprecated", f"{dep.name} {dep.version} is deprecated", "low",
            f"{reg} marks {dep.name}@{dep.version} as deprecated",
            "Deprecated versions stop getting security fixes.", "Upgrade or replace it.", {}, ["deprecated"]))
    return out
