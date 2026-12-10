"""The small vocabulary the secret rules are written in."""

from __future__ import annotations

import random
import re
import string
from collections.abc import Callable
from dataclasses import dataclass

from scanner.shared.findings import Confidence, Severity


@dataclass(frozen=True)
class MatchContext:
    """What a validator may look at: the value, a lowercase window around it, and the file's keywords."""

    value: str
    around: str                 # lowercase text, ±300 characters around the match
    keywords: frozenset[str]    # every prefilter keyword present anywhere in the file
    path: str


@dataclass(frozen=True)
class Verdict:
    """A validator's answer. Any field left None keeps the rule's default."""

    keep: bool = True
    severity: Severity | None = None
    confidence: Confidence | None = None
    title: str | None = None
    public: bool | None = None
    tags: tuple[str, ...] = ()
    note: str | None = None     # appended to the explanation
    label: str | None = None    # shown instead of the usual mask (e.g. "JWT, role=anon")


KEEP = Verdict()
DROP = Verdict(keep=False)

Validator = Callable[[MatchContext], Verdict]


@dataclass(frozen=True)
class SecretRule:
    id: str
    provider: str
    title: str
    pattern: re.Pattern[str]
    keywords: tuple[str, ...]           # lowercase; the rule's regex only runs if one occurs in the file
    severity: Severity
    fix: str
    confidence: Confidence = "high"
    public_by_design: bool = False      # e.g. Supabase anon key, Firebase web config: meant for the browser
    validate: Validator | None = None
    group: int = 1                      # regex group that holds the secret value
    only_files: Callable[[str], bool] | None = None  # path filter (e.g. .netrc only)
    cwe: tuple[str, ...] = ("CWE-798",)
    show_prefix: int = 0                # characters of a separator-less prefix to show (AKIA, AIza ...)
    explanation: str = ""
    positives: tuple[str, ...] = ()     # lines that must produce this rule
    negatives: tuple[str, ...] = ()     # lines that must NOT produce this rule


ALNUM = string.ascii_letters + string.digits
HEX = "0123456789abcdef"
B64URL = ALNUM + "-_"


def fake(prefix: str, n: int, alphabet: str = ALNUM, suffix: str = "") -> str:
    """A deterministic, token-shaped test value.

    Test secrets are generated, never written literally, so this repository contains nothing that GitHub push
    protection (or our own scanner, scanning itself) would mistake for a leaked key.
    """
    rng = random.Random(f"{prefix}|{n}|{alphabet}|{suffix}")  # noqa: S311 - test data, not cryptography
    return prefix + "".join(rng.choice(alphabet) for _ in range(n)) + suffix
