"""Masking and redaction. Every check that might touch a secret goes through here.

- `mask(value)`      → what a report may show for a secret we *know* about.
- `redact_text(s)`   → safety net for text around it (evidence lines): masks any other long random-looking token,
                       so a second, undetected secret on the same line can't slip out.
"""

from __future__ import annotations

import math
import re
from collections import Counter

ELLIPSIS = "..."  # ASCII: Windows consoles (cp1252) garble or crash on "…"
MIN_LEN_FOR_TAIL = 20  # below this, even 4 characters is too much of the secret

# A provider prefix is a short single-case word plus a separator (sk_, ghp_, xoxb-, PMAK-, r8_ ...), optionally
# followed by a well-known second word (sk_live_, sk-proj-, github_pat_, dop_v1_). Anything else could be random
# characters of the secret itself, so it is not shown.
_FIRST = re.compile(r"^(?:[a-z][a-z0-9]{0,6}|[A-Z][A-Z0-9]{0,6})[_\-.]")
_SECOND_WORDS = frozenset({"live", "test", "proj", "svcacct", "admin", "ant", "or", "secret", "publishable", "v1",
                           "pat", "api03", "admin01", "st", "pt", "sa", "ct", "eyJ"})
# Candidate tokens for the safety net: long runs of token characters (base64 may end in "=").
# "=" and "." are NOT token characters here, so `NAME=value` and dotted names split into separate pieces.
_TOKEN = re.compile(r"[A-Za-z0-9_\-+/]{20,}={0,2}")


def entropy(s: str) -> float:
    """Shannon entropy in bits per character. Random base64 ≈ 5-6, hex ≈ 4, English words ≈ 2.5-3.5."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def provider_prefix(value: str) -> str:
    m = _FIRST.match(value)
    if not m:
        return ""
    prefix = m.group(0)
    second = re.match(r"([A-Za-z0-9]{1,11})[_\-.]", value[len(prefix):])
    if second and second.group(1) in _SECOND_WORDS:
        prefix += second.group(0)
    # Only treat it as a prefix if it is short and plenty of the value remains hidden.
    if len(prefix) > 12 or len(value) - len(prefix) < 12:
        return ""
    return prefix


def mask(value: str, prefix: str | None = None) -> str:
    """`sk_live_…9fQx (32 chars)` — prefix + last 4 for long values, `**** (9 chars)` for short ones."""
    pre = provider_prefix(value) if prefix is None else prefix
    if prefix is not None and not value.startswith(prefix):
        pre = ""
    tail = value[-4:] if len(value) >= MIN_LEN_FOR_TAIL else ""
    body = f"{pre}{ELLIPSIS}{tail}" if (pre or tail) else "****"
    return f"{body} ({len(value)} chars)"


def looks_random(token: str) -> bool:
    """Heuristic for the safety net: long, mixed, high entropy, and not an obvious path or dotted name."""
    if len(token) < 20:
        return False
    if not re.search(r"[0-9]", token) or not re.search(r"[A-Za-z]", token):
        return False  # random tokens nearly always mix letters and digits; CONSTANT_NAMES and words don't
    if token.count("/") >= 3:
        return False  # paths
    return entropy(token) >= 3.6


def redact_text(text: str) -> str:
    return _TOKEN.sub(lambda m: mask(m.group(0)) if looks_random(m.group(0)) else m.group(0), text)
