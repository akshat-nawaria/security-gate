"""The generic rule: a secret-like NAME assigned a random-looking LITERAL.

This is the noisy rule, so it is deliberately strict. It never scans blindly: the caller hands it the positions
where a secret-like keyword occurs, and it only looks at a short window after each one.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from scanner.engine.secrets.validators import is_placeholder
from scanner.shared.redact import entropy

PASSWORD_WORDS = ("password", "passwd", "pwd", "passphrase")
SECRET_WORDS = ("secret", "token", "api_key", "apikey", "api-key", "access_key", "accesskey", "private_key",
                "privatekey", "credential", "auth_key", "authkey", "signing_key", "encryption_key")
KEYWORDS = PASSWORD_WORDS + SECRET_WORDS

# Names that contain a keyword but describe something that is not itself a secret.
NOT_SECRET_NAME = re.compile(
    r"(?i)(?:_|-|\.|^|(?<=[a-z]))(?:url|uri|endpoint|path|file|dir|name|type|label|placeholder|hint|field|input|"
    r"header|length|len|min|max|pattern|regex|policy|prefix|suffix|count|ttl|expires?|expiry|expiration|route|param|"
    r"env|var|id|ids|key_?name|reset|forgot|confirm|confirmation|strength|rules?|validator|validation|error|message|"
    r"msg|text|title|description|desc|class|style|selector|icon|visible|visibility|enabled|required|mode|version|"
    r"format|location|storage|cookie_?name|query|lifetime|timeout|limit|size|hash|hashed|digest|salt_?rounds|"
    r"button|link|page|view|form|component|state|status|key_?id|index|position|kind|scheme|tooltip|advice|address|"
    r"addr|caption|heading|prompt|identifier|identity|ident|usage|counter|tokens?_?used)(?:s)?$"
)
# UI/i18n keys and functions that START with a describing word: LABEL_PASSWORD, TITLE_TOKENSALE, showPassword.
NOT_SECRET_FIRST_WORD = frozenset({
    "label", "title", "tooltip", "placeholder", "hint", "caption", "msg", "message", "text", "btn", "button",
    "error", "err", "help", "desc", "info", "heading", "link", "nav", "menu", "tab", "prompt", "question", "confirm",
    "repeat", "initial", "show", "hide", "toggle", "enter", "forgot", "reset", "invalid", "wrong", "missing",
    "validate", "is", "has", "on", "handle", "set", "get", "use",
})
_WORD = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")


def first_word(name: str) -> str:
    """`LABEL_PASSWORD` -> label, `showPassword` -> show, `this.apiKey` -> api (the last dotted part counts)."""
    words = _WORD.findall(name.rsplit(".", 1)[-1])
    return words[0].lower() if words else ""


I18N_DIRS = frozenset({"i18n", "l10n", "locale", "locales", "lang", "langs", "translations", "translation"})
NAME_CHARS = re.compile(r"[A-Za-z0-9_.\-]")
# The assignment right after the name: =, :, =>, := (but not ==, !=, ===, ::)
ASSIGN = re.compile(r"[\"'`]?[ \t]{0,4}(?:=>|:=|=(?!=)|:(?!:))[ \t]{0,4}")  # never across a line break
QUOTED = re.compile(r"([\"'`])([^\"'`\r\n]{6,300})\1")
UNQUOTED = re.compile(r"([^\s\"'`,;#]{6,300})")
# A namespaced identifier ("bootstrap:defi-tokens:v1", "wm-free-panel-access-v1"): lower-case words joined by
# separators. Real generated secrets are not built like that.
IDENTIFIER_LIKE = re.compile(r"^[a-z0-9]+(?:[:\-_./][a-z0-9]+){2,}$")

UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
VERSION = re.compile(r"^v?\d+(?:\.\d+)+")
# a CVSS vector ("AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", optionally "CVSS:3.1/" first): a score, not a secret
CVSS_VECTOR = re.compile(r"^(?:CVSS:[234](?:\.\d)?/)?(?:[A-Z]{1,3}:[A-Z](?:/|$)){4,}")
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")           # value is the NAME of an env variable
WORDS = re.compile(r"^[a-z]+(?:[A-Z][a-z]+)*$|^[a-z]+(?:[_\-.][a-z]+)*$|^[A-Z][a-z]+(?:[A-Z][a-z]+)*$")
CODE_REF = re.compile(r"(?i)process\.env|os\.environ|getenv|import\.meta|env\(|config\(|settings\.|\(\)"
                      r"|\bself\.|this\.")
NOT_A_LITERAL_START = ("$", "%", "{", "[", "(", "@", "#", "/", "./", "~", "\\", "sha", "?")  # refs, paths, hashes
UNQUOTED_LANGS = frozenset({"env", "yaml", "ini", "toml", "text", "other"})


@dataclass(frozen=True)
class GenericHit:
    name: str
    value: str
    start: int          # offset of the value in the text
    end: int
    password_like: bool
    strong: bool        # very random-looking → medium confidence instead of low


def _expand_name(text: str, start: int, end: int) -> tuple[int, int]:
    s, e = start, end
    limit_left, limit_right = max(0, start - 64), min(len(text), end + 64)
    while s > limit_left and NAME_CHARS.match(text[s - 1]):
        s -= 1
    while e < limit_right and NAME_CHARS.match(text[e]):
        e += 1
    return s, e


def classes(value: str) -> int:
    return sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))


def value_ok(name: str, value: str, password_like: bool) -> bool:
    v = value.strip()
    low = v.lower()
    if not v.isascii():
        return False  # natural-language text (translations), or bytes we couldn't decode
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", v):
        return False  # a blockchain address: public by definition
    if " " in v or is_placeholder(v) or v.startswith(NOT_A_LITERAL_START):
        return False
    if "://" in v or CODE_REF.search(v) or UUID.match(v) or VERSION.match(v) or ENV_NAME.match(v):
        return False
    if low in {"true", "false", "null", "none", "undefined", "nil", "required", "optional", "string", "bearer"}:
        return False
    if low.startswith("data:") or v.isdigit() or WORDS.match(v) or CVSS_VECTOR.match(v):
        return False
    if low in name.lower() or name.lower().endswith(low):
        return False
    if re.match(r"^[\w\-]+\.(?:[a-z]{2,5})$", v, re.I):  # a file name like server.key / creds.json
        return False
    if password_like:
        return len(v) >= 6 and classes(v) >= 2
    if IDENTIFIER_LIKE.match(v) and entropy(v) < 4.0:
        return False
    return len(v) >= 8 and classes(v) >= 2 and entropy(v) >= 3.0


def find(text: str, keyword_spans: list[tuple[int, int]], language: str) -> list[GenericHit]:
    """`keyword_spans`: where the prefilter saw a generic keyword (start, end offsets)."""
    hits: list[GenericHit] = []
    seen_values: set[int] = set()
    allow_unquoted = language in UNQUOTED_LANGS
    for kstart, kend in keyword_spans:
        ns, ne = _expand_name(text, kstart, kend)
        name = text[ns:ne].strip(".-")
        if ns > 0 and text[ns - 1] in "{$%":
            continue  # a reference like ${REDIS_TOKEN:?required} or %(password)s, not an assignment
        if not name or NOT_SECRET_NAME.search(name) or first_word(name) in NOT_SECRET_FIRST_WORD:
            continue
        m = ASSIGN.match(text, ne)
        if not m:
            continue
        pos = m.end()
        q = QUOTED.match(text, pos)
        if q:
            value, vstart = q.group(2), q.start(2)
        elif allow_unquoted:
            u = UNQUOTED.match(text, pos)
            if not u:
                continue
            value, vstart = u.group(1), u.start(1)
        else:
            continue  # in code, only literal strings count
        if vstart in seen_values:
            continue
        low_name = name.lower()
        password_like = any(w in low_name for w in PASSWORD_WORDS)
        if not value_ok(name, value, password_like):
            continue
        seen_values.add(vstart)
        strong = len(value) >= 20 and entropy(value) >= 4.0
        hits.append(GenericHit(name, value, vstart, vstart + len(value), password_like, strong))
    return hits
