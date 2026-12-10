"""Offline validators: they look only at the value and its surroundings, never at the network."""

from __future__ import annotations

import base64
import binascii
import json
import re
import time
import zlib

from scanner.engine.secrets.model import DROP, KEEP, MatchContext, Verdict
from scanner.shared.findings import Severity

# ---------------------------------------------------------------- placeholders shared by all rules

PLACEHOLDER_WORDS = (
    "example", "xxxx", "your_", "your-", "yourkey", "dummy", "sample", "placeholder", "redacted", "changeme",
    "change_me", "replace", "insert", "fake", "todo", "secret_here", "key_here", "token_here", "<", ">",
    "${", "{{", "%(", "....", "****", "0000000000", "1234567890", "abcdefghij", "lorem",
)


def is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(w in low for w in PLACEHOLDER_WORDS) or len(set(low)) <= 2:  # "xxx", "abab"
        return True
    # A random 16+ character token uses many different characters; "aaaaaaaaaaaaaaaa1111" does not.
    body = value[-24:]
    return len(body) >= 16 and len(set(body)) < 8


# ---------------------------------------------------------------- GitHub checksum

_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def base62(n: int, width: int) -> str:
    out = ""
    while n:
        n, r = divmod(n, 62)
        out = _B62[r] + out
    return out.rjust(width, "0")


def github_checksum_ok(token: str) -> bool:
    """`ghp_` + 30 random chars + 6-char base62 CRC32 of the random part (GitHub engineering blog, 2021).

    Not verified against a real token (that would need one); so it only raises confidence.
    """
    _, _, body = token.partition("_")
    if len(body) != 36:
        return False
    random_part, check = body[:30], body[30:]
    return base62(zlib.crc32(random_part.encode()), 6) == check


GITHUB_KINDS: dict[str, tuple[str, Severity]] = {
    "ghp": ("GitHub personal access token", "high"),
    "gho": ("GitHub OAuth access token", "high"),
    "ghu": ("GitHub user-to-server token", "high"),
    "ghs": ("GitHub App installation token", "medium"),  # expires after 1 hour
    "ghr": ("GitHub refresh token", "high"),
}


def github_token(ctx: MatchContext) -> Verdict:
    if is_placeholder(ctx.value):
        return DROP
    title, sev = GITHUB_KINDS[ctx.value[:3]]
    if github_checksum_ok(ctx.value):
        return Verdict(title=title, severity=sev, confidence="high", tags=("checksum-valid",))
    return Verdict(title=title, severity=sev, confidence="medium", tags=("checksum-not-confirmed",))


# ---------------------------------------------------------------- JWTs (incl. Supabase keys)


def _b64url_json(part: str) -> dict[str, object] | None:
    try:
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        data = json.loads(raw)
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def jwt_claims(token: str) -> dict[str, object] | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header = _b64url_json(parts[0])
    if header is None or "alg" not in header:
        return None
    return _b64url_json(parts[1])


def jwt(ctx: MatchContext, now: float | None = None) -> Verdict:
    claims = jwt_claims(ctx.value)
    if claims is None:
        return DROP  # three base64 chunks that aren't a JWT
    role = str(claims.get("role", ""))
    iss = str(claims.get("iss", ""))
    is_supabase = iss == "supabase" or "supabase" in iss or "supabase" in ctx.around
    if role == "service_role":
        return Verdict(
            title="Supabase service-role key", severity="critical", confidence="high", label="JWT, role=service_role",
            note="This key bypasses every Row Level Security rule: anyone who has it can read and change all data.",
        )
    if role == "anon" and is_supabase:
        return Verdict(
            title="Supabase anon (public) key", severity="info", public=True, label="JWT, role=anon",
            note="Public by design; safe only if Row Level Security is on for every table.",
        )
    exp = claims.get("exp")
    if isinstance(exp, int | float) and exp < (now if now is not None else time.time()):
        return Verdict(severity="low", label="JWT, expired", note="The token has expired.", tags=("expired",))
    label = f"JWT, role={role}" if role else "JWT"
    return Verdict(label=label)


# ---------------------------------------------------------------- URLs with passwords

LOCAL_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0",  # noqa: S104 - names to compare with, not a bind
               "::1", "host.docker.internal", "db", "postgres", "mysql",
               "mongo", "mongodb", "redis", "database", "mariadb", "rabbitmq", "example.com", "example.org")
WEAK_DEV_PASSWORDS = frozenset({"password", "pass", "postgres", "root", "admin", "secret", "mysql", "test", "guest",
                                "user", "pwd", "passwd", "changeme", "mongo", "redis", "dev", "local"})


def unquote(s: str) -> str:
    """Percent-decoding (p%40ss -> p@ss). Hand-written: the engine may not import urllib (network package)."""
    return re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), s)


_URL_PARTS = re.compile(r"^[a-z0-9+.\-]+://([^:@/]*):([^@/]*)@([^/?#\s]*)", re.I)


def url_password(ctx: MatchContext) -> Verdict:
    m = _URL_PARTS.match(ctx.value)
    if not m:
        return DROP
    user, password, host = m.groups()
    pw = unquote(password)
    if not pw or is_placeholder(pw) or pw.startswith(("$", "%", "{", ":")) or pw.lower() in {"pass", "password"}:
        return DROP
    h = host.lower().split(":")[0]
    if h in LOCAL_HOSTS or h.endswith((".local", ".localhost", ".internal", ".test", ".example")) \
            or pw.lower() in WEAK_DEV_PASSWORDS or pw == user:
        return Verdict(severity="low", confidence="medium", tags=("local-dev",),
                       note="Looks like a local development database; still, don't commit credentials.")
    return KEEP


# ---------------------------------------------------------------- context-sensitive providers


def google_api_key(ctx: MatchContext) -> Verdict:
    if is_placeholder(ctx.value):
        return DROP
    a = ctx.around
    if "gemini" in a or "generativelanguage" in a or "generativeai" in a or "genai" in a:
        return Verdict(title="Google Gemini API key", severity="high",
                       note="An AI key: anyone who has it can run up your bill (\"denial of wallet\").")
    if "firebase" in a or "authdomain" in a or "messagingsenderid" in a or "firebaseapp.com" in a:
        return Verdict(title="Firebase web API key", severity="info", public=True,
                       note="Public by design (it identifies the project); protect data with Firebase security rules.")
    if "maps" in a:
        return Verdict(title="Google Maps API key", severity="low",
                       note="Usually used in the browser; restrict it to your domains in Google Cloud.")
    return KEEP


def stripe_or_clerk(ctx: MatchContext) -> Verdict:
    if is_placeholder(ctx.value):
        return DROP
    clerk = "clerk" in ctx.around
    who = "Clerk" if clerk else "Stripe"
    kind = "restricted key" if ctx.value.startswith("rk_") else "secret key"
    if "_test_" in ctx.value:
        return Verdict(title=f"{who} test-mode {kind}", severity="low",
                       note="Test-mode keys can't move real money, but should still not be committed.")
    sev: Severity = "high" if clerk else "critical"
    return Verdict(title=f"{who} live {kind}", severity=sev)


def razorpay_key_id(ctx: MatchContext) -> Verdict:
    if is_placeholder(ctx.value):
        return DROP
    live = "_live_" in ctx.value
    return Verdict(
        title=f"Razorpay {'live' if live else 'test'} key id", severity="info", public=True,
        note="The key id is used in checkout pages on purpose; the key SECRET must stay on the server.",
    )


def openai_key(ctx: MatchContext) -> Verdict:
    if is_placeholder(ctx.value):
        return DROP
    if ctx.value.startswith("sk-admin-"):
        return Verdict(title="OpenAI admin key", severity="critical")
    return KEEP


def anthropic_key(ctx: MatchContext) -> Verdict:
    if is_placeholder(ctx.value):
        return DROP
    if ctx.value.startswith("sk-ant-admin"):
        return Verdict(title="Anthropic admin key", severity="critical")
    return KEEP


def pem_key(ctx: MatchContext) -> Verdict:
    body = re.sub(r"-----[A-Z ]+-----|\\n|\\r|\s", "", ctx.value)
    if len(body) < 64 or is_placeholder(body[:200]) or "..." in body:
        return DROP  # a header with "..." in docs, not a key
    if "ENCRYPTED" in ctx.value[:60] or "Proc-Type: 4,ENCRYPTED" in ctx.value:
        return Verdict(severity="medium", title="Encrypted private key",
                       note="Protected by a passphrase, but anyone can try to crack it offline.")
    header = re.match(r"-----BEGIN ([A-Z ]+)-----", ctx.value)
    return Verdict(label=f"-----BEGIN {header.group(1) if header else 'PRIVATE KEY'}-----")


def stripe_public(ctx: MatchContext) -> Verdict:
    return DROP if is_placeholder(ctx.value) else KEEP


def not_placeholder(ctx: MatchContext) -> Verdict:
    return DROP if is_placeholder(ctx.value) else KEEP


def aws_secret(ctx: MatchContext) -> Verdict:
    v = ctx.value
    if is_placeholder(v) or not (re.search(r"[A-Z]", v) and re.search(r"[a-z]", v) and re.search(r"[0-9]", v)):
        return DROP  # 40 chars of base64 that aren't mixed is almost never a real key (e.g. a sha1 hex)
    return KEEP
