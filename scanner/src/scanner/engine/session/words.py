"""Feature 8: the names that tell us a value is a password, a token, or a session cookie (data, not code)."""

from __future__ import annotations

import re

from scanner.engine.secrets.validators import is_placeholder
from scanner.shared.redact import entropy

# a password value: password / passwd / pwd / pass / passphrase (not passport, bypass, compass, hashedPassword)
PASSWORD = re.compile(r"(?i)^(?!.*(?:hash|digest|encrypted|crypted|bcrypt|argon|salt|reset|policy|strength|length|"
                      r"confirm|label|placeholder|field|input|error|regex|pattern|rules?$|hint|forgot|change|"
                      r"expir|token|valid|visible|show|type|min|max))"
                      r"(?:\w*_)?(?:new|old|current|plain|raw|user|clear(?:text)?)?_?"
                      r"(?:password|passwd|passphrase|pwd|pass)(?:word)?\d?$")
# names of values that are (or carry) a password, as JS member chains: `req.body.password`, `body.pwd`
PASSWORD_ATTR = re.compile(r"(?i)(?:^|\.)(?:password|passwd|passphrase|pwd)\b")

# where randomness must not be guessable
AUTH_TOKEN_NAME = re.compile(r"(?i)token|secret|otp|nonce|salt|session_?id|sessionid|sid$|api_?key|apikey|"
                             r"password|passwd|pwd|pin$|^pin|reset|verif|magic|auth_?code|login_?code|"
                             r"one_?time|2fa|mfa|csrf|key$|^key")
CODE_NAME = re.compile(r"(?i)gift|coupon|voucher|invite|invitation|promo|referral|redeem_?code|"
                       r"(?:sms|email|confirm\w*|activation)_?code")
# session / auth cookie names
SESSION_COOKIE = re.compile(r"(?i)token|session|sess$|^sid$|sid\b|auth|jwt|access|refresh|connect\.sid|remember|"
                            r"login|identity|user_?id")

# rate limiting evidence (packages and code names)
LIMITER_PACKAGES = re.compile(r"(?i)express-rate-limit|rate-limiter-flexible|@upstash/ratelimit|express-brute|"
                              r"express-slow-down|limiter|bottleneck|@nestjs/throttler|slowapi|fastapi-limiter|"
                              r"flask-limiter|django-ratelimit|ratelimit|throttle|arcjet")
LIMITER_NAME = re.compile(r"(?i)rate_?limit|ratelimit|limiter|throttl|login_?attempts|failed_?attempts|"
                          r"lockout")
CSRF_PACKAGES = re.compile(r"^(?:csurf|csrf-csrf|lusca|tiny-csrf|csrf-sync|@dr\.pogodin/csurf|csrf|"
                           r"@fastify/csrf-protection)$")

# well-known weak JWT secrets (on top of Feature 2's placeholder words)
WEAK_SECRETS = frozenset({
    "secret", "secretkey", "secret_key", "secret-key", "mysecret", "my-secret", "my_secret", "jwtsecret",
    "jwt_secret", "jwt-secret", "supersecret", "super_secret", "super-secret", "topsecret", "password", "pass",
    "123456", "12345678", "qwerty", "admin", "key", "jwt", "token", "shhhhh", "shhh", "keyboard cat", "default",
    "development", "dev", "test", "changeit", "your-256-bit-secret", "your_jwt_secret", "s3cr3t", "sekret"})


def weak_secret(value: str) -> bool:
    """A signing key anyone can guess: a word, a placeholder, short or low-entropy (Feature 2's own measures)."""
    v = value.strip()
    return (v.lower() in WEAK_SECRETS or is_placeholder(v) or len(v) < 32 or entropy(v) < 3.5 or
            bool(re.fullmatch(r"[a-z_\- ]+", v.lower())))


def is_password_name(name: str) -> bool:
    return bool(PASSWORD.match(name.rsplit(".", 1)[-1].strip("'\"")))


def token_kind(name: str) -> str | None:
    """'code' for gift cards / coupons / invites, 'auth' for tokens / secrets / OTPs / session ids, else None."""
    n = name.rsplit(".", 1)[-1]
    if CODE_NAME.search(n):
        return "code"
    if AUTH_TOKEN_NAME.search(n) and not re.search(r"(?i)^(?:is|has|get|set|show|hide|toggle|use)[A-Z_]", n):
        return "auth"
    return None
