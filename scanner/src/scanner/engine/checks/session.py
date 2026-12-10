"""Feature 8: how the app handles passwords, tokens and session cookies.

  auth.weak_password_hash   auth.plaintext_password   auth.jwt_weak_secret   auth.jwt_algorithm
  auth.cookie_flags         auth.session_fixation     auth.password_in_logs  auth.weak_random
  auth.no_rate_limit        auth.rate_limit_bypass    auth.csrf

Facts come from `AppModel.auth_issues` (engine/session/*). Severity (design doc §4 step 4, Q1): forging tokens is
critical; storing / logging passwords and guessable auth tokens high; cookies, fixation, CSRF, limiter keys and
guessable codes medium; a missing rate limit low and needs triage.
"""

from __future__ import annotations

from collections import defaultdict

from pydantic import JsonValue

from scanner.shared.appmodel import AppModel, AuthIssue
from scanner.shared.findings import Finding, Severity, fingerprint

CHECK = "auth"
_A07 = ["A07:2021-Identification and Authentication Failures"]
_A02 = ["A02:2021-Cryptographic Failures"]
CWE: dict[str, list[str]] = {
    "weak_password_hash": ["CWE-916", "CWE-328"], "plaintext_password": ["CWE-256"],
    "jwt_weak_secret": ["CWE-321", "CWE-798"], "jwt_algorithm": ["CWE-347"],
    "cookie_flags": ["CWE-1004", "CWE-614"], "session_fixation": ["CWE-384"], "password_in_logs": ["CWE-532"],
    "weak_random": ["CWE-330", "CWE-338"], "no_rate_limit": ["CWE-307"], "rate_limit_bypass": ["CWE-307", "CWE-348"],
    "csrf": ["CWE-352"]}
OWASP: dict[str, list[str]] = {"weak_password_hash": _A02, "jwt_weak_secret": _A02, "weak_random": _A02,
                               "csrf": ["A01:2021-Broken Access Control"]}
TITLE = {
    "weak_password_hash": "Passwords hashed with a fast hash", "plaintext_password": "Passwords kept in plain text",
    "jwt_weak_secret": "JWT signing key written in the code", "jwt_algorithm": "The token can choose how it is checked",
    "cookie_flags": "Session cookie missing protection flags", "session_fixation": "Session id not renewed at login",
    "password_in_logs": "Password written to the log", "weak_random": "Guessable token / code",
    "no_rate_limit": "Login has no rate limit", "rate_limit_bypass": "Rate limit can be bypassed",
    "csrf": "Cookie sessions without CSRF protection"}
# short text for the map's "Login & session" section
PLAIN = {
    "weak_password_hash": "passwords hashed with a fast, unsalted hash", "plaintext_password": "plain-text passwords",
    "jwt_weak_secret": "JWT signing key in the code", "jwt_algorithm": "token chooses its own algorithm",
    "cookie_flags": "session cookie missing flags", "session_fixation": "session id not renewed at login",
    "password_in_logs": "password written to the log", "weak_random": "guessable token / code",
    "no_rate_limit": "no rate limit on login", "rate_limit_bypass": "rate limit keyed on a client header",
    "csrf": "no CSRF protection"}


def _severity(i: AuthIssue) -> tuple[Severity, bool]:
    r = i.rule
    if r == "jwt_weak_secret":
        return ("critical" if i.level == "weak" else "medium"), False
    if r == "jwt_algorithm":
        return "critical", False
    if r in ("weak_password_hash", "plaintext_password", "password_in_logs"):
        return "high", False
    if r == "weak_random":
        return ("high" if i.level == "auth" else "medium"), False
    if r == "no_rate_limit":
        return "low", True
    return "medium", False


def check_session(model: AppModel) -> list[Finding]:
    groups: dict[tuple[str, str], list[AuthIssue]] = defaultdict(list)
    for i in model.auth_issues:
        # one finding per hash algorithm (seeds + the login helper are the same mistake), one for the rate limit,
        # otherwise one per line
        key = i.level if i.rule == "weak_password_hash" else "" if i.rule == "no_rate_limit" else \
            f"{i.location.path}:{i.location.line}"
        groups[(i.rule, key)].append(i)
    out = []
    for (rule, _), issues in groups.items():
        issues.sort(key=lambda x: (len(x.related) == 0, x.location.path, x.location.line or 0))
        main = issues[0]
        sev, triage = _severity(main)
        python = main.location.path.endswith(".py")
        details: dict[str, JsonValue] = {"rule": rule, "level": main.level,
                                         "related": [f"{x.path}:{x.line}" for x in main.related]}
        out.append(Finding(
            check=CHECK, rule_id=f"auth.{rule}", title=f"{TITLE[rule]}: {main.detail}", severity=sev,
            confidence="medium" if triage else "high", needs_triage=triage, location=main.location,
            evidence=main.evidence, cwe=CWE[rule], owasp=OWASP.get(rule, _A07), tags=["auth", rule],
            fingerprint=fingerprint(f"auth.{rule}", main.location.path, main.level if rule != "cookie_flags" else
                                    main.detail),
            also_in=[x.location for x in issues[1:]][:10], occurrences=len(issues),
            explanation=_why(main), fix=_fix(rule, python, main), details=details))
    return out


def _why(i: AuthIssue) -> str:
    return {
        "weak_password_hash": f"{i.detail}. A leaked user table is cracked quickly: {i.level or 'fast'} hashes "
                              "billions "
                              "of guesses a second on one GPU, and without a per-user salt equal passwords have equal "
                              "hashes (rainbow tables).",
        "plaintext_password": f"{i.detail}. Anyone who reads the database, a backup or a log gets every password, and "
                              "people reuse passwords on other sites.",
        "jwt_weak_secret": f"{i.detail}. Whoever knows the key can sign their own tokens, for example with "
                           "role ADMIN. A word like 'secret' is found offline from any one token in milliseconds "
                           "(hashcat -m 16500); a fallback literal is used whenever the variable is unset.",
        "jwt_algorithm": f"{i.detail}. An attacker can send a token signed with HS256 using the (public) key as the "
                         "HMAC secret, or an unsigned one, and it is accepted.",
        "cookie_flags": f"{i.detail}. Without httpOnly any XSS reads the session; without secure the cookie is sent "
                        "over plain HTTP; sameSite=none without secure is rejected by browsers or leaks cross-site.",
        "session_fixation": f"{i.detail}. If an attacker plants a session id in the victim's browser before login, "
                            "that id becomes logged in and the attacker uses it too.",
        "password_in_logs": f"{i.detail}. Logs are copied to log services, dashboards and support tickets; everyone "
                            "who can read them gets the passwords.",
        "weak_random": f"{i.detail}. Math.random / Python's random / a home-made generator / a hash of the time are "
                       "predictable: an attacker who sees a few outputs or knows roughly when a code was made can "
                       "compute the others.",
        "no_rate_limit": f"{i.detail}. Without a limit per account and per IP, an attacker can try passwords "
                         "(credential stuffing) as fast as the server answers. A proxy or platform may already "
                         "limit it: check before fixing.",
        "rate_limit_bypass": f"{i.detail}. Sending a new X-Forwarded-For value with each request gives a fresh "
                             "allowance every time, so the limit never applies.",
        "csrf": f"{i.detail}. Another site can make a logged-in visitor's browser send POST requests that the app "
                "accepts with the visitor's cookie.",
    }[i.rule]


def _fix(rule: str, python: bool, i: AuthIssue) -> str:
    if rule == "weak_password_hash":
        return ("Use a password hash with a work factor and a salt: `pwdlib` / `passlib` Argon2 or bcrypt "
                "(`PasswordHash.recommended().hash(pw)`)." if python else
                "Use bcrypt / argon2: `await bcrypt.hash(password, 12)` and `bcrypt.compare`; re-hash old md5 "
                "hashes at the next successful login.")
    if rule == "plaintext_password":
        return ("Hash before storing (`get_password_hash(password)` with Argon2 / bcrypt) and compare with "
                "`verify_password`." if python else
                "Hash before storing (`password: await bcrypt.hash(password, 12)`) and compare with "
                "`bcrypt.compare(given, user.password)`, never `===`.")
    if rule == "jwt_weak_secret":
        return ("Load the key from the environment with no default and refuse to start without it; use 32+ random "
                "bytes (`python -c \"import secrets; print(secrets.token_urlsafe(48))\"`), and rotate the current "
                "key because it is in the repository history." if python else
                "Read the key from the environment and fail at startup when it is missing (no `|| \"secret\"`); "
                "use 32+ random bytes (`openssl rand -base64 48`) and rotate the current one.")
    if rule == "jwt_algorithm":
        return ("Pin the algorithm: `jwt.decode(token, key, algorithms=[\"RS256\"])`; never list 'none'." if python
                else "Pin the algorithm on every verify: `jwt.verify(token, publicKey, { algorithms: ['RS256'] })` / "
                     "`expressjwt({ secret, algorithms: ['RS256'] })`; never pick the check from the token's own "
                     "header.")
    if rule == "cookie_flags":
        return ("`response.set_cookie(key, value, httponly=True, secure=True, samesite=\"lax\")`." if python else
                "Set `httpOnly: true, secure: true` (or `secure: process.env.NODE_ENV === 'production'`) and "
                "`sameSite: 'lax'` on auth cookies; for express-session put them under `cookie: { ... }`.")
    if rule == "session_fixation":
        return ("Call `req.session.regenerate(err => { req.session.userId = user._id; ... })` at login (and "
                "`req.session.destroy` at logout).")
    if rule == "password_in_logs":
        return ("Never log credentials; log the event (`login failed for user id X`). Add a redaction list to the "
                "logger (`pino({ redact: ['password', '*.password', 'req.body.password'] })`) so a careless call "
                "can't leak them." if not python else
                "Never log credentials; configure a logging filter that masks `password` fields.")
    if rule == "weak_random":
        return ("Use `secrets.token_urlsafe(32)` / `secrets.randbelow` for tokens and codes, store only a hash of "
                "reset tokens, and expire them." if python else
                "Use `crypto.randomBytes(32).toString('hex')` / `crypto.randomInt` / `crypto.randomUUID()` for tokens "
                "and codes; store only a hash of reset tokens and expire them.")
    if rule == "no_rate_limit":
        return ("Limit login attempts per IP and per account (`slowapi` `@limiter.limit(\"5/minute\")`)." if python
                else "Limit login attempts per IP and per account (`express-rate-limit`, `@upstash/ratelimit` in "
                     "Next.js), and slow down after failures.")
    if rule == "rate_limit_bypass":
        return ("Key the limiter on `req.ip` with `app.set('trust proxy', <number of proxies>)`, plus the account "
                "being attacked; never on a header the client can set.")
    return ("Add CSRF protection (`csrf-csrf` double-submit tokens or `csrf-sync`), and set `cookie: { sameSite: "
            "'lax' }` (or 'strict') on the session.")
