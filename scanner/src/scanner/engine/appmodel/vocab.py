"""Words and library names that guard classification relies on, shared by the Python and JS analyzers.

Names are only ever a *fallback* (low confidence): the main evidence is what a guard's code does.
"""

from __future__ import annotations

import re

# Deliberately no bare "session": `get_session` is usually a DATABASE session (SQLModel/SQLAlchemy), not a login.
AUTH_NAME = re.compile(
    r"auth|login|logged|jwt|token|bearer|protect|secure|verify|guard|current_?user|require_?user|session_?user|"
    r"user_?session|check_?session|signed_?in|is_?user|ensure_?user|permission|admin|role|privilege|superuser",
    re.IGNORECASE,
)
ROLE_NAME = re.compile(r"admin|role|superuser|super_user|permission|privilege|is_?staff|scope|accounting|owner", re.I)
DENY_NAME = re.compile(r"deny|forbid|block_?all|reject_?all", re.IGNORECASE)
API_KEY_NAME = re.compile(r"api_?key|x-api-key|apikey|access_?key", re.IGNORECASE)

# FastAPI / Starlette security schemes: depending on one means "a credential must be presented".
PY_SCHEMES = frozenset({
    "OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer", "OAuth2", "HTTPBearer", "HTTPBasic", "HTTPDigest",
    "OpenIdConnect", "APIKeyHeader", "APIKeyCookie", "APIKeyQuery",
})
PY_API_KEY_SCHEMES = frozenset({"APIKeyHeader", "APIKeyCookie", "APIKeyQuery"})

# Token verification calls (Python). Receiver text must look token-ish, see pyguards.
PY_VERIFY_CALLS = frozenset({
    "decode", "verify", "verify_token", "decode_token", "verify_jwt", "decode_jwt", "verify_id_token",
    "verify_access_token", "validate_token", "get_user", "verify_session", "authenticate",
})
PY_UNVERIFIED_CALLS = frozenset({"get_unverified_claims", "get_unverified_header", "decode_complete_unverified"})
TOKENISH_RECEIVER = re.compile(r"jwt|jose|token|auth|firebase|supabase|clerk|session|oauth|jws|jwk", re.IGNORECASE)

# Express middleware from packages: the package name is the evidence.
JS_AUTH_PACKAGES = {
    "express-jwt": "login", "passport": "login", "express-openid-connect": "login", "@clerk/express": "login",
    "@clerk/clerk-sdk-node": "login", "express-oauth2-jwt-bearer": "login", "connect-ensure-login": "login",
    "express-basic-auth": "login", "@auth0/express-openid-connect": "login", "keycloak-connect": "login",
    "firebase-admin": "login", "@supabase/supabase-js": "login",
}
JS_AUTH_CALLS = frozenset({
    "authenticate", "expressjwt", "expressJwt", "jwt", "requiresAuth", "auth", "ClerkExpressRequireAuth",
    "requireAuth", "ensureLoggedIn", "ensureAuthenticated", "isAuthenticated", "verifyIdToken", "getUser",
    "protect", "checkJwt",
})
JS_VERIFY = re.compile(r"\b(?:jwt|jsonwebtoken|jws|jose|token)\w*\s*\.\s*(?:verify|jwtVerify)\b|\bjwtVerify\s*\(|"
                       r"\bverifyIdToken\s*\(|\bauth\s*\.\s*getUser\s*\(|\bisAuthenticated\s*\(\s*\)|"
                       r"\bverifyToken\s*\(|\bpassport\s*\.\s*authenticate\b|\bexpress-?jwt\b|\bexpressjwt\s*\(",
                       re.IGNORECASE)
JS_DECODE_ONLY = re.compile(r"\b(?:jwt|jsonwebtoken|jws|jwt_decode|jwtDecode)\w*\s*\.\s*decode\s*\(|\bjwtDecode\s*\(|"
                            r"\bjwt_decode\s*\(", re.IGNORECASE)
# `(req as any).user` / `(req as AuthedRequest).user` is how TypeScript code usually reads it.
JS_SESSION_CHECK = re.compile(r"\breq(?:uest)?(?:\s+as\s+[\w.<>\[\]]+\s*\))?\s*\.\s*"
                              r"(?:session\s*\.\s*\w+|user\b|auth\b|isAuthenticated)", re.I)
JS_REJECT = re.compile(r"\.\s*(?:status|sendStatus)\s*\(\s*40[13]\b|\bredirect\s*\(\s*['\"`]/?(?:login|signin|auth)|"
                       r"Unauthori[sz]ed|Forbidden|\bstatusCode\s*[:=]\s*40[13]\b|\bnew\s+\w*Auth\w*Error",
                       re.IGNORECASE)
JS_ROLE_CHECK = re.compile(r"\b(?:is_?admin|isAdmin|role|roles|admin|permissions?|scopes?|isStaff|isSuperuser|"
                           r"accounting|privilege)\b", re.IGNORECASE)

# `verify(utils.jwtFrom(req))`: a local helper named verify* handed a token.
JS_VERIFY_LOCAL = re.compile(r"\bverify\w*\s*\(\s*[\w.$]*(?:jwt|token)", re.IGNORECASE)
JS_CREDS = re.compile(r"\bauthorization\b|\bbearer\b|jwtFrom\s*\(|cookies\s*\.\s*(?:token|jwt|auth|session)|"
                      r"x-api-key|x-access-token|headers\s*\[\s*['\"]x-", re.IGNORECASE)
# Code that ESTABLISHES a login (sets the session, signs a token) is a login/signup endpoint, not a check.
JS_ESTABLISHES = re.compile(r"\breq(?:uest)?\s*\.\s*session\s*\.\s*\w+\s*=(?!=)|\bsession\s*\.\s*regenerate\s*\(|"
                            r"\breq\s*\.\s*(?:login|logIn)\s*\(|\bjwt\s*\.\s*sign\s*\(|\bauthorize\s*\(\s*\w*user",
                            re.IGNORECASE)
JS_ENFORCES = re.compile(r"\bthrow\b|\bnext\s*\(\s*(?:err|e|error|new\s+\w+)", re.IGNORECASE)
# Package-style middleware that rejects on its own (no explicit 401 in our code).
JS_SELF_ENFORCING = re.compile(r"\bexpressjwt\s*\(|\bpassport\s*\.\s*authenticate\s*\(|\brequiresAuth\s*\(|"
                               r"ClerkExpressRequireAuth|\brequireAuth\s*\(|\bensureLoggedIn\s*\(|\bcheckJwt\b|"
                               r"\bauth\s*\(\s*\{[^}]*(?:audience|issuerBaseURL|secret)", re.IGNORECASE)

# A handler that works with admin-only data: admin flags, superusers, every user's records.
ADMIN_ACTS = re.compile(r"admin|superuser|all_?users|getAllUsers|list_?all_?users|users\.find\(\s*\{?\s*\}?\s*\)",
                        re.IGNORECASE)

# JS code that branches on a role: role-aware, not "forgot the role check".
JS_ROLE_BRANCH = re.compile(r"\bif\s*\([^)]{0,200}(?:admin|role|superuser|permission)|"
                            r"(?:admin|role|superuser)\w*\s*(?:===?|!==?|\?\s*[^:]{1,80}:)", re.IGNORECASE)

# Webhook handlers must check a signature instead of a login. Only real verification calls count: a bare
# `Webhook(` also matched the handler's own name (`def stripe_webhook(`), so every webhook looked verified.
WEBHOOK_PATH = re.compile(r"web-?hooks?|callbacks?/(?:stripe|github|razorpay|paypal|slack)", re.IGNORECASE)
SIGNATURE_EVIDENCE = re.compile(
    r"construct_?event|constructEvent|verify_?signature|verifySignature|verify_?webhook|verifyWebhook|"
    r"compare_digest|timingSafeEqual|validateWebhookSignature|\bnew\s+Webhook\s*\(|svix|stripe-signature|"
    r"x-hub-signature|x-razorpay-signature|x-signature|webhooks\s*\.\s*verify",
    re.IGNORECASE,
)
