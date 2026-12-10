"""Which open routes are open on purpose, and how sensitive are the rest?

Every unguarded route gets either a named reason ("login flow", "health check" ...) shown in the map, or it becomes a
`routes.no_auth` finding whose severity depends on how sensitive the path looks. Webhooks are never "public on
purpose": they need a signature check instead (routes.webhook_unverified).
"""

from __future__ import annotations

import re

from scanner.engine.appmodel import paths
from scanner.engine.appmodel.vocab import WEBHOOK_PATH
from scanner.shared.appmodel import Route

_SEG = r"(?:^|/)(?:{})(?:/|$)"
AUTH_FLOW = re.compile(_SEG.format(
    r"log-?in|sign-?in|sign-?up|register|registration|log-?out|sign-?out|forgot[\w-]*|reset[\w-]*|"
    r"password-?(?:recovery|reset|forgot)[\w-]*|recover[\w-]*|verify-?email|email-?verif\w*|confirm[\w-]*|activate|"
    r"oauth\w*|oauth2|sso|saml|openid|callback|access-?token|token|refresh[\w-]*|magic-?link|otp|captcha|"
    r"image-?captcha|csrf[\w-]*|whoami|authenticate|auth"), re.IGNORECASE)
HEALTH = re.compile(_SEG.format(
    r"health[\w-]*|healthz|readyz?|readiness|livez?|liveness|ping|status|version|heartbeat|metrics|"
    r"application-?version"), re.IGNORECASE)
DOCS = re.compile(_SEG.format(
    r"docs|redoc|openapi(?:\.json|\.yaml)?|swagger[\w.-]*|api-?docs|graphiql|robots\.txt|sitemap[\w.]*|"
    r"favicon\.ico|security\.txt|\.well-known|manifest\.json|humans\.txt|"
    r"opengraph-image|twitter-image|og|og-image|apple-icon|icon|manifest\.webmanifest|robots|sitemap"), re.IGNORECASE)
CATALOGUE = re.compile(_SEG.format(
    r"products?|categor(?:y|ies)|posts?|blogs?|articles?|search|pages?|news|faqs?|about|contact|terms|privacy|"
    r"tags?|reviews?|languages?|countries|currencies|locales?|i18n|translations?|catalog(?:ue)?|menu|"
    r"public|home|landing|pricing|plans|features|help|tutorial|learn|challenges"), re.IGNORECASE)
STATIC_FILE = re.compile(r"\.(?:html?|css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|txt|xml)$", re.I)

# How sensitive is an open route? (severity of routes.no_auth)
ADMIN_PATH = re.compile(_SEG.format(
    r"admin[\w-]*|administration|internal|debug|_debug|console|superuser|staff|manage(?:ment)?|backoffice|"
    r"ops|sudo|root|system"), re.IGNORECASE)
DANGER_PATH = re.compile(_SEG.format(
    r"export[\w-]*|backup[\w-]*|dump|config[\w-]*|configuration|settings|env|logs?|migrat\w*|seed|"
    r"reset-?db|impersonat\w*|exec|eval|shell|cmd|ftp|upload[\w-]*|import[\w-]*|file-?upload|files?|keys?|"
    r"secrets?|tokens|private"), re.IGNORECASE)
PERSONAL_PATH = re.compile(_SEG.format(
    r"users?|accounts?|profiles?|me|orders?|order-?history|payments?|billing|invoices?|wallets?|transfers?|"
    r"cards?|cart|baskets?|checkout|addresses|subscriptions?|memories|messages|chats?|notes|documents|"
    r"employees|customers|patients|records|transactions|deluxe-?membership|benefits|allocations|"
    r"contributions|memos|items"), re.IGNORECASE)
_WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE", "ALL"})


def public_reason(route: Route) -> str | None:
    """Why this route is fine without a login, or None if it should have one."""
    if route.public_reason:
        return route.public_reason
    if route.kind == "action":
        return action_reason(route.handler_name or "")
    method = route.methods[0] if route.methods else "GET"
    path = paths.canonical(route.path)
    if route.kind == "page":
        # Pages are HTML: only a login/signup page is open on purpose by its path (`/admin/live` is no health probe)
        return "login / signup / password page" if AUTH_FLOW.search(path) else None
    if WEBHOOK_PATH.search(path):
        return None
    if method in ("OPTIONS", "HEAD"):
        return "CORS preflight / HEAD"
    if AUTH_FLOW.search(path):
        return "login / signup / password flow"
    if HEALTH.search(path) and method == "GET":
        return "health / status probe"
    if DOCS.search(path) and method == "GET":
        return "API docs / well-known file"
    if method == "GET" and (path == "/" or STATIC_FILE.search(path)):
        return "root page / static file"
    if method == "GET" and CATALOGUE.search(path) and not PERSONAL_PATH.search(path) and not ADMIN_PATH.search(path):
        return "public catalogue / content read"
    return None


# Server Actions have no URL: whether one is public on purpose is read from its name (signIn, signUp ...).
ACTION_AUTH_NAME = re.compile(
    r"^(?:handle_?)?(?:sign_?in|sign_?up|log_?in|log_?out|sign_?out|register|forgot_?password|reset_?password|"
    r"request_?password\w*|password_?reset|verify_?(?:email|otp|code)|magic_?link|send_?magic\w*|"
    r"(?:sign_?in|log_?in)_?with\w*|oauth\w*|authenticate|send_?otp|resend_?(?:verification|confirmation)\w*|"
    r"subscribe_?(?:to_?)?newsletter|join_?waitlist|contact\w*|send_?contact\w*)", re.IGNORECASE)


def action_reason(name: str) -> str | None:
    """Why a Server Action is fine without a login, judged from its function name."""
    if ACTION_AUTH_NAME.search(name):
        return "login / signup / password action"
    return None


def sensitivity(route: Route) -> tuple[str, str]:
    """(level, why) for an open route: level is 'admin' | 'danger' | 'personal-write' | 'personal-read' | 'other'."""
    if route.kind == "action":
        # Always a POST anyone can send (design doc fact 7); what matters is whether it changes data.
        if "writes_data" in route.handler_facts:
            return "personal-write", "it is a Server Action (a public POST endpoint) that changes data"
        return "other", "it is a Server Action (a public POST endpoint) that seems to only read data"
    method = route.methods[0] if route.methods else "GET"
    path = paths.canonical(route.path)
    if ADMIN_PATH.search(path):
        return "admin", "the path looks like an admin/internal endpoint"
    if DANGER_PATH.search(path):
        return "danger", "the path handles files, config, exports or other risky operations"
    if PERSONAL_PATH.search(path):
        if method in _WRITES:
            return "personal-write", f"it changes per-user data ({method})"
        return "personal-read", "it reads per-user data"
    if method in _WRITES:
        return "other-write", f"it changes data ({method})"
    return "other", "it is an ordinary read"


def looks_admin(route: Route) -> str | None:
    """Why this route looks admin-only (path or handler), or None."""
    if ADMIN_PATH.search(paths.canonical(route.path)):
        return "its path looks like an admin page"
    if "acts_as_admin" in route.handler_facts:
        return "its handler works with admin-only data (admin flags / every user's records) without checking a role"
    return None
