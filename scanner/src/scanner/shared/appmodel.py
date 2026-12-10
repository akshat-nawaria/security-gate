"""The App Model: one framework-neutral map of a web app, built once and read by every route-level check.

Adapters (FastAPI, Express, later Next.js/Flask/...) produce it; checks never look at framework syntax. That's what
lets a new framework light up every existing check at once.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from scanner.shared.findings import Confidence, Location

GuardKind = Literal["login", "role", "api_key", "deny_all", "unknown"]
AuthKind = Literal["login", "role", "api_key", "deny_all", "none", "unknown"]
# "wrapper": `export const GET = withAuth(handler)` (Next.js) · "layout": a check in a parent layout (Next.js pages)
AppliedAt = Literal["route", "router", "include", "app", "middleware", "wrapper", "layout"]
Framework = Literal["fastapi", "express", "nextjs"]
# endpoint: an HTTP API route · action: a Next.js Server Action (a public POST endpoint in disguise) ·
# page: a server-rendered page (HTML, not an API: only admin-looking pages are ever flagged)
RouteKind = Literal["endpoint", "action", "page"]

# Strongest first: when several guards apply, the route's `auth` is the strongest one we can prove.
AUTH_STRENGTH: dict[str, int] = {"deny_all": 5, "role": 4, "login": 3, "api_key": 2, "unknown": 1, "none": 0}


def strongest(guards: list[Guard]) -> AuthKind:
    """The route's auth: the strongest guard that applies ("none" when nothing does)."""
    best: AuthKind = "none"
    for g in guards:
        if AUTH_STRENGTH[g.kind] > AUTH_STRENGTH[best]:
            best = g.kind
    return best


class Guard(BaseModel):
    kind: GuardKind
    name: str                          # what the code calls it: "get_current_user", "security.isAuthorized()"
    applied_at: AppliedAt
    location: Location                 # where it is attached to the route/router/app
    chain: list[Location] = Field(default_factory=list)  # evidence trail down to the proof (scheme, verify, role check)
    proof: str = ""                    # one line: "OAuth2PasswordBearer", "jwt.verify", "checks is_superuser -> 403"
    confidence: Confidence = "high"
    verifies_token: bool | None = None  # False = decodes a token WITHOUT verifying it (anyone can forge one)


# Feature 6 (IDOR): one database lookup reached from a route, and whether it is tied to the caller.
AccessOp = Literal["read", "list", "update", "delete", "create"]
KeySource = Literal["path", "query", "body", "action_arg", "caller", "constant", "unknown"]
AccessVerdict = Literal["scoped", "checked", "role_gated", "self", "public_table", "relies_on_rls", "unknown",
                        "unchecked"]


class DataAccess(BaseModel):
    table: str | None = None           # "Order", "document", None if we couldn't tell
    op: AccessOp = "read"
    key_source: KeySource = "unknown"  # where the record's id came from
    key_name: str | None = None        # "id", "order_id"
    location: Location                 # the lookup call
    verdict: AccessVerdict = "unknown"
    evidence: Location | None = None   # the check that made it safe, or the comparison that didn't refuse
    note: str = ""                     # "compares the owner but still returns the record"
    via: str | None = None             # helper it went through: "getDocumentById"
    privileged_fields: list[str] = Field(default_factory=list)   # owner/role fields written from the request


class OwnedTable(BaseModel):
    """A table whose rows belong to a user (Feature 6)."""
    table: str
    owner_field: str                   # "userId", "owner_id", "cart.userId" (through a relation), "(self)" = users
    source: Location                   # where we learned it: schema file line, or a route that scopes it
    confidence: Literal["high", "medium"] = "high"
    privileged_fields: list[str] = Field(default_factory=list)   # role / isAdmin columns


# Feature 7 (injection): a request value reaching a dangerous call.
FlowKind = Literal["sql", "nosql", "command", "code", "path", "ssrf", "redirect", "xxe"]
FlowSource = Literal["path", "query", "body", "header", "cookie", "upload", "action_arg", "raw_body"]
FlowVerdict = Literal["unsafe", "weak_check", "unknown"]


class Flow(BaseModel):
    kind: FlowKind
    source: FlowSource
    source_name: str | None = None     # "q", "x-forwarded-for"
    source_location: Location | None = None
    sink: str                          # what runs it: "prisma.$queryRawUnsafe", "res.redirect"
    location: Location                 # the sink call (or the helper call that leads to it)
    path: list[Location] = Field(default_factory=list)   # source -> helper calls -> sink
    verdict: FlowVerdict = "unsafe"
    note: str = ""                     # "isRedirectAllowed() uses includes(): can be bypassed"
    via: str | None = None             # helper it went through
    client_side: bool = False          # browser code (Q4: narrow client-side redirects)


# Feature 8 (login and session): one fact about how the app handles passwords, tokens or session cookies.
class AuthIssue(BaseModel):
    rule: str                          # "weak_password_hash", "jwt_weak_secret", "cookie_flags" ...
    location: Location
    detail: str                        # one plain sentence: "passwords hashed with md5"
    evidence: str = ""                 # masked: never a secret value
    level: str = ""                    # rule-specific grade: "weak" / "strong", "auth" / "code", missing flags ...
    related: list[Location] = Field(default_factory=list)   # call sites, the route that uses it ...


class ConfigIssue(AuthIssue):
    """Feature 9 (configuration): one fact about how the app is switched on (CORS, headers, debug mode, Dockerfile,
    files served publicly). Same shape as Feature 8's AuthIssue."""


class Route(BaseModel):
    id: str                            # framework + method + normalised path: stable across line moves
    framework: Framework
    methods: list[str]
    path: str                          # full path incl. prefixes, as the framework writes it ("/users/{user_id}")
    path_params: list[str] = Field(default_factory=list)
    handler: Location
    handler_name: str | None = None
    registered_at: Location            # the decorator / app.get(...) call
    guards: list[Guard] = Field(default_factory=list)
    auth: AuthKind = "none"
    public_reason: str | None = None   # why being open is fine ("login flow", "health check" ...)
    conditional: bool = False          # registered under an `if` (e.g. only in local development)
    reachable: bool = True             # False: on a router that is never mounted (dead code)
    project_root: str = "."
    handler_facts: list[str] = Field(default_factory=list)  # e.g. "verifies_signature" (webhooks)
    kind: RouteKind = "endpoint"
    middleware_only: bool = False      # its only proven protection is middleware/proxy (can be skipped on old Next)
    data_access: list[DataAccess] = Field(default_factory=list)   # Feature 6: lookups reached from the handler
    flows: list[Flow] = Field(default_factory=list)               # Feature 7: request values reaching sinks


class ParseIssue(BaseModel):
    path: str
    reason: str
    line: int | None = None
    partial: bool = False              # True: the route is still listed, only a detail (path prefix ...) is unsure


class AppModel(BaseModel):
    frameworks: list[str] = Field(default_factory=list)
    routes: list[Route] = Field(default_factory=list)
    parse_issues: list[ParseIssue] = Field(default_factory=list)   # files we could not parse
    unresolved: list[ParseIssue] = Field(default_factory=list)     # route sources we saw but could not follow
    stats: dict[str, int] = Field(default_factory=dict)
    # project root -> installed Next.js version ("15.2.2" from a lockfile) or the declared range ("^14.0.0")
    framework_versions: dict[str, str] = Field(default_factory=dict)
    # Feature 6: tables whose rows belong to users, keyed by normalised table name ("order", "wishlist")
    owned_tables: dict[str, OwnedTable] = Field(default_factory=dict)
    # Feature 7: browser code sending the user to a URL taken from the page's own query string (not a route)
    client_flows: list[Flow] = Field(default_factory=list)
    # Feature 8: password / token / session-cookie facts from every source file (not only route handlers)
    auth_issues: list[AuthIssue] = Field(default_factory=list)
    # Feature 9: configuration facts (server code, next.config, Dockerfiles, files served publicly)
    config_issues: list[ConfigIssue] = Field(default_factory=list)
