"""Route checks: read the App Model, produce findings. Rules:

  routes.middleware_bypass    only Next.js middleware protects it, on a Next.js version      critical, blocks
                              whose middleware can be skipped (CVE-2025-29927)
  routes.unverified_token     a login check that decodes tokens without verifying them      critical, blocks
  routes.webhook_unverified   a webhook with no signature check and no other guard           high, blocks
  routes.no_auth              an open route that isn't open on purpose                        by sensitivity
  routes.admin_without_role   an admin-looking route that only checks login                  high, needs triage

Noise controls: an open route whose siblings (same resource) are protected is almost never intentional -> high
confidence, blocks. An app where NO route checks login gets one summary finding, not one per route.
"""

from __future__ import annotations

from collections import defaultdict

from pydantic import JsonValue

from scanner.engine.appmodel import paths
from scanner.engine.appmodel.public import looks_admin, sensitivity
from scanner.engine.appmodel.vocab import WEBHOOK_PATH
from scanner.engine.checks.access import check_access
from scanner.engine.checks.config import check_config
from scanner.engine.checks.injection import check_injection
from scanner.engine.checks.session import check_session
from scanner.engine.deps import npm_semver
from scanner.shared.appmodel import AppModel, Guard, Route
from scanner.shared.findings import Confidence, Finding, Severity, fingerprint, severity_rank, shift_severity

CHECK = "routes"
GUARDED = frozenset({"login", "role", "api_key", "deny_all"})
_A01 = ["A01:2021-Broken Access Control"]
_A07 = ["A07:2021-Identification and Authentication Failures"]
MAX_LISTED = 25


def _label(r: Route) -> str:
    return f"{r.methods[0]} {r.path}"


def _resource(r: Route) -> str:
    """`/orders/{id}/items/{x}` and `/orders/{id}/items` belong to the same resource: drop a trailing parameter."""
    segs = paths.segments(r.path)
    while segs and segs[-1].startswith("{"):
        segs.pop()
    return "/" + "/".join(segs)


def _n(count: int) -> str:
    return f"{count} route" if count == 1 else f"{count} routes"


def _json_list(items: list[str]) -> list[JsonValue]:
    return list(items)


def _app_key(r: Route) -> tuple[str, str]:
    return (r.project_root, r.framework)


def _route_details(r: Route) -> dict[str, JsonValue]:
    guards: list[JsonValue] = [f"{g.kind}: {g.name} ({g.applied_at}, {g.confidence})" for g in r.guards]
    return {"route_id": r.id, "method": r.methods[0], "path": r.path, "framework": r.framework,
            "handler": r.handler_name, "handler_location": f"{r.handler.path}:{r.handler.line}",
            "guards": guards,
            "conditional": r.conditional}


def check_routes(model: AppModel) -> list[Finding]:
    findings: list[Finding] = []
    apps: dict[tuple[str, str], list[Route]] = defaultdict(list)
    for r in model.routes:
        if r.reachable:
            apps[_app_key(r)].append(r)
    for (root, framework), routes in apps.items():
        if framework == "nextjs":
            findings += _middleware_bypass(routes, model.framework_versions.get(root))
        findings += _unverified_tokens(routes)
        findings += _webhooks(routes)
        findings += _no_auth(routes)
        findings += _admin_without_role(routes)
        findings += _unconfirmed_guards(routes)
    findings += check_access(model)          # Feature 6: per-record access (IDOR)
    findings += check_injection(model)       # Feature 7: request values reaching dangerous calls
    return _merge_repeats(findings)


def check_app(model: AppModel) -> list[Finding]:
    """Everything the App Model supports: the route rules (Features 4-7) plus Feature 8's login and session
    rules, which read every source file rather than one route. The runner, the CLI and the answer keys use this;
    `check_routes` stays the route-level set."""
    return check_routes(model) + check_session(model) + check_config(model)


# ---------------------------------------------------------------------------------------------- unconfirmed guard
def _unconfirmed_guards(routes: list[Route]) -> list[Finding]:
    """Routes whose only "protection" is named like a check but shows no proof (`def is_admin(): return True`).
    Never counted as protected; one needs-triage finding per guard, so an app full of them stays readable."""
    by_guard: dict[tuple[str, str], tuple[Guard, list[Route]]] = {}
    rls: list[Route] = []
    for r in routes:
        if r.auth != "unknown" or r.public_reason:
            continue
        if any(g.kind == "unknown" and g.proof.startswith(RLS_PROOF) for g in r.guards):
            rls.append(r)
            continue
        for g in r.guards:
            if g.kind == "unknown":
                by_guard.setdefault((g.name, g.location.path), (g, []))[1].append(r)
    out = [_relies_on_rls(rls)] if rls else []
    for (name, _), (g, rs) in by_guard.items():
        listed = sorted({_label(r) for r in rs})
        risky = sum(1 for r in rs if sensitivity(r)[0] in ("admin", "danger", "personal-write"))
        out.append(Finding(
            check=CHECK, rule_id="routes.unconfirmed_guard",
            title=f"Couldn't confirm that '{name}' checks anything ({_n(len(listed))} rely on it)",
            severity="high" if risky else "medium", confidence="low", needs_triage=True,
            location=g.location, evidence=g.proof,
            fingerprint=fingerprint("routes.unconfirmed_guard", name, g.location.path),
            cwe=["CWE-306"], owasp=_A01, tags=["auth"],
            explanation=f"'{name}' is the only thing standing in front of these routes and is named like a login "
                        "or role check, but its code never rejects a request (no 401/403, no token or session "
                        "check that fails). If it really protects them, fine; if it is a placeholder, the routes are "
                        f"open. {risky} of them change data or look admin/sensitive.",
            fix="Make the check reject: raise HTTPException(401/403) / return res.status(401) when the caller isn't "
                "logged in or lacks the role. If it lives in a package we couldn't read, confirm and accept this.",
            occurrences=len(listed), also_in=[r.registered_at for r in rs[:MAX_LISTED]],
            details={"routes": _json_list(listed[:MAX_LISTED]), "risky_routes": risky}))
    return out


RLS_PROOF = "relies on database rules"


def _relies_on_rls(rs: list[Route]) -> Finding:
    """Supabase apps: a route that queries tables through the caller's own client, with no check in code, is
    protected only if row-level security is on and correct. Code can't show that (a later feature reads the
    migrations), so it's needs-triage, never a block."""
    listed = sorted({_label(r) for r in rs})
    first = rs[0]
    writes = sum(1 for r in rs if r.methods[0] != "GET" or "writes_data" in r.handler_facts)
    return Finding(
        check=CHECK, rule_id="routes.unconfirmed_guard",
        title=f"{_n(len(listed))} rely only on Supabase database rules (row-level security)",
        severity="medium", confidence="low", needs_triage=True, location=first.handler,
        evidence="queries Supabase tables with the caller's own client and has no login check in code",
        fingerprint=fingerprint("routes.unconfirmed_guard.rls", first.project_root),
        cwe=["CWE-306"], owasp=_A01, tags=["auth", "supabase", "rls"],
        explanation="These routes read or change Supabase tables without checking the caller in code. That is "
                    "safe only if row-level security is enabled on every table they touch, with policies that "
                    f"limit rows to their owner. {writes} of them change data.",
        fix="Check that RLS is enabled on these tables (`alter table ... enable row level security`) with "
            "owner-only policies, or add `const { data: { user } } = await supabase.auth.getUser(); if (!user) ...` "
            "to each.",
        occurrences=len(listed), also_in=[r.registered_at for r in rs[1:MAX_LISTED]],
        details={"routes": _json_list(listed[:MAX_LISTED]), "writes": writes})


# ---------------------------------------------------------------------------------------------- middleware bypass
# CVE-2025-29927 / GHSA-f82v-jwr5-mffw: `x-middleware-subrequest` made Next.js skip middleware entirely.
NEXT_BYPASS_AFFECTED = ">=11.1.4 <12.3.5 || >=13.0.0 <13.5.9 || >=14.0.0 <14.2.25 || >=15.0.0 <15.2.3"
NEXT_BYPASS_FIXED = "15.2.3, 14.2.25, 13.5.9 or 12.3.5"


def next_bypass_exposed(version: str | None) -> tuple[bool, Confidence] | None:
    """(affected?, confidence) for an installed version ("15.2.2") or a package.json range ("^14.0.0").
    None if we can't tell. Canary/RC builds count as the release they lead up to."""
    if not version:
        return None
    exact = npm_semver.parse(version.lstrip("=v").strip())
    if exact is not None:
        release = version.lstrip("=v").strip().split("-", 1)[0].split("+", 1)[0]
        if "-" in version:                      # 13.3.2-canary.13 comes BEFORE 13.3.2: test the release before it
            hit = npm_semver.satisfies(release, NEXT_BYPASS_AFFECTED)
            return (bool(hit), "high") if hit is not None else None
        hit = npm_semver.satisfies(release, NEXT_BYPASS_AFFECTED)
        return (bool(hit), "high") if hit is not None else None
    low = npm_semver.lowest_allowed(version)
    if low is None:
        return None
    hit = npm_semver.satisfies(low, NEXT_BYPASS_AFFECTED)
    return (bool(hit), "medium") if hit is not None else None


def _middleware_bypass(routes: list[Route], version: str | None) -> list[Finding]:
    exposed = [r for r in routes if r.middleware_only and r.kind != "action"]
    verdict = next_bypass_exposed(version)
    if not exposed or verdict is None or not verdict[0]:
        return []
    confidence = verdict[1]
    listed = sorted({_label(r) for r in exposed})
    mw = next((g for r in exposed for g in r.guards if g.applied_at == "middleware"), None)
    first = exposed[0]
    pinned = "installed" if confidence == "high" else "allowed by package.json"
    return [Finding(
        check=CHECK, rule_id="routes.middleware_bypass",
        title=f"{_n(len(listed))} protected only by middleware, which Next.js {version} lets attackers skip",
        severity="critical", confidence=confidence, location=mw.location if mw else first.registered_at,
        evidence=f"next {version} ({pinned}) is affected by CVE-2025-29927; the only check on "
                 f"{', '.join(listed[:3])}{' ...' if len(listed) > 3 else ''} is "
                 f"{mw.name if mw else 'middleware'}",
        fingerprint=fingerprint("routes.middleware_bypass", first.project_root),
        cwe=["CWE-285", "CWE-863"], owasp=_A01, tags=["auth", "nextjs", "CVE-2025-29927"],
        explanation="On this Next.js version, a request carrying the internal header `x-middleware-subrequest` "
                    "skips middleware completely (CVE-2025-29927). These routes have no other check: the route "
                    "itself doesn't look at the login, so the request goes straight through. The dependency check "
                    "reports the vulnerable package; this finding is the routes that are actually exposed.",
        fix=f"Upgrade next to {NEXT_BYPASS_FIXED} or later. Also check the login inside each route (or in a shared "
            "wrapper / data-access function), so middleware isn't the only line of defence.",
        occurrences=len(listed), also_in=[r.registered_at for r in exposed[1:MAX_LISTED]],
        details={"routes": _json_list(listed[:MAX_LISTED]), "next_version": version,
                 "version_source": "lockfile" if confidence == "high" else "package.json range"})]


def _merge_repeats(findings: list[Finding]) -> list[Finding]:
    """Express lets one endpoint be registered on several lines (Juice Shop: four `app.post('/api/Users', ...)`,
    one middleware each). They are one endpoint, so one finding: the most severe copy, with the other
    registrations listed in also_in."""
    groups: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        groups[f.fingerprint].append(f)
    out = []
    for fs in groups.values():
        if len(fs) == 1:
            out.append(fs[0])
            continue
        fs.sort(key=lambda f: (-severity_rank(f.severity), f.needs_triage))
        main = fs[0]
        others = [loc for f in fs[1:] for loc in (f.location, *f.also_in)]
        out.append(main.model_copy(update={
            "occurrences": sum(f.occurrences for f in fs),
            "also_in": (main.also_in + others)[:MAX_LISTED]}))
    return out


# ---------------------------------------------------------------------------------------------- unverified token
def _unverified_tokens(routes: list[Route]) -> list[Finding]:
    by_guard: dict[tuple[str, str], tuple[Guard, list[Route]]] = {}
    for r in routes:
        for g in r.guards:
            if g.verifies_token is False:
                proof_loc = g.chain[-1] if g.chain else g.location
                key = (g.name, f"{proof_loc.path}:{proof_loc.line}")
                by_guard.setdefault(key, (g, []))[1].append(r)
    out = []
    for (name, _), (g, rs) in by_guard.items():
        proof_loc = g.chain[-1] if g.chain else g.location
        listed = sorted({_label(r) for r in rs})
        out.append(Finding(
            check=CHECK, rule_id="routes.unverified_token",
            title=f"Login check '{name}' reads tokens without verifying them ({_n(len(listed))})",
            severity="critical", confidence="high" if g.confidence != "low" else "medium",
            location=proof_loc, evidence=g.proof,
            fingerprint=fingerprint("routes.unverified_token", name, proof_loc.path),
            cwe=["CWE-347", "CWE-287"], owasp=_A07, tags=["auth"],
            explanation="This check decodes the login token but never checks its signature, so anyone can write "
                        "their own token (any user id, any role) and it will be accepted. Every route behind it "
                        "is effectively open.",
            fix="Verify the token with the secret/public key and a fixed algorithm list, e.g. "
                "jwt.decode(token, KEY, algorithms=['HS256']) in Python or jwt.verify(token, KEY, "
                "{ algorithms: ['HS256'] }) in Node. Never use options={'verify_signature': False} or jwt.decode "
                "alone.",
            occurrences=len(listed), also_in=[r.registered_at for r in rs[1:MAX_LISTED]],
            details={"routes": _json_list(listed[:MAX_LISTED]),
                     "guard_chain": _json_list([f"{c.path}:{c.line}" for c in g.chain])}))
    return out


# ---------------------------------------------------------------------------------------------- webhooks
def _webhooks(routes: list[Route]) -> list[Finding]:
    out = []
    for r in routes:
        if r.methods[0] not in ("POST", "PUT", "ALL") or not WEBHOOK_PATH.search(r.path):
            continue
        if "verifies_signature" in r.handler_facts or r.auth in GUARDED:
            continue
        out.append(Finding(
            check=CHECK, rule_id="routes.webhook_unverified",
            title=f"Webhook {_label(r)} doesn't check the sender's signature",
            severity="high" if not r.conditional else "medium", confidence="medium",
            location=r.registered_at, evidence=f"{_label(r)}: no signature check found in its handler or middleware",
            fingerprint=fingerprint("routes.webhook_unverified", r.methods[0], paths.shape(r.path)),
            cwe=["CWE-345"], owasp=_A07, tags=["webhook"], needs_triage=r.conditional,
            explanation="Webhooks can't use a login, so the only proof a request really comes from Stripe/GitHub/"
                        "Razorpay is its signature. Without that check anyone can POST a fake 'payment succeeded' "
                        "event to this URL.",
            fix="Verify the signature header with the provider's library before trusting the body, e.g. "
                "stripe.Webhook.construct_event(payload, sig_header, endpoint_secret) or "
                "stripe.webhooks.constructEvent(rawBody, sig, secret); for HMAC webhooks compare with "
                "hmac.compare_digest / crypto.timingSafeEqual.",
            details=_route_details(r)))
    return out


# ---------------------------------------------------------------------------------------------- no auth
_LEVEL_SEVERITY: dict[str, tuple[Severity, bool]] = {   # level -> (severity, needs_triage)
    "admin": ("high", False),
    "danger": ("high", False),
    "personal-write": ("high", False),
    "personal-read": ("high", True),
    "other-write": ("medium", True),
    "other": ("medium", True),
}
_SIGNUP_COLLECTIONS = frozenset({"users", "user", "accounts", "account", "customers", "members"})
_READS = frozenset({"GET", "HEAD"})


def _no_auth(routes: list[Route]) -> list[Finding]:
    open_routes = [r for r in routes if r.auth == "none" and not r.public_reason and
                   not WEBHOOK_PATH.search(r.path)]
    if not open_routes:
        return []
    guarded = [r for r in routes if r.auth in GUARDED]
    if not guarded:
        return [_no_auth_anywhere(routes, open_routes)]
    # An open route is "inconsistent" only next to protected routes that are no more powerful than it: an open
    # DELETE beside a protected GET is a forgotten check; an open GET beside protected writes is the everyday
    # "anyone can read, log in to post" design, so that stays needs-triage.
    guarded_reads = [r for r in guarded if r.methods[0] in _READS]
    guarded_resources = {_resource(r) for r in guarded}
    guarded_paths = {paths.shape(r.path) for r in guarded}
    read_resources = {_resource(r) for r in guarded_reads}
    out = []
    for r in open_routes:
        level, why = sensitivity(r)
        severity, triage = _LEVEL_SEVERITY[level]
        confidence: Confidence = "medium"
        segs = paths.segments(r.path)
        signup = (r.kind != "action" and level == "personal-write" and r.methods[0] == "POST" and bool(segs)
                  and segs[-1] in _SIGNUP_COLLECTIONS)
        if signup:
            severity, triage, why = "medium", True, "POST to a users/accounts collection (could be sign-up)"
        reading = r.methods[0] in _READS
        if signup or r.kind == "action":
            # GET /users protected + POST /users open is exactly what sign-up looks like. Server Actions have no
            # URL resource to compare.
            sibling = False
        elif r.methods[0] == "POST" and segs and not segs[-1].startswith("{"):
            # Creating into a collection: public create + protected item pages is a normal design (contact form,
            # feedback, guest checkout); only a protected route on the SAME path makes it inconsistent.
            sibling = paths.shape(r.path) in guarded_paths
        elif reading:
            sibling = _resource(r) in read_resources    # GET /orders open, GET /orders/{id} protected: inconsistent
        else:
            sibling = _resource(r) in guarded_resources
        if sibling:
            # GET/PUT /orders/{id} are protected but DELETE /orders/{id} isn't: almost never intentional.
            severity = "high" if severity != "critical" else severity
            triage, confidence = False, "high"
            why += "; other routes on the same resource DO check login"
        if r.conditional:
            severity, triage = shift_severity(severity, -1, floor="low"), True
            why += "; it is only registered under a condition (e.g. local development)"
        if "supabase_service_role" in r.handler_facts:
            severity = shift_severity(severity, 1)
            why += "; it uses the Supabase service-role key, which bypasses all database rules"
        if "middleware_coverage_unknown" in r.handler_facts:
            why += "; middleware may cover it, but its matcher couldn't be read safely"
        out.append(Finding(
            check=CHECK, rule_id="routes.no_auth",
            title=(f"No login check in Server Action {r.handler_name}" if r.kind == "action"
                   else f"No login check on {_label(r)}"),
            severity=severity, confidence=confidence, location=r.registered_at,
            evidence=f"{_label(r)} -> {r.handler_name or 'handler'} ({r.handler.path}:{r.handler.line}); "
                     "no login/role/API-key check applies to it",
            fingerprint=fingerprint("routes.no_auth", r.methods[0], paths.shape(r.path)),
            cwe=["CWE-306"], owasp=_A01, tags=["auth", f"sensitivity:{level}"], needs_triage=triage,
            explanation=f"Anyone on the internet can call this route without logging in, and {why}.",
            fix=_fix_for(r),
            details={**_route_details(r), "sensitivity": level, "protected_siblings": sibling}))
    return out


def _no_auth_anywhere(routes: list[Route], open_routes: list[Route]) -> Finding:
    levels = [sensitivity(r)[0] for r in open_routes]
    risky = sum(1 for lv in levels if lv in ("admin", "danger", "personal-write"))
    first = open_routes[0]
    listed = [_label(r) for r in open_routes]
    return Finding(
        check=CHECK, rule_id="routes.no_auth",
        title=f"No route in this {first.framework} app checks login ({len(open_routes)} open routes)",
        severity="high" if risky else "medium", confidence="medium",
        location=first.registered_at,
        evidence=f"{len(routes)} routes found, none behind a login/role/API-key check",
        fingerprint=fingerprint("routes.no_auth.app", first.project_root, first.framework),
        cwe=["CWE-306"], owasp=_A01, tags=["auth", "app-wide"], needs_triage=True,
        explanation="Not a single route in this app checks who is calling. That is right for some internal "
                    "tools or apps protected by a gateway/proxy in front of them, and badly wrong otherwise. "
                    f"{risky} of the open routes change data or look admin/sensitive.",
        fix="If a gateway, proxy or platform handles login, note that and accept this finding. Otherwise add an "
            "auth dependency/middleware to the app or router, so every route is protected by default and the "
            "public ones are opted out explicitly.",
        occurrences=len(open_routes), also_in=[r.registered_at for r in open_routes[1:MAX_LISTED]],
        details={"routes": _json_list(listed[:MAX_LISTED]), "risky_routes": risky})


def _fix_for(r: Route) -> str:
    if r.kind == "action":
        return ("Check the caller inside the action itself (`const session = await auth(); if (!session?.user) "
                "throw new Error('Unauthorized')`). Middleware and page checks do NOT protect Server Actions: each "
                "one is a public POST endpoint.")
    if r.framework == "nextjs":
        return ("Check the login at the top of the handler (`const session = await auth(); if (!session) return "
                "new Response(null, { status: 401 })`) or wrap it (`export const GET = withAuth(handler)`).")
    if r.framework == "fastapi":
        return ("Add the app's login dependency to this route (e.g. `current_user: CurrentUser` or "
                "`dependencies=[Depends(get_current_user)]`), or put it on the APIRouter so every route in the "
                "router is protected by default.")
    return ("Add the login middleware to this route (`app.get(path, requireLogin, handler)`) or mount it with "
            "`router.use(requireLogin)` BEFORE the routes, so they are protected by default.")


# ---------------------------------------------------------------------------------------------- admin without role
def _admin_without_role(routes: list[Route]) -> list[Finding]:
    role_routes = sum(1 for r in routes if r.auth == "role")
    out = []
    for r in routes:
        if r.auth != "login":
            continue
        why = looks_admin(r)
        if why is None:
            continue
        by_path = why.startswith("its path")
        login_guard = next((g for g in r.guards if g.kind == "login"), None)
        out.append(Finding(
            check=CHECK, rule_id="routes.admin_without_role",
            title=f"{_label(r)} looks admin-only but only checks that someone is logged in",
            severity="high", confidence="high" if by_path else "medium", location=r.registered_at,
            evidence=f"{_label(r)}: guard {login_guard.name if login_guard else '?'} checks login only; {why}",
            fingerprint=fingerprint("routes.admin_without_role", r.methods[0], paths.shape(r.path)),
            cwe=["CWE-285", "CWE-862"], owasp=_A01, tags=["auth", "authorization"], needs_triage=True,
            explanation=f"Any logged-in user (not just admins) can use this route, and {why}. "
                        + (f"This app does check roles on {role_routes} other routes, so the check may simply "
                           "be missing here." if role_routes else "No route in this app checks a role at all."),
            fix="Add a role check on top of the login check (FastAPI: a dependency that raises 403 unless "
                "user.is_superuser / the role matches; Express: an isAdmin middleware after the login middleware).",
            details={**_route_details(r), "app_role_checked_routes": role_routes}))
    return out

