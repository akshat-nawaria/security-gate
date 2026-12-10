"""Feature 10: one CVSS 3.1 base vector per rule (per level where the rule has levels), as data.

`PR:?` is filled from the route the finding is about: open `N`, login / API key `L`, admin-only `H`. Scores are
never written here: `engine/cvss/score.py` computes them from the vectors with Feature 3's formula.

Choices that differ from the rule's severity by one level are deliberate and explained in
`features/10-cvss-policy.md` (CVSS measures impact if exploited; our severity also weighs how sure the evidence is
and how cheap the fix is).
"""

from __future__ import annotations

FULL = "C:H/I:H/A:H"

# rule id -> {level: vector}; "" is the default level
RULES: dict[str, dict[str, str]] = {
    # Feature 4-5: routes
    "routes.no_auth": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"},
    "routes.admin_without_role": {"": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"},
    "routes.unverified_token": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
    "routes.webhook_unverified": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"},
    "routes.middleware_bypass": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},       # as CVE-2025-29927
    "routes.unconfirmed_guard": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"},
    # Feature 6: per-record access
    "access.idor": {"": "AV:N/AC:L/PR:?/UI:N/S:U/C:H/I:N/A:N",
                    "update": "AV:N/AC:L/PR:?/UI:N/S:U/C:H/I:H/A:N", "delete": "AV:N/AC:L/PR:?/UI:N/S:U/C:H/I:H/A:N"},
    "access.idor_list": {"": "AV:N/AC:L/PR:?/UI:N/S:U/C:H/I:N/A:N"},
    "access.owner_from_request": {"": "AV:N/AC:L/PR:?/UI:N/S:U/C:H/I:H/A:N"},
    # Feature 7: injection
    "injection.sql": {"": f"AV:N/AC:L/PR:?/UI:N/S:U/{FULL}"},
    "injection.nosql": {"": "AV:N/AC:L/PR:?/UI:N/S:U/C:H/I:L/A:N"},
    "injection.command": {"": f"AV:N/AC:L/PR:?/UI:N/S:U/{FULL}"},
    "injection.code": {"": f"AV:N/AC:L/PR:?/UI:N/S:U/{FULL}"},
    "injection.path": {"": "AV:N/AC:L/PR:?/UI:N/S:U/C:H/I:N/A:N"},
    "injection.ssrf": {"": "AV:N/AC:L/PR:?/UI:N/S:C/C:H/I:N/A:N"},
    "injection.xxe": {"": "AV:N/AC:L/PR:?/UI:N/S:U/C:H/I:N/A:N"},
    "injection.redirect": {"": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},              # the victim clicks a link
    # Feature 8: login and session
    "auth.weak_password_hash": {"": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"},          # needs a database leak first
    "auth.plaintext_password": {"": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "auth.jwt_weak_secret": {"weak": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                             "": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"},           # strong literal: needs the source
    "auth.jwt_algorithm": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"},
    "auth.cookie_flags": {"": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"},
    "auth.session_fixation": {"": "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N"},
    "auth.password_in_logs": {"": "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"},           # needs log access
    "auth.weak_random": {"auth": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", "": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"},
    "auth.no_rate_limit": {"": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "auth.rate_limit_bypass": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "auth.csrf": {"": "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N"},
    # Feature 9: configuration
    "config.cors": {"credentials": "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", "": "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N"},
    "config.security_headers": {"": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"},
    "config.debug_mode": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "config.error_details": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "config.dockerfile": {"root": "AV:L/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H",
                          "secret": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                          "": "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N"},                # latest
    "config.exposed_files": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "config.directory_listing": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    "config.source_maps": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
    # Feature 12: database access rules (anyone holding the public key / Firebase config: PR:N)
    "db.rls_disabled": {"personal": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"},
    "db.policy_open": {"write": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "read": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                       "insert": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"},
    "db.firebase_open": {"write": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "read": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    # Feature 13: AI-app risks
    "ai.output_exec": {"": "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"},
    "ai.browser_key": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"},
    "ai.secret_in_prompt": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
    "ai.untrusted_tools": {"": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"},
    "ai.tool_limit_in_prompt": {"money": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
                                "": "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L"},
    "ai.output_html": {"": "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
    "ai.open_endpoint": {"": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"},
    "ai.prompt_injection": {"": "AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"},
    "ai.rules_backdoor": {"hidden": "AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
                          "comment": "AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"},
}

# Secrets (Feature 2): one family of rules over 50+ providers, so the vector follows the rule's own severity class
# (a live payment key is critical, a publishable key low).
SECRETS_BY_SEVERITY: dict[str, str] = {
    "critical": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "high": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "medium": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "low": "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "info": "AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N",
}
# Dependencies (Feature 3): the advisory's own vector when it has one; otherwise a supply-chain vector by severity.
DEPS_BY_SEVERITY: dict[str, str] = {
    "critical": "AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
    "high": "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H",
    "medium": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:L",
    "low": "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
    "info": "AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N",
}
# Route auth -> attacker privileges needed.
PR_OF_AUTH: dict[str, str] = {"none": "N", "unknown": "N", "login": "L", "api_key": "L", "role": "H", "deny_all": "H"}
