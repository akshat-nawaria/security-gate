"""Feature 9: how the app is configured for production.

  config.cors   config.security_headers   config.debug_mode   config.error_details   config.dockerfile
  config.exposed_files   config.directory_listing   config.source_maps

Facts come from `AppModel.config_issues` (engine/config/*). Severity (design doc §3 step 3, Q1): credentialed CORS,
files served on purpose and secrets in images high; debug pages, error details, listings and root containers
medium; missing headers (needs triage), `latest` images, source maps and credential-less CORS low.
"""

from __future__ import annotations

from collections import defaultdict

from pydantic import JsonValue

from scanner.shared.appmodel import AppModel, ConfigIssue
from scanner.shared.findings import Finding, Severity, fingerprint

CHECK = "config"
_A05 = ["A05:2021-Security Misconfiguration"]
CWE: dict[str, list[str]] = {
    "cors": ["CWE-942"], "security_headers": ["CWE-693", "CWE-1021"], "debug_mode": ["CWE-489", "CWE-215"],
    "error_details": ["CWE-209", "CWE-497"], "dockerfile": ["CWE-250"], "exposed_files": ["CWE-538", "CWE-552"],
    "directory_listing": ["CWE-548"], "source_maps": ["CWE-540"]}
TITLE = {"cors": "CORS too open", "security_headers": "Security headers missing", "debug_mode": "Debug mode on",
         "error_details": "Internal details in responses", "dockerfile": "Container image", "exposed_files":
         "Files served that should be private", "directory_listing": "Directory listing",
         "source_maps": "Source maps published"}
PLAIN = {"cors": "CORS lets other websites read responses", "security_headers": "security headers missing",
         "debug_mode": "debug mode / stack traces on", "error_details": "internal details sent in responses",
         "dockerfile": "container image issue", "exposed_files": "private files served publicly",
         "directory_listing": "folder listing open to anyone", "source_maps": "source maps downloadable"}


def _severity(i: ConfigIssue) -> tuple[Severity, bool]:
    r, lv = i.rule, i.level
    if r == "cors":
        return ("high" if lv == "credentials" else "low"), False
    if r == "security_headers":
        return "low", True
    if r == "dockerfile":
        return {"secret": "high", "root": "medium"}.get(lv, "low"), False      # type: ignore[return-value]
    if r == "exposed_files":
        return "high", False
    if r == "source_maps":
        return "low", False
    if r == "debug_mode" and lv == "source_maps":
        return "low", False
    return "medium", False


def check_config(model: AppModel) -> list[Finding]:
    groups: dict[tuple[str, str, str], list[ConfigIssue]] = defaultdict(list)
    for i in model.config_issues:
        # directory listings: one finding per file; others one per line
        key = i.location.path if i.rule in ("directory_listing", "cors") else \
            f"{i.location.path}:{i.location.line}:{i.level}"
        groups[(i.rule, key, i.level if i.rule != "directory_listing" else "")].append(i)
    out = []
    for (rule, _, _), issues in groups.items():
        main = issues[0]
        sev, triage = _severity(main)
        details: dict[str, JsonValue] = {"rule": rule, "level": main.level,
                                         "related": [f"{x.path}:{x.line}" for x in main.related]}
        if rule == "directory_listing":
            details["folders"] = [x.level for x in issues]
        title = f"{TITLE[rule]}: {main.detail}" if rule != "directory_listing" else \
            f"{TITLE[rule]}: anyone can browse {', '.join(x.level for x in issues)}"
        out.append(Finding(
            check=CHECK, rule_id=f"config.{rule}", title=title, severity=sev, confidence="medium" if triage else "high",
            needs_triage=triage, location=main.location, evidence=main.evidence, cwe=CWE[rule], owasp=_A05,
            tags=["config", rule], also_in=[x.location for x in issues[1:]][:10], occurrences=len(issues),
            fingerprint=fingerprint(f"config.{rule}", main.location.path, main.level if rule != "directory_listing"
                                    else ""),
            explanation=_why(main), fix=_fix(main), details=details))
    return out


def _why(i: ConfigIssue) -> str:
    return {
        "cors": f"{i.detail}. With credentials, any website the visitor opens can call this API as the visitor and "
                "read the answers (their data, CSRF tokens). Without credentials it only exposes what anyone can "
                "fetch, but it widens the attack surface.",
        "security_headers": f"{i.detail}. Without CSP, injected scripts run freely; without frame protection the "
                            "site can be framed for clickjacking; without nosniff browsers may run uploads as "
                            "scripts. A CDN or proxy may add these: check the live response before fixing.",
        "debug_mode": f"{i.detail}. Debug pages show stack traces, file paths, library versions and sometimes "
                      "configuration values to anyone who causes an error.",
        "error_details": f"{i.detail}. Versions and stack traces tell an attacker exactly which exploits to try "
                         "and where the code lives.",
        "dockerfile": f"{i.detail}. A process running as root turns any code-execution bug into full control of "
                      "the container; `latest` changes under you; secrets in an image are readable by anyone who "
                      "can pull it, forever (layers keep them).",
        "exposed_files": f"{i.detail}. These files hold source code, history, tokens or keys.",
        "directory_listing": f"{i.detail}. Folder listings show every file, including backups and logs that were "
                             "never linked.",
        "source_maps": f"{i.detail}. Source maps rebuild the original front-end code, comments included.",
    }[i.rule]


def _fix(i: ConfigIssue) -> str:
    py = i.location.path.endswith(".py")
    r = i.rule
    if r == "cors":
        return ("List the allowed origins: `CORSMiddleware(allow_origins=[settings.FRONTEND_HOST], "
                "allow_credentials=True)`; never '*' or a catch-all regex with credentials." if py else
                "List the allowed origins: `cors({ origin: ['https://app.example.com'], credentials: true })`; "
                "never `origin: true`, '*' or a function that always says yes when cookies are involved.")
    if r == "security_headers":
        return ("Express: `app.use(helmet())` (then tune its CSP). Next.js: add `headers()` in next.config with "
                "Content-Security-Policy, X-Frame-Options: DENY (or frame-ancestors), X-Content-Type-Options: "
                "nosniff and Strict-Transport-Security.")
    if r == "debug_mode":
        if i.level == "source_maps":
            return "Remove `productionBrowserSourceMaps: true` (or upload maps to your error tracker only)."
        return ("Turn debug off in production: `FastAPI(debug=settings.ENVIRONMENT == 'local')`; start with "
                "`fastapi run` / uvicorn without --reload." if py else
                "Only use errorhandler() in development: `if (process.env.NODE_ENV === 'development') "
                "app.use(errorhandler())`; in production log the error and send a generic message.")
    if r == "error_details":
        return ("Log the details on the server and send a generic error (`{ error: 'Something went wrong', id }`); "
                "never stack traces, versions or environment values.")
    if r == "dockerfile":
        if i.level == "root":
            return ("Create and switch to an unprivileged user in the final stage: `RUN adduser -D app` (or use the "
                    "image's `node` user / a `:nonroot` distroless image) and `USER app`.")
        if i.level == "secret":
            return ("Don't bake secrets into images: pass them at run time (`docker run -e`, a secrets manager, "
                    "`RUN --mount=type=secret`), add `.env*` and keys to .dockerignore, and rotate the exposed one.")
        return "Pin the base image to a version (`node:22.12-alpine`) or a digest (`@sha256:...`)."
    if r == "exposed_files":
        return ("Remove the rewrite / route / static mount for these paths, serve only a dedicated `public/` folder, "
                "and move sensitive files out of it.")
    if r == "directory_listing":
        return "Remove serve-index (or restrict it to admins); serve only files you link to."
    return "Don't ship .map files in public folders; upload them to your error tracker instead."
