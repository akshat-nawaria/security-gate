# Feature 9: How the app is configured for production (configuration)

*Approved by you 10 Dec 2026, morning: "Accept all" confirmed every decision taken on your behalf; output checked on your machine (one display fix, see 09-config.md §12).*

*Status: **BUILT 10 Dec 2026** (overnight run; design written the same night). Decided on the user's behalf (overnight run, 10 Dec):
the §11 recommendations were taken as the answers. Build notes in §12.*
*Related: BLUEPRINT §5 **B15** (CORS, security headers, debug mode, Dockerfile) · Feature 2 (`02-secrets.md`:
committed `.env` and key files, which this feature doesn't repeat) · Feature 4 (`04-code-map.md`: which routes are
open) · Feature 8 (`08-login-session.md`: the same "own check" shape, `auth`) · OWASP Top 10 2021 **A05 Security
Misconfiguration** · CWE-942, 693, 1021, 489, 209, 250, 1104, 538, 548, 540.*

---

## 0. Why this is Feature 9

BLUEPRINT §8's last Phase 1 static check is B15. Feature 10 (CVSS and the policy file) scores and gates what
Features 2-9 find, so configuration comes first: it is the last family of findings.

---

## 1. What this feature does (plain words)

The code can be right and the app still unsafe because of how it is switched on:
- **CORS** that lets any website read the API with the visitor's cookies;
- **missing security headers**, so pages can be framed (clickjacking) or run injected scripts freely;
- **debug mode left on**: stack traces, framework versions and internal paths sent to anyone who causes an error;
- **containers running as root**, built from `latest`, or with secrets baked into the image;
- **files served that should never be public**: `/.git/`, `/.mcp.json`, the project folder, directory listings,
  source maps.

The scanner reads the server code, `next.config.*`, Dockerfiles and the file list, and reports each with the line
and the fix.

---

## 2. Scope

**In (rules):**
| Rule | What |
|---|---|
| `config.cors` | any origin allowed **with credentials** (Express `cors({ origin: true / '*' / reflect, credentials: true })`, manual `Access-Control-Allow-*` headers reflecting `Origin`, FastAPI `CORSMiddleware(allow_origins=["*"] or allow_origin_regex=".*", allow_credentials=True)`, Next.js `headers()`); any origin without credentials is reported low |
| `config.security_headers` | an app that serves pages but sets no CSP / frame protection / nosniff / HSTS (no helmet, no `headers()` in `next.config`, no middleware setting them); one finding per app listing what's missing |
| `config.debug_mode` | Express `errorhandler()` used without a development-only condition; `FastAPI(debug=True)`; `uvicorn.run(..., reload=True)` / `debug=True` in the app's start code; Next.js `productionBrowserSourceMaps: true` |
| `config.error_details` | a response that includes `err.stack`, `process.version`, the whole `process.env`, or diagnostics objects built from them |
| `config.dockerfile` | the final image runs as root (no `USER`, or `USER root/0`), uses `latest` / no tag, or bakes secrets in (`COPY .env`, key files, `ENV/ARG *_SECRET=<literal>`) |
| `config.exposed_files` | the app serves sensitive paths on purpose: rewrites / routes for `/.git`, `/.env`, `/.mcp.json`, `/.aws`, `/.ssh`, `/.npmrc`; `express.static` / `StaticFiles` rooted at the project folder; sensitive files inside `public/` / `static/` (`.env`, `.sql`, `.bak`, keys) |
| `config.directory_listing` | `serve-index` (or similar) mounted: anyone can browse a folder |
| `config.source_maps` | `.map` files shipped inside `public/` / `static/` (the original source is downloadable) |

**Out (said up front):**
- Committed `.env` and key files, hard-coded secrets: Feature 2 already reports them; this feature only reports
  them when they are *served* (public folder, rewrite, image).
- TLS / server configuration (nginx, Caddy, cloud load balancers), cloud IAM, Kubernetes manifests: later features
  (infrastructure-as-code).
- Rate limits: Feature 8 (`auth.no_rate_limit`).
- Cookie flags: Feature 8 (`auth.cookie_flags`).
- docker-compose port bindings and secrets: a later infrastructure feature (only Dockerfiles here).

---

## 3. Verified facts (checked today, 10 Dec, in the cached answer-key apps)

1. **NodeGoat (`c5cb68a`) comments out helmet.** `server.js` lines 38-63 hold the whole "Fix for A5 - Security
   MisConfig" block inside `/* ... */`: `app.disable("x-powered-by")`, `helmet.frameguard()`, `noCache`,
   `contentSecurityPolicy`, `hsts`. Comments are not code: **no security headers** (documented A5). Its Dockerfile
   ends with `USER $USER` (`node`): not root.
2. **Juice Shop (`9fdb1f8`)**:
   - `server.ts:183-184` `app.options('*', cors())` / `app.use(cors())`: any origin, no credentials (low).
   - `server.ts:187-190` helmet `noSniff` and `frameguard`, `xssFilter` commented out, no CSP, no HSTS.
   - `server.ts:720` `app.use(errorhandler())` with no environment check: stack traces to the client
     (challenges.yml `errorHandlingChallenge`).
   - `server.ts:292`, `300`, `304` `serveIndex('ftp' | 'encryptionkeys' | 'logs')`: directory listings
     (vuln-line markers `directoryListingChallenge`, `accessLogDisclosureChallenge`), also `/.well-known` and
     `/infrastructure`.
   - Dockerfile: distroless final stage with `USER 65532`: not root.
3. **OopsSec (`10946a6`)**:
   - `next.config.ts` rewrites `/.git/:path*` -> `/api/vcs/...` and `/.mcp.json` -> `/api/mcp-config`, which returns
     an MCP config with an HF token (documented: `exposed-git-repository.md`, `exposed-mcp-config.md`).
   - `app/api/user/export/route.ts:35` `getSystemDiagnostics()` puts `process.version` and `NODE_ENV` into the
     400-response (documented: `information-disclosure-api-error.md`).
   - No `headers()` in `next.config.ts` and no middleware setting security headers.
   - Dockerfile: the final stage (line 43) has no `USER`: the server runs as root.
4. **The negative controls:**
   - FastAPI template: `CORSMiddleware(allow_origins=[settings.FRONTEND_HOST], allow_credentials=True)`: a fixed
     origin, correct. `backend/Dockerfile` final stage `FROM python:3.14` with **no `USER`**: the API runs as root (a
     real, medium issue; said so in its answer key). It serves the built frontend.
   - vercel/chatbot, taxonomy, subscription-payments: no `headers()` and no header middleware (`poweredByHeader:
     false` in chatbot only). Vercel adds HSTS on its domains, but CSP / frame protection / nosniff are the app's
     job: a real, low hardening gap (question 2).
   - None of them has debug mode, CORS with credentials, directory listings, served dot-files or source maps in
     `public/`.

**Expected misses, before building:** headers set by a CDN / reverse proxy / `vercel.json` we don't read (why the
headers rule is low and needs triage), and CORS configured through a variable built far from the call.

---

## 4. How it works, step by step

### Step 1: Inputs
- The App Model's JS / Python modules (Features 4-8), read once more only where a cheap text gate matches
  (`cors`, `helmet`, `errorhandler`, `serveIndex`, `express.static`, `process.version`, `.stack`, `CORSMiddleware`,
  `debug=True`, `reload=True`, `StaticFiles`).
- New, passed by the runner: Dockerfiles (`Dockerfile*`, not test images), `.dockerignore`, `next.config.*`, and the
  snapshot's file list (for files inside `public/` / `static/` and whether a `.env` exists).

### Step 2: Recognisers (one pass per file)
| Rule | Shapes |
|---|---|
| cors | `cors(opts)` options: `origin` = `'*'` / `true` / a function that always allows / `req.header('origin')`; `credentials: true`. Manual `setHeader('Access-Control-Allow-Origin', <request origin or '*'>)` + `Allow-Credentials: true` in the same file. `CORSMiddleware(...)` keywords. Next `headers()` entries. |
| security headers | per app: helmet (`helmet()` or ≥3 of its sub-middlewares) / `next.config` `headers()` with CSP or X-Frame-Options / middleware calling `headers.set('Content-Security-Policy' ...)` / `secure` / `@fastify/helmet` / Starlette `SecureHeaders`. Missing = finding listing what's missing (CSP, frame, nosniff, HSTS). Only apps that serve pages (Next.js, Express with views / static / sendFile, FastAPI with templates / StaticFiles). |
| debug mode | `errorhandler()` outside `if (… NODE_ENV === 'development' …)`; `FastAPI(debug=True)`; `uvicorn.run(..., reload=True / debug=True)`; `productionBrowserSourceMaps: true` |
| error details | `err.stack` / `error.stack` / `process.version(s)` / bare `process.env` inside an object or argument passed to `res.json/send/render`, `NextResponse.json`, `Response.json`, or returned by a helper whose result is sent (same file); FastAPI `traceback.format_exc()` in a response |
| dockerfile | last stage: `USER` absent or root (distroless `:nonroot` counts as non-root); any `FROM` with `:latest` or no tag (not `scratch`, not a stage name, not `${ARG}`-pinned); `COPY/ADD` of `.env*`, `*.pem`, `*.key`, `id_rsa`; `ENV/ARG NAME=<literal>` where NAME is secret-like (Feature 2's `secretish_env_name`) and the value isn't a placeholder |
| exposed files | Next `rewrites()` / `redirects()` / route folders whose source is a dot-path or a sensitive name; `express.static(__dirname | '.' | process.cwd())`; `StaticFiles(directory=".")`; files in `public/`, `static/`, `www/` named `.env*`, `*.sql`, `*.bak`, `*.pem`, `*.key`, `.git/` |
| directory listing | `serveIndex(...)` / `serve-index`, `express.directory`, `StaticFiles(..., html=False)` is not listing (not counted) |
| source maps | `*.map` under `public/` / `static/` / `www/` |

### Step 3: Severity (question 1)
| Rule | Severity |
|---|---|
| cors with credentials and any origin; exposed files (dot-paths, project folder, keys / env / sql in public); dockerfile secrets | **high** |
| debug mode; error details; directory listing; dockerfile root; cors any origin without credentials on an API that reads cookies | **medium** |
| security headers (needs triage: a proxy may add them); dockerfile `latest`; source maps; cors `*` without credentials | **low** |

### Step 4: Output
- A new runner check **`config`** (as Feature 8's `auth`): `scanner scan` runs it by default, `--checks config` alone.
- Map: a "Configuration" section after "Login & session".
- `--json`: `config_issues` on the App Model.

---

## 5. Data shape changes

- `shared/appmodel.py`: `ConfigIssue{rule, location, detail, evidence, level, related}` (the same shape as
  `AuthIssue`) and `AppModel.config_issues`.
- `build_app_model(..., config_texts=...)`: Dockerfiles, `.dockerignore`, `next.config.*`, plus the file list.

---

## 6. Where the code goes

| File | What |
|---|---|
| `engine/config/js_config.py` | Express / Next.js recognisers |
| `engine/config/py_config.py` | FastAPI recognisers |
| `engine/config/files.py` | Dockerfiles, `next.config`, the file list |
| `engine/checks/config.py` | the rules, severities, fixes |
| `runner/routes_check.py` | `config_texts(snap)` and `run_config` |
| `cli/main.py` | the "Configuration" section |
| `tests/test_config.py` | pattern tests |

---

## 7. Security checklist

| Threat | Defence |
|---|---|
| Reading secrets out of Dockerfiles into reports | Evidence is masked with Feature 2's `mask` |
| Noise from hardening rules on every app | Headers are one low finding per app, needs triage; never blocks |
| False PASS from commented-out middleware (NodeGoat) | Comments are stripped before looking for helmet / errorhandler guards |
| False alarms from test images | `Dockerfile.test`, `*.playwright`, `*.cypress`, `*.dev` and Dockerfiles in test folders are skipped |
| Slow scans | Cheap substring gates before any parse (the lesson of Feature 8 on WorldMonitor) |

---

## 8. How we'll test it

- **Pattern tests (~45):** each rule positive / negative per framework; comment-stripping; env-conditional
  errorhandler; Dockerfile stages; distroless nonroot; ARG-pinned tags; public folder files.
- **Answer keys:** NodeGoat (security headers, A5); Juice Shop (directory listing x3+, debug mode errorhandler,
  CORS low, headers partly); OopsSec (exposed files `/.git` + `/.mcp.json`, error details, dockerfile root,
  headers); controls: FastAPI template only `dockerfile` root (real), Next.js controls only the low headers
  finding.
- **Fresh apps (`verify-f9/`), answers written first:** Express, Next.js, FastAPI + Dockerfiles.
- **Speed and gates** as before.

---

## 9. How you'll see it working

```
> scanner map juice-shop/juice-shop
...
Configuration (5):
  MEDIUM   server.ts:720        !! stack traces shown to clients (errorhandler without a dev-only check)
  MEDIUM   server.ts:292        !! directory listing (+4 more)
  LOW      server.ts:184        !! CORS allows any origin
  LOW      server.ts            !! security headers missing: CSP, HSTS
```
*(Illustrative: measured when built.)*

---

## 10. Ideas considered and rejected

| Idea | Why not |
|---|---|
| Fetch the live site and read its headers | That is the Phase 2 runtime; static evidence first |
| Report every missing header separately | One app-level finding is enough; four would be noise |
| Flag `cors()` everywhere as high | Without credentials, `*` only exposes what anyone can already fetch |
| Parse docker-compose / Kubernetes | Infrastructure-as-code is its own later feature |

---

## 11. Questions (answered on your behalf for this run)

**Decided on the user's behalf (overnight run, 10 Dec):** each question took its recommendation.

0. **Is configuration the right Feature 9?** Recommendation: **yes** (last Phase 1 family; Feature 10 scores and
   gates all of them).
1. **Severity** (step 3). Recommendation: as in the table (credentialed CORS, served secrets and image secrets
   high; debug / error details / listings / root container medium; headers, `latest`, source maps low).
2. **Missing security headers on the Next.js controls.** Recommendation: **report, low + needs triage**, one
   finding per app; it is a real hardening gap that platforms only partly cover. Alternative: info only.
3. **Container runs as root on the FastAPI template.** Recommendation: **report (medium)**; it is real and the fix is
   one line (`USER app`). Alternative: low.
4. **A new check (`config`) rather than more route rules.** Recommendation: **yes**, like Feature 8's `auth`, so
   `--checks routes` keeps its meaning.


## 12. Build notes (10 Dec, overnight run)

**What was built** (all §11 recommendations, decided on the user's behalf):
- `shared/appmodel.py`: `ConfigIssue` (same shape as Feature 8's `AuthIssue`) and `AppModel.config_issues`;
  `build_app_model(..., config_texts=, all_paths=)`.
- `engine/config/files.py`: Dockerfiles (stages, `USER`, `latest` / untagged / ARG-pinned / digest bases, `COPY` of
  secret files, `ENV` / `ARG` secrets via Feature 2's `secretish_env_name` / `is_placeholder` / `mask`; test images
  skipped), `next.config.*` (rewrites to dot-paths, `productionBrowserSourceMaps`, CORS headers, whether
  `headers()` sets CSP / frame protection), `vercel.json` headers, and files in public folders (secrets, dumps,
  backups, source maps).
- `engine/config/js_config.py`: Express `cors()` options and manual CORS headers, helmet coverage per app (only apps
  that render pages / serve static files), `errorhandler()` without a development check, `serveIndex`, static folders
  rooted at the project, stack traces / `process.version(s)` / `process.env` in responses (directly, or through a
  helper whose result is sent, as OopsSec's `getSystemDiagnostics`); Next.js header middleware.
- `engine/config/py_config.py`: `CORSMiddleware` (`*` or catch-all regex, with / without credentials),
  `FastAPI(debug=True)`, `uvicorn.run(reload=True)`, `StaticFiles(directory=".")`, `traceback.format_exc()` in returns.
- `engine/checks/config.py`: the eight `config.*` rules; directory listings grouped per file, CORS per file.
- Runner: a new check **`config`** (`ALL_CHECKS = secrets, deps, routes, auth, config`); `runner.config_texts()`
  reads Dockerfiles / `.dockerignore` / `next.config.*` / `vercel.json`. CLI: "Configuration" section in the map.

**Changed from the plan:**
- Text-level recognisers (comments stripped, line numbers kept) instead of syntax-tree walks: these are option
  objects and header calls, and Feature 8 showed how expensive parsing every file is.
- FastAPI is not checked for security headers (API-first); said so in the fresh-app table.
- Juice Shop's challenge snippet files (`data/static/codefixes`) and test folders are not the app's configuration.
- A `DATABASE_URL` that is a plain file path / URL without a password is not a secret (OopsSec's
  `file:/app/data/dev.db`).

**Results**
- Answer keys (`pytest -m network`, 7 apps, all pass):
  - NodeGoat: security headers missing (helmet block commented out, A5); Dockerfile not root (correct).
  - Juice Shop: directory listings (/ftp, /encryptionkeys, /support/logs, /.well-known, /infrastructure: one finding
    + 4), `errorhandler()` with no environment check (errorHandlingChallenge), `cors()` any origin (low), helmet
    without CSP / HSTS (low); distroless base without a tag (low).
  - OopsSec: `/.git` and `/.mcp.json` rewrites (high x2), `process.version` in the export error (medium), final Docker
    stage runs as root (medium), no security headers (low).
  - FastAPI template: only `backend/Dockerfile` runs as root (medium, real). chatbot / taxonomy /
    subscription-payments: only the low, needs-triage headers finding (real, small).
- Fresh apps (`../verify-f9/`, answers written first): every row matched on the first run (13, 4, 6 findings; the
  express-config total line in EXPECTED.md said 14 by a counting slip; its 13 rows all matched).
- Tests: 38 new in `tests/test_config.py`. Full suite 1062 passed + 1 skipped; network 12; ruff, mypy --strict,
  lint-imports clean.
- Speed (extra for this pass): answer-key apps +0.0 to +0.04 s; WorldMonitor +2.4 s (the substring gates over 5,867
  files cost ~1.3 s; only 113 files pass them). WorldMonitor's map now takes 9.1 s of model time here: under the
  10 s limit, but close (Features 8 + 9 added ~6.5 s; see the morning report).

**Known misses (honest list)**
- Headers set by a CDN / proxy / `_headers` file / nginx config are not read (hence low + needs triage).
- CORS options built in a variable far from the `cors()` call are not judged (only literal options).
- Error details passed through more than one helper, or through a variable reused across files, are missed.
- docker-compose, Kubernetes and Terraform are out of scope (a later infrastructure feature).

**Fix after your check (10 Dec, morning):** on your terminal two `config.error_details` rows came out garbled
(`router.son({ ok...` over the SEV column). The test apps use Windows line endings; the evidence was a raw slice of
characters around the match and kept the `\r`, which moves the cursor back to the start of the line. Saved to a file
the `\r` is invisible, so the overnight run's checks missed it. Fixed twice over: `error_details` and `debug_mode`
evidence is now the whole matched source line, and the CLI turns control characters (`\r`, tabs, newlines, escape)
into spaces in every printed line of `scan` and `map`, for every check. Three regression tests in
`tests/test_config.py` (engine evidence on a CRLF file, `one_line`, and a CLI scan + map of a CRLF app).
