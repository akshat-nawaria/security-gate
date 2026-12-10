# scanner (product name TBD)

Security gate for AI-built apps. Built so far:
- **Feature 1: code ingestion** (`../features/01-code-ingestion.md`): GitHub repo / zip / folder → labelled Snapshot
- **Feature 2: secrets** (`../features/02-secrets.md`): 53 provider rules + a careful generic rule, browser
  exposure, committed `.env`/key files, masked everywhere
- **Feature 3: dependencies** (`../features/03-dependencies.md`): known-vulnerable packages (OSV.dev) and
  made-up / typo-squat / suspicious packages (npm, PyPI)
- **Feature 4: the code map** (`../features/04-code-map.md`): every FastAPI / Express route with the login / role
  checks that protect it (judged from what the code does, not names), plus four route rules: no login check,
  admin page without a role check, tokens read without verifying, webhooks without a signature check
- **Feature 5: Next.js in the code map** (`../features/05-nextjs.md`): App Router route handlers, `pages/api`,
  Server Actions (public POST endpoints) and pages, middleware / `proxy.ts` coverage (matchers translated safely,
  never run), Auth.js / NextAuth / Clerk / Supabase / custom JWT evidence, plus one new rule: routes protected only
  by middleware on a Next.js version where it can be skipped (CVE-2025-29927)
- **Feature 6: who can reach whose records (IDOR)** (`../features/06-idor.md`): which tables belong to users
  (Prisma, Drizzle, SQLModel / SQLAlchemy, Mongoose, Sequelize, SQL migrations), every database lookup a route
  makes and where its id comes from (URL, query, body, Server Action argument), and whether the record is tied to
  the caller (owner in the query, or a comparison that refuses). Three rules: `access.idor`, `access.idor_list`,
  `access.owner_from_request`; the map gets an ACCESS column (own-only / admin-all / public / RLS / ? / ANY USER)
- **Feature 7: request values reaching dangerous calls (injection)** (`../features/07-injection.md`): URL, query,
  body, header, cookie, upload and Server Action values followed through variables, string building and the app's
  own helpers into SQL text, Mongo filters / `$where`, shell commands, `eval`, file paths, outbound URLs, redirects
  and XML parsers with entities on; protections are judged per sink kind (typed parameters, strict zod types,
  allowlists that refuse, `basename`, parameterised queries ...). Eight rules `injection.sql|nosql|command|code|path|
  ssrf|redirect|xxe`, a narrow client-side redirect check, and an INPUT column in the map
- **Feature 8: login and session** (`../features/08-login-session.md`): how the app hashes and stores passwords,
  signs and verifies JWTs (keys in the code, `env || "secret"` fallbacks, the token choosing its own algorithm), sets
  session cookies (httpOnly / secure / sameSite), renews sessions at login, logs passwords, makes tokens and codes
  (Math.random, home-made generators, hashes of the time), rate-limits login, and protects Express cookie sessions
  against CSRF. Eleven `auth.*` rules in their own check (`--checks auth`); the map gets a "Login & session" section
- **Feature 9: configuration** (`../features/09-config.md`): CORS (any origin, with or without credentials),
  security headers (helmet / next.config `headers()` / middleware), debug mode and stack traces in responses,
  Dockerfiles (root user, `latest` images, secrets baked in), files served on purpose that should be private
  (`/.git`, `/.mcp.json`, the project folder, backups / keys in `public/`), directory listings and source maps.
  Eight `config.*` rules in their own check (`--checks config`); the map gets a "Configuration" section
- **Feature 10: CVSS + policy file** (`../features/10-cvss-policy.md`): every finding gets a CVSS 3.1 vector
  (per rule, with the attacker's privileges taken from the route: open / login / admin-only) and a base score
  computed from it. A `.security-gate.yml` in the scanned repo sets `fail_on`, `fail_on_cvss`, per-rule severity /
  off, ignored paths and accepted risks (reason + expiry; expired = blocks again); unknown keys are an error
- **Feature 11: the website** (`../features/11-web-app.md`): `scanner.web` (FastAPI API + the React UI in
  `web-ui/`): GitHub repo / zip upload / built-in demo, live steps, verdict, findings, route map, JSON / SARIF;
  never accepts a server path. Deployed on Railway (see `../README.md`)
- **Feature 12: database access rules** (`../features/12-database-rules.md`): Supabase migrations read in order
  (tables in `public` without row-level security, policies whose condition is always true) and Firebase /
  Firestore / Storage rules open to everyone, each linked to where the browser gets the public key.
  Rules `db.rls_disabled`, `db.policy_open`, `db.firebase_open`; own check `--checks database`

Commands (Git Bash, inside `scanner/` where the venv is active; otherwise prefix with `py -m uv run`):

```bash
export HTTPS_PROXY=http://<proxy-host>:<port> HTTP_PROXY=http://<proxy-host>:<port> NO_PROXY=localhost,127.0.0.1,::1
scanner inventory OWASP/NodeGoat                 # what's in the code
scanner scan OWASP/NodeGoat                      # all checks (secrets, deps, routes, auth, config, database)
scanner map OWASP/NodeGoat                       # every route and what protects it
scanner map kOaDT/oss-oopssec-store              # a Next.js app: KIND column (endpoint / action / page)
scanner map path/to/folder --json                # the App Model (routes, guards, lookups, flows) as JSON
scanner scan OWASP/NodeGoat --checks routes      # only the route rules
scanner scan OWASP/NodeGoat --checks auth        # only login / session (passwords, JWTs, cookies)
scanner scan juice-shop/juice-shop --checks config  # only configuration (CORS, headers, debug, Docker)
scanner scan path/to/app.zip --checks secrets    # a zip export, one check
scanner scan path/to/folder --json               # full report as JSON (always UTF-8)
scanner scan . --offline                         # no network: secrets + parse lockfiles + typo check
scanner scan OWASP/NodeGoat --fail-on critical -v
scanner scan path/to/repo --policy ci/gate.yml     # a policy file other than <repo>/.security-gate.yml
scanner scan path/to/repo --no-policy             # ignore the repo's policy file
python scripts/make_demo_app.py ~/demo-app       # a leaky demo app (folder + zip) to try it on
pytest                                           # offline tests
pytest -m network                                # tests that talk to GitHub, OSV, npm and PyPI
ruff check src tests scripts && mypy && lint-imports
```

Policy file (`.security-gate.yml` at the repo root; `--fail-on` on the command line wins over its `fail_on`):

```yaml
version: 1
fail_on: high                 # critical | high | medium | low | never
fail_on_cvss: 9.0             # optional
rules:
  config.security_headers: { disabled: true }
  injection.redirect: { severity: high }
ignore_paths: ["scripts/**"]
accept:
  - rule: config.dockerfile
    path: Dockerfile
    reason: "Runs in a gVisor sandbox, SEC-142"
    expires: 2027-03-31
```

`scan` exit codes: **0** PASS · **1** BLOCK (a finding at or above `--fail-on`, default `high`, that doesn't need
triage) · **2** error (including a policy file that can't be used), or a requested check couldn't finish (e.g. OSV unreachable). Fail closed: no PASS without
a complete check.

Never shown anywhere: raw secret values. Evidence is masked (`sk_live_...9fQx (32 chars)`), and secrets are
identified by an HMAC keyed with `<cache>/fingerprint.key` (or `SCANNER_FINGERPRINT_KEY`, hex, to share between
machines).

Layout:
- `src/scanner/shared`: data shapes (Snapshot, FileEntry, Finding, ScanReport, Dependency ...), masking
- `src/scanner/engine`: **pure** rules (no network, no processes, no I/O layer; enforced by import-linter)
  - `inventory/` (Feature 1) · `secrets/` (Feature 2) · `deps/` (Feature 3: parsers, versions, CVSS, OSV matching,
    suspicious packages) · `policy.py` (what blocks)
  - `appmodel/` (Feature 4): `python_index` (ast) and `js_index` (tree-sitter) symbol tables, the `fastapi` and
    `express` adapters, `pyguards` / `jsguards` (evidence-based guard classification), `public` (open on purpose?),
    `paths`, `build` · `checks/routes.py` (the route rules)
  - Next.js (Feature 5): `nextjs` (folders -> routes, wrappers, Server Actions, pages), `nextmiddleware` (matcher
    translation, path tests, coverage), `nextguards` (gates, identity, Supabase), `tsconfig` (`@/` aliases)
  - `access/` (Feature 6): `schema` (owned tables), `js_access` / `py_access` (lookups, id sources, helpers,
    ownership evidence), `finalize` (owned tables + final verdicts) · `checks/access.py` (the IDOR rules)
  - `taint/` (shared by Features 6-7): where request values come from (`js_taint`, `py_taint`)
  - `injection/` (Feature 7): `sinks` (tables, as data), `js_flows` / `py_flows` (value following, protections,
    sinks), `client` (client-side redirects) · `checks/injection.py` (the eight rules)
  - `session/` (Feature 8): `words` (password / token / cookie names), `js_auth` / `py_auth` (one pass per source
    file) · `checks/session.py` (the `auth.*` rules)
  - `cvss/` (Feature 10): `vectors` (one per rule, as data), `score` · `policyfile` (the `.security-gate.yml` schema) · `policy` (the decision order)
  - `config/` (Feature 9): `files` (Dockerfiles, next.config, vercel.json, public folders), `js_config` /
    `py_config` (server code) · `checks/config.py` · `checks/routes.check_app` = route + auth + config rules
- `src/scanner/ingest`: GitHub lookup + streamed download, safe unpacking, snapshot cache
- `src/scanner/intel`: the only code that calls outside services (OSV.dev, npm, PyPI); retries, proxy, cache
- `src/scanner/runner`: reads snapshot files and runs the checks (in parallel processes for big repos)
- `src/scanner/cli`: `inventory`, `map` and `scan`

Python **3.14** is required (`.python-version`): FastAPI apps already use 3.14-only syntax, and the scanner parses
code with the running Python's own parser. Answer keys for real repos live in `tests/data/answer_keys/` (run with
`pytest -m network`): NodeGoat, the FastAPI template, Juice Shop, and four Next.js apps (`nextjs_*.json`).

Bundled data: `engine/deps/data/popular-npm.txt` (top 5,000 from npm-high-impact, MIT, attributed in the file) and
`popular-pypi.txt` (hand-curated).
