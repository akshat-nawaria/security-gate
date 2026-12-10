# Feature 9: fresh-app verification (expected answers, written BEFORE the first run)

Three small apps the scanner has never seen, written 10 Dec (overnight run): Express, Next.js and FastAPI, each with
a Dockerfile. `make_apps.py` writes them. The "Result" section at the bottom records what the scanner said.

Severities (§11 Q1): credentialed CORS, files served on purpose, secrets in images high; debug, error details,
listings, root containers medium; headers (needs triage), `latest`, source maps, CORS without credentials low.

## App A: `express-config`

| Where | Expected |
|---|---|
| server.js `cors({ origin: true, credentials: true })` | `config.cors` high |
| server.js (renders views, no helmet) | `config.security_headers` low, needs triage |
| server.js `app.use(errorhandler())`, no environment check | `config.debug_mode` medium |
| server.js `app.use('/backups', serveIndex('backups'))` | `config.directory_listing` medium |
| server.js `app.use(express.static(__dirname))` | `config.exposed_files` high |
| server.js error middleware `res.status(500).json({ message, stack: err.stack })` | `config.error_details` medium |
| routes/health.js `res.json({ ok: true, node: process.version })` | `config.error_details` medium |
| routes/health.js `/ready`: logs `err.stack`, sends a generic message | none |
| Dockerfile `FROM node:latest` | `config.dockerfile` low (latest) |
| Dockerfile no `USER` | `config.dockerfile` medium (root) |
| Dockerfile `COPY .env .env` | `config.dockerfile` high (secret) |
| Dockerfile `ENV JWT_SECRET=...` | `config.dockerfile` high (secret), masked |
| public/app.js.map | `config.source_maps` low |
| public/db-backup.sql | `config.exposed_files` high |

Expected `config` findings: 14. `scanner scan --checks config` exit code 1.

## App B: `next-config` (Next.js 15)

| Where | Expected |
|---|---|
| next.config.mjs rewrite `/.env` -> `/api/env-dump` | `config.exposed_files` high |
| next.config.mjs `productionBrowserSourceMaps: true` | `config.debug_mode` low |
| no `headers()`, no header middleware | `config.security_headers` low, needs triage |
| app/api/debug/route.ts `Response.json({ versions: process.versions, env: process.env })` | `config.error_details` medium (one finding for the line) |
| app/api/ok/route.ts: logs `e.stack`, sends a generic error | none |
| Dockerfile: builder stage, final `FROM node:22-alpine` with `USER nextjs` | none |

Expected `config` findings: 4. Exit code 1.

## App C: `fastapi-config`

| Where | Expected |
|---|---|
| app/main.py `FastAPI(debug=True)` | `config.debug_mode` medium |
| app/main.py `CORSMiddleware(allow_origins=["*"], allow_credentials=True)` | `config.cors` high |
| app/main.py `app.mount("/", StaticFiles(directory="."))` | `config.exposed_files` high |
| app/main.py `uvicorn.run("app.main:app", reload=True)` | `config.debug_mode` medium (second line) |
| app/routes.py `return {"detail": traceback.format_exc()}` | `config.error_details` medium |
| Dockerfile `USER app` (not root), `ARG PIP_INDEX_TOKEN=<literal>` | `config.dockerfile` high (secret) |
| (FastAPI: security headers not checked, API-first) | none |

Expected `config` findings: 6. Exit code 1.

## Result (10 Dec, overnight, first run)

| App | Rows matching | Findings: scanner (expected) | Exit code |
|---|---|---|---|
| express-config | 14 / 14 rows (13 findings + the `/ready` "none" row) | 13 (the total line above says 14: my counting slip when writing the table; the table itself has 13 finding rows, and every one matched) | 1 |
| next-config | 6 / 6 | 4 (4) | 1 |
| fastapi-config | 7 / 7 | 6 (6) | 1 |

No scanner change was needed for these apps. The secrets in the Dockerfiles appear masked (`...7WcY (20 chars)`).
