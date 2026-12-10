# Security Gate (working name)

**A pre-deploy security gate for apps built with AI app builders.** Point it at the code; it builds a map of every
route, finds the security mistakes AI builders typically make, scores each finding with CVSS 3.1, and says whether
the deploy should be **blocked**.

**Live:** https://security-gate-production.up.railway.app
(paste a public GitHub repo, upload a zip, or click "Scan VulnCart v1 (buggy)" for the demo app)

Built for the Emergent assignment against **SIH26163** (NTRO: security assessment of an application).

---

## What it checks

| Check | What it finds | How |
|---|---|---|
| **Secrets** | 53 provider key formats (Stripe, Razorpay, OpenAI, Anthropic, AWS, Supabase ...) plus a careful generic rule; keys shipped to the browser (`NEXT_PUBLIC_`, `VITE_`, bundles); committed `.env` / key files | values are masked before they are stored or shown |
| **Dependencies** | known-vulnerable npm / PyPI packages (OSV.dev); package names that don't exist (an AI made them up, anyone could register them), typo-squats, brand-new packages | registry + OSV lookups, cached |
| **Routes** | every FastAPI / Express / Next.js route with the check that actually protects it; routes with no login check, admin routes without a role check, tokens decoded but never verified, unsigned webhooks, Next.js middleware that can be skipped (CVE-2025-29927) | the code map: judged from what the code does (refuses with 401/403/redirect), not from names |
| **Other users' data (IDOR)** | a record loaded by an id from the request with nothing tying it to the caller; lists of every user's rows; the client setting its own role or owner | which tables belong to users (Prisma, Drizzle, SQLModel, SQLAlchemy, Mongoose, Sequelize, SQL) + where each lookup's id comes from |
| **Injection** | request data reaching SQL, NoSQL, the shell, `eval`, file paths, outbound requests (SSRF), redirects, XML entities | values followed through variables, string building and the app's own helpers; protections judged per sink |
| **Login & session** | fast or missing password hashing, plain-text passwords, forgeable JWTs, cookie flags, session fixation, passwords in logs, guessable tokens, CSRF, login rate limits | |
| **Configuration** | CORS open with credentials, security headers, debug mode, error details, Dockerfiles running as root or holding secrets, private files served publicly, source maps | |
| **Database rules** | Supabase tables without row-level security, policies `using (true)`, Firebase / Firestore / Storage rules open to everyone (including the console's "test mode"); links each to where the browser gets the public key | migrations read in order, never connects to a database |
| **AI-app risks** | model output run as code / SQL / shell or shown as raw HTML, secrets in system prompts, request values in the system prompt, agents loading tools from a visitor-chosen MCP server, tool limits only written in the prompt, LLM SDKs in the browser, AI endpoints anyone can call without a limit, hidden instructions in AI rules files (OWASP Top 10 for LLM apps) | one function at a time, plus the app's own LLM helpers |
| **AI explanations (optional)** | "Explain with AI" on any finding: a plain explanation for the app's owner, fix steps and an example change, from Claude. Never part of the verdict; off unless the site has an `ANTHROPIC_API_KEY` | only the finding's own (masked) fields are sent, never the code; answers cached; 10 per address per 10 min, 100 per day |
| **Scores & policy** | a CVSS 3.1 vector and score for every finding; a `.security-gate.yml` in the repo can set its own fail-on level, turn rules off, re-rate them, ignore paths, and accept risks with a reason and an expiry date | |

**Verdict:** BLOCK when a finding at or above the fail-on level (default `high`) doesn't need a person to confirm
it; INCOMPLETE (never PASS) when a check couldn't finish; otherwise PASS. Exit codes 1 / 2 / 0 for CI.

## Using it

**Website:** the live link above. A scan shows each step live, then the verdict, findings by severity with
CVSS, evidence, the fix and (for IDOR, injection and database findings) how to prove it on your own test copy, a route map, and JSON / SARIF
downloads (SARIF is what GitHub code scanning reads). **How well it works** (`/evals`) shows the measured accuracy
(below).

**Accounts and dashboard:** the VulnCart demo works without an account. Scanning your own GitHub repo or zip needs a
free account (sign up with email and password). Signed in, you get a dashboard: your numbers (scans, blocked,
passed, open blocking issues), a **live pipeline** of running and waiting scans step by step, recent scans, and
projects with whether each got better or worse since the last scan. A signed-in user's reports are visible only to
them; anonymous demo reports are shared by link. Passwords are hashed with scrypt; sessions are HttpOnly, Secure,
SameSite=Lax cookies; accounts live on a persistent Railway volume.

**Command line** (Python 3.14, from `scanner/`):

```
scanner scan OWASP/NodeGoat                 # a public GitHub repo (pinned to a commit), a .zip, or a folder
scanner scan ../vulncart/v1 --checks routes,database --verbose
scanner scan . --sarif > results.sarif       # for GitHub code scanning
scanner map koadt/oss-oopssec-store          # the route map: who can call what, and whose records it reaches
```

## The demo app: VulnCart

`vulncart/` is a small shop (FastAPI + React/Vite + Supabase chat history) written the way a fast AI builder
writes code. **v1** has 18 planted bugs that block; **v2** is the same app with every fix and **PASSes**. Answer key:
[vulncart/EXPECTED.md](vulncart/EXPECTED.md), including what isn't caught yet.

## How it was verified

- **Measured on the site:** the "How well it works" page (`/evals`) shows numbers produced by
  `scanner/scripts/make_evals.py`, never typed by hand: **239 of 240** hand-labelled routes in the 7 real apps get
  the right protection (the one miss is listed), the 6 Feature 12/13 fresh apps give exactly the expected findings,
  and VulnCart v1 BLOCKs with 18 / v2 PASSes.
- **1,267 automated tests** (`pytest`, plus `pytest -m network` for registry/GitHub), `mypy --strict`, `ruff`, and
  five import contracts (the engine never touches the network, the CLI or the website).
- **Answer keys from 7 real apps**, labelled by hand from their source: OWASP Juice Shop, OWASP NodeGoat, OopsSec
  Store, Vercel's chatbot / taxonomy / Supabase subscription starter, and the official FastAPI template. Route
  protection labels: **152/153 (99.3%)** on the Next.js apps; every documented IDOR and injection the scanner
  covers is found (including OopsSec's and Juice Shop's documented AI bugs) apart from the misses each design doc lists in advance (e.g. Juice Shop's sandboxed B2B order),
  and the four "safe" apps stay silent.
- **Fresh test apps for every feature** (`verify-f5` ... `verify-f13`), with the expected results written in
  `EXPECTED.md` **before** the first run; every miss and every fix is recorded in that feature's build notes
  (`features/NN-*.md`, section "Build notes").
- **The live site** is tested end to end after every deploy: pages, security headers, refused inputs, both demo
  apps, SARIF, and a real GitHub scan.

## SIH26163 mapping

| SIH26163 area | Covered by |
|---|---|
| Authentication & session management | Routes (no login check, unverified tokens, skippable middleware), Login & session (hashing, JWT, cookies, fixation, rate limits, CSRF) |
| Access control | Routes (admin without role), IDOR (per-record ownership), Database rules (RLS, Firebase rules) |
| Input validation | Injection (SQL, NoSQL, command, code, path, SSRF, redirect, XXE); AI-app risks (model output run or rendered, prompt injection) |
| API security | Route map of every endpoint, open routes, CORS, webhooks without signatures, rate limits |
| Client-side controls | Secrets shipped to the browser, client-side redirects, security headers, published source maps |
| Transport | Cookie `secure` flag, security headers (HSTS / CSP / frame options); TLS itself is a live check, not covered |
| Data storage | Secrets in code and committed `.env` files, password storage, database access rules, secrets baked into images |

| Required per finding | Field |
|---|---|
| Title, description | `title`, `explanation` |
| Affected component | `location` (file:line) + the route / table it is about |
| CVSS | `cvss_vector` + `cvss_score` (computed from the vector, CVSS 3.1) |
| Reproduction steps / proof in a safe environment | `details.proof_plan` on IDOR, injection and database findings: what to send, on your own test copy; no live probing (see limits) |
| Business impact | `explanation` says what an attacker gets; severity + CVSS |
| Remediation | `fix` with the exact code / SQL / rule to write |

**Authorized systems only:** it reads code and never sends a request to the scanned app. The website accepts only
public GitHub repositories, uploaded zips and the built-in demo, never a path on the server.

## Known limits (said openly)

- **Accounts:** no email verification and no password reset yet (no mail service).
- **Static only:** nothing is executed or probed, so there's no live proof, and TLS / runtime headers set by a CDN
  aren't seen.
- **Frameworks:** FastAPI, Express and Next.js routes are mapped; other back ends get secrets, dependency,
  configuration and database checks only.
- **One commit, not history:** a key committed and later deleted isn't found.
- **AI explanations** are built but **off on the live site** until an `ANTHROPIC_API_KEY` is added in Railway's
  Variables tab; a real AI answer has not been tested yet (only a fake client and a rejected fake key).
  **Not built:** verified AI fixes (re-scanning an AI-patched copy), GitHub App / PR comments, scheduled rescans,
  licence checks.
- **Hosting:** Railway trial; reports live on the server's disk, so a redeploy forgets old report links.
- Every feature's design doc lists its own misses, e.g. routers registered in a loop make the routes check say
  INCOMPLETE rather than guess.

## Layout

| Path | What |
|---|---|
| `scanner/src/scanner/engine/` | the pure analysis engine (no network, no disk) |
| `scanner/src/scanner/ingest/`, `runner/`, `cli/`, `web/` | getting code, running checks, the command line, the website API |
| `scanner/web-ui/` | the React website (built into `web/static/`); `public/evals.json` is written by `scanner/scripts/make_evals.py` |
| `features/` | one design doc per feature, each with build notes |
| `vulncart/`, `verify-f*/` | the demo app and the fresh test apps with their expected results |
| `Dockerfile`, `render.yaml` | the image (deployed on Railway); a Render blueprint for later |
