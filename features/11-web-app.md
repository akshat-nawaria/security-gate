# Feature 11: The website (scan from the browser, live progress, the report)

*Status: **DESIGN, 10 Dec 2026, 10:05**. Covered by PLAN-TODAY.md (piece A), which you approved as today's working
method ("you can take time till 7 p.m ... test and verify everything"). Build notes go in §9.*
*Numbering: the database rules move to Feature 12 and the AI layer to Feature 13. PLAN-TODAY.md's letters stay the
same.*

---

## 1. What it does (plain words)

Today the scanner is a command you type. This feature puts a website around it, so anyone can use it from a
browser:

1. **Choose what to scan.** Paste a public GitHub repo (`owner/repo` or a URL, with an optional branch), upload a
   `.zip`, or click **"Scan the demo app"** (VulnCart v1 or v2, shipped inside the product).
2. **Watch it run.** A live timeline shows each step: download → files labelled → code map → secrets →
   dependencies → routes → login and session → configuration → verdict.
3. **Read the report.** It shows:
   - the PASS / BLOCK verdict and why;
   - totals by severity;
   - the policy line;
   - every finding, with filters by check, severity and "blocking only";
   - for each finding: what's wrong, CVSS (score and vector), where it is, masked evidence, the explanation, the
     fix, the proof plan, and CWE / OWASP;
   - the route map: every route with AUTH / ACCESS / INPUT.
4. **Download** the report as JSON or **SARIF** (the format GitHub's code-scanning tab reads).

The CLI keeps working exactly as before, plus a new `scanner scan --sarif` option.

## 2. Scope

**In:**
- a FastAPI API and React UI served by one process;
- a SQLite job store;
- a background thread pool;
- the GitHub, zip and demo sources;
- progress steps;
- the report view, the route map, and JSON / SARIF downloads;
- abuse limits;
- security headers on our own site.

**Out (said openly):**
- accounts and logins;
- private repos (needs the GitHub App);
- live probing;
- PR comments;
- crash-safe resumable jobs. A restart marks running scans as "interrupted", so a scan is never silently lost.

## 3. Verified facts (checked today)

1. **`run_scan(snap, options)` already gives everything the report needs.** It returns verdict, findings with CVSS,
   policy and the App Model. A web layer needs no engine change, only an optional progress callback.
2. **`ingest()` already enforces download, unpack, file-count and time limits** (Feature 1, `shared.models.Limits`).
   The web layer passes a stricter `Limits` (100 MB download, 300 MB unpacked, 90 s).
3. **Local folders must never be accepted from the web.** `ingest()` accepts a folder path. If the API passed user
   text straight in, anyone could scan our server's own disk. So the API only accepts GitHub specs (checked by
   `github.parse_repo` first), uploaded zip bytes, or the two fixed demo names.
4. **The tooling is ready:** Node 20 / npm 10 and Docker 29 are installed.

## 4. API

| Method | Path | What |
|---|---|---|
| POST | `/api/scans` | JSON `{"repo": "owner/name", "ref": null}` or `{"demo": "vulncart-v1"}` → `202 {"id"}` |
| POST | `/api/scans/upload` | multipart `.zip` (≤ 50 MB) → `202 {"id"}` |
| GET | `/api/scans/{id}` | status, steps, error, and the full report when done |
| GET | `/api/scans/{id}/report.json`, `/report.sarif` | downloads |
| GET | `/api/demos` | the demo apps on offer |
| GET | `/api/info` | product name, version, limits, whether AI is on |
| GET | `/healthz` | health check |

- **Jobs:** SQLite (`$DATA_DIR/scans.db`, stdlib `sqlite3`), and a thread pool of 2.
- **Ids:** random UUIDs. A report is readable by anyone who has its link, and the UI says so.
- **Progress:** the UI polls every second. This is simpler and more reliable than streaming through a sleeping free
  host.
- **Limits:**
  - 2 running at once and 8 waiting; over that, `429`;
  - 6 scans per 10 minutes per IP;
  - GitHub repos up to 100 MB;
  - zips up to 50 MB.
- **Response headers:** CSP, `X-Content-Type-Options`, `Referrer-Policy` and `X-Frame-Options`, the same checks
  Feature 9 runs on other apps.

## 5. UI (React + Vite, plain CSS, JavaScript as in TECH_SPEC)

Pages:
- **Home:** the three ways to scan, plus what it checks.
- **Scan (`/scan/:id`):** the timeline while running, then the report.
- **About:** checks, limits and the authorization rules.

The look is simple and readable, with dark and light themes. Red / amber / grey are used for severity, with text
labels so colour isn't the only signal. Every number shown comes straight from the report JSON; the UI computes
nothing security-related.

## 6. Where the code goes

| Path | What |
|---|---|
| `scanner/src/scanner/web/app.py` | FastAPI app, routes, static UI, headers |
| `scanner/src/scanner/web/jobs.py` | job store (SQLite) + worker pool + rate limits |
| `scanner/src/scanner/report/sarif.py` | report → SARIF 2.1.0 (pure) |
| `scanner/src/scanner/runner/scan.py` | `ScanOptions.progress` callback (optional) |
| `scanner/web-ui/` | the React app; `npm run build` → `src/scanner/web/static/` |
| `tests/test_web.py`, `tests/test_sarif.py` | API tests through FastAPI's test client, and SARIF structure tests |

The import contracts gain two rules: the engine may not import `scanner.web`, and `scanner.report` stays pure.

## 7. Security checklist for our own site

| Threat | Defence |
|---|---|
| Scanning our own disk | Folder paths are never accepted (fact 3), tested |
| Huge repos / zip bombs | Feature 1 limits, made stricter here; tested with an oversized zip |
| Flooding | Per-IP rate limit, queue cap |
| Secrets in reports | The engine masks evidence (Feature 2); the UI shows only report fields |
| XSS from repo content shown in the UI | React escapes text; no `dangerouslySetInnerHTML`; CSP without inline scripts |
| Running scanned code | Never: the engine only reads files |

## 8. How it gets tested (before it counts as done)

- **API tests:**
  - each source kind, including rejecting a local folder path and `../`;
  - upload limits and the rate limit;
  - a full scan of a small fixture app through the API, with the result matching `run_scan` for the same input;
  - SARIF validates against its required structure.
- **Real run:** start the server and run real HTTP requests against it (`curl`): scan OopsSec, a zip and the demo
  app.
- **UI:** `npm run build` clean, then open it in the browser pane and click through home → scan → report → finding
  → map → download, at desktop and phone width, light and dark.
- **Gates:** all five gates green.

## 9. Build notes (10 Dec 2026)

**Built:** `scanner/src/scanner/web/` (`app.py`, `jobs.py`), `scanner/src/scanner/report/sarif.py`, a `progress` hook in
`run_scan`, `scanner scan --sarif`, the React UI in `scanner/web-ui/` (built into `web/static/`), `Dockerfile`,
`.dockerignore`, `render.yaml`, `.gitignore`. Tests: `test_web.py` (25), `test_sarif.py` (3), `test_vulncart.py` (4).

**Checked for real, not only in tests:**
- Real HTTP against uvicorn: OopsSec and NodeGoat scanned from GitHub, zip upload, JSON + SARIF downloads,
  a local folder path refused (400), a repo that doesn't exist (clear error, the download step marked failed).
- The UI in the browser pane: live timeline, verdict, totals, filters, expanded finding, route map (116 routes, 20
  OPEN, same as the CLI), bad input message, unknown scan page, phone width (no sideways scroll), light and dark,
  no console errors.
- The Docker image at Render-free limits (0.1 CPU, 512 MB): starts in ~75 s, VulnCart v1 in 23 s with the same 15
  blocking findings as the CLI, OopsSec from GitHub in 149 s with the same totals as the laptop, peak 122 MB,
  runs as uid 10001.

**Bugs found and fixed while checking:**
1. `git` missing from the slim image: GitHub scans failed ("git is not installed"); `git ls-remote` finds the commit.
   Added to the image. Only the real container run showed it.
2. Scanning our own repo flagged CVSS vector strings (`"secret": "AV:N/AC:L/..."` in `cvss/vectors.py`) as a generic
   secret. The generic rule now skips CVSS vectors; two regression cases.
3. VulnCart v2's correct owner check on a `customer_id` column was flagged as IDOR (see `vulncart/EXPECTED.md`).

**Changed from the design:** none of substance. Polling every second (no SSE), SQLite job store, 2 workers, as planned.

**Known limits:** scans and reports live on the container's disk, so a redeploy or restart on Render's free plan
forgets old report links (a restart marks running scans "interrupted"). Reports are readable by anyone with the link.


**Deployed (10 Dec, 10:35):** Railway, uploaded from the laptop with `railway up` (the user chose not to push to GitHub). Live: https://security-gate-production.up.railway.app. The same end-to-end test that passed locally passed live: pages, security headers, refusals, VulnCart v1 BLOCK (15) and v2 PASS, SARIF, and OWASP/NodeGoat from GitHub in 9 s. `render.yaml` is kept for a later Render deploy from a Git repo.


## Edge-case sweep (10 Dec, 11:50-12:15)

Black-box run of 34 hostile inputs against the production Docker image (512 MB, 1 CPU): path traversal, absolute
paths and symlinks in zips (nothing written outside the scan folder, symlink never read), a 300 MB zip bomb and 20k
files (stopped at the limits), empty / binary-only / truncated / non-zip uploads, odd and hostile repo strings (cloud
metadata URL, file://, shell characters, 5,000 characters), a missing branch, malformed JSON, and 6 scans at once.
The server stayed healthy throughout (192 MB peak). Two bugs found and fixed:
1. **An empty zip (or only images / docs) said PASS.** Now a check `input` makes it INCOMPLETE: a gate never passes
   what it couldn't read.
2. **Live only: the per-address limit could be dodged.** Railway's X-Forwarded-For ends with Railway's own edge
   server, so "last hop" gave a different address per edge node. Now `CLIENT_IP_HEADER=x-real-ip` (Railway sets it
   itself, overwriting what the client sends; checked in the live logs) plus a site-wide cap of 60 scans per 10
   minutes. Verified live: the 7th scan in 10 minutes gets 429 whatever headers the client sends.
Note: everyone behind one public address (a college network) shares the 6 scans per 10 minutes.
