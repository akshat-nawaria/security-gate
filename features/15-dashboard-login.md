# Feature 15: Accounts, login and a dashboard with a live pipeline

Status: **built and live 10 Dec, 16:15.** User's decisions: demo open, the rest needs login; a 0.5 GB Railway volume;
reports owner-only. Build notes in §8.

## 1. What the user asked for

"Build a dashboard and it shows pipeline like what is currently going on and everything, like a proper application
only, login page and all too."

So the website should feel like an application, not a single tool page:
- sign up, log in, log out;
- a dashboard after logging in;
- a live view of the scan pipeline: what is running now, which step each scan is on, what is waiting;
- a history of your own scans.

## 2. Screens

| Screen | Who sees it | What it shows |
|---|---|---|
| **Landing** (`/`) | everyone | the calm home page as now, with "Log in" / "Sign up" in the top bar. The VulnCart demo buttons still work without an account (§4, decision 1). |
| **Sign up** (`/signup`) | signed out | email, password (10+ characters), confirm. |
| **Log in** (`/login`) | signed out | email, password. One message for every failure ("Email or password is wrong"). |
| **Dashboard** (`/dashboard`) | signed in | see §3. |
| **New scan** (`/new`) | signed in | the repository bar, zip upload and demo buttons, as on the landing page. |
| **Scans** (`/scans`) | signed in | all your scans, newest first, filter by verdict. |
| **Report** (`/scan/:id`) | the owner (or anyone, for a demo scan) | the report as now. |
| What it checks, How well it works | everyone | as now. |

Signed in, the layout becomes an application: a left sidebar (Dashboard, New scan, Scans, What it checks,
How well it works) and an account menu (your email, Log out). On a phone the sidebar folds into a top menu.

## 3. The dashboard

1. **Greeting and one button:** "Good afternoon" + **New scan**.
2. **Four numbers:** scans run, blocked, passed, and blocking issues in your latest scan of each project.
3. **Pipeline, live** (refreshes every 2 s while something runs):
   - each of your running or waiting scans as a row of the real steps: download → secrets → dependencies → map →
     routes → login & session → configuration → database → AI-app risks → verdict, each step shown as
     done / running / waiting, with seconds taken;
   - a waiting scan shows its place in the queue;
   - a small "scanner status" line for the whole site: *2 of 2 scanning, 1 waiting* (counts only: never another
     user's repository names).
   - Nothing running: "Nothing running. Start a scan."
4. **Recent scans:** the last 8: source, when, verdict tag, counts by severity, time taken, link to the report.
5. **Projects** (cut first if time runs short): each repository you scanned, its latest verdict and whether it got
   better or worse than the previous scan.

## 4. Decisions (my recommendation first)

1. **What needs an account?** Recommend: the landing page and the VulnCart demo stay open (a reviewer can try it
   in one click); scanning your own GitHub repository or zip, the dashboard and scan history need an account.
   Alternative: everything behind login.
2. **Where accounts are stored.** In SQLite next to the scans. Railway's disk is wiped on every redeploy, so
   accounts would disappear when I redeploy. Recommend: add a Railway **volume** (persistent disk) to the service:
   one command from this laptop, about $0.25 per GB per month taken from the trial credit. Alternative: no volume;
   accounts survive restarts but not redeploys (fine for a demo, create the account while recording).
3. **Report privacy.** Today anyone with a report link can read it. Recommend: a signed-in user's scans are
   visible only to that user (another user gets "not found", the same answer as a wrong id); demo scans stay
   readable by link.
4. **No email.** There is no mail service, so: no email verification and no "forgot password" (listed as a limit).

## 5. Security (the scanner checks all of this in other apps, so this app must pass its own checks)

- Passwords: `scrypt` (Python standard library), random salt per user, never logged, never returned.
- Sessions: a random 32-byte token in a cookie that is `HttpOnly`, `Secure` (on https), `SameSite=Lax`, 7 days;
  only a hash of the token is stored; a new token at every login; log out deletes it on the server.
- Cross-site requests: every POST must be JSON or the upload form with a custom header the browser sends only
  from this site; with `SameSite=Lax` cookies that blocks cross-site form posts.
- Login and sign-up rate limit: 10 tries per address per 10 minutes, plus a delay after failures.
- Same error for "no such email" and "wrong password"; emails are case-insensitive and trimmed.
- Every scan row gets an `owner` column; every read checks it (IDOR); tests prove user B can't read A's scan.
- At the end the scanner scans its own code: no login/session or IDOR findings allowed.

## 6. How it will be tested

- Unit tests: hashing, wrong password, unknown email, duplicate sign-up, short password, session expiry, log out,
  cookie flags, rate limit, owner checks on every scan endpoint (JSON, SARIF, AI explain), demo still open.
- Browser, desktop and phone: sign up → dashboard (empty state) → new scan → watch the pipeline move → report →
  back to dashboard (numbers updated) → log out → the dashboard redirects to log in.
- Docker image end-to-end, then deploy, then the live test (extended with sign up / log in / owner checks).
- Rollback copy before deploying; the current live version is `.known-good/v15-ui-1539`.

## 7. Time and cut order

About 1.5–2 hours, so it lands before the 18:15 freeze if started now. Cut order if short: Projects (§3.5),
then the Scans page filters. Never cut: security (§5) and tests (§6). The live site is only replaced when every
check passes; otherwise it stays on the current version.

## 8. Build notes (10 Dec, 16:00–16:15)

**Built:** everything in §2–§5, including Projects (not cut).
- Backend: `web/accounts.py` (scrypt, sessions, attempt limits), `web/jobs.py` (owner + counts columns, added to
  existing stores; `list_for`, `activity`), `web/app.py` (auth endpoints, `/api/dashboard`, `/api/my/scans`, owner
  check in every scan read, same-site header middleware, `need_user` FastAPI dependency).
- Frontend: Login / Sign up (`pages/Auth.jsx`, `next` only follows paths on this site), app layout with sidebar and
  phone menu, Dashboard (`pages/Dashboard.jsx`, live pipeline from `components/Pipeline.jsx`), Scans, New scan;
  the start card moved to `components/StartScan.jsx`.
- Railway: volume `security-gate-volume` at `/state` (0.5 GB). Railway mounts it owned by root, so the service runs
  with `RAILWAY_RUN_UID=0` and `start.sh` hands `/state` to the unprivileged user and drops root (`setpriv`) before
  the app starts. If `/state` is ever unwritable the app falls back to the old folder instead of failing to start.

**Tests:** `tests/test_accounts.py` (17): hashing/salt, same answer for wrong password and unknown email, bad input,
duplicates, attempt limit, sessions (hash only, expiry, log out, rotation at login), cookie flags incl. Secure over
https, header-less POSTs refused, signed-out demo works but repo/zip/dashboard don't, another user and a signed-out
visitor get 404 on every scan endpoint, dashboard numbers/projects/trend, accounts surviving a "redeploy" (new data
dir, same volume). Existing web tests now sign in like the real pages. Total 1,267 passed.

**Checked by hand:** browser at desktop and phone width (sign up incl. mismatched passwords, the login note, New
scan, dashboard with 3 scans and a waiting one "#1 in line", Scans page, phone menu, log out → dashboard sends you to
log in); Docker image started as root on a root-owned volume (app runs as uid 10001, writes the volume, account
survives a new container; unwritable volume → falls back and still starts); full end-to-end with a test account on
the local image; live site end-to-end (signed-out checks; I did not create accounts on the live site).
Live logs show `x-forwarded-proto='https'`, so the session cookie is Secure there.

**Found and fixed while testing:** the 10th pipeline step wrapped onto a second line; the start card was centred
inside the app layout; four stat cards stacked one per row on phones; the idle dashboard refreshed only every 15 s.

**Known limits:** no email verification or password reset (no mail service). The scanner's self-scan marks this
site's signed-in routes "needs triage: no login check" because it doesn't yet recognise a login dependency built on
a custom cookie-session store (tests prove those routes answer 401 when signed out). Everyone behind one public
address shares the 6 scans / 10 minutes and the 10 login attempts / 10 minutes.
