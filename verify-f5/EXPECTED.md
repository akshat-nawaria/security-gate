# Feature 5: fresh-app verification (expected answers, written BEFORE the first run)

Two small AI-style Next.js apps the scanner has never seen, written 9 Dec for this check. Each line is what a human
reading the code says. After the run, the "Result" section below records what the scanner said.

## App A: `next-supabase` (Next 15.1.0 from package.json range "15.1.0", Supabase)

| Route | Expected AUTH | Expected finding |
|---|---|---|
| page GET /dashboard | login (middleware only: redirects when no user on /dashboard) | `routes.middleware_bypass` (15.1.0 < 15.2.3) |
| GET /api/profile | login (getUser + 401) | none |
| GET /api/notes | unclear (Supabase table read, no check: relies on RLS) | RLS needs-triage finding |
| POST /api/notes | login (getUser + 401) | none |
| GET /api/admin/users | OPEN (service-role client lists every user) | `routes.no_auth`, high or critical |
| POST /api/stripe/webhook | OPEN, no signature check | `routes.webhook_unverified` |
| GET /api/health | public (health check) | none |
| action createNote | login (getUser + throw) | none |
| action deleteNote | unclear (Supabase delete with the user's client, RLS) | RLS needs-triage finding |
| action updateProfile | login, but via getSession() (unverified) | `routes.unverified_token` |
| page GET / | public (ordinary page) | none |

## App B: `next-clerk` (Next 16.0.3, Clerk, proxy.ts)

| Route | Expected AUTH | Expected finding |
|---|---|---|
| GET /api/projects | login (proxy.ts: createRouteMatcher + auth.protect()) | none (Next 16: no bypass) |
| POST /api/projects | login (proxy.ts) | none |
| DELETE /api/projects/{id} | login + ownership check (own auth() + ownerId !== userId) | none |
| GET /api/admin/stats | login only (auth() + userId check), admin path | `routes.admin_without_role` |
| POST /api/admin/ban | role (auth.protect({ role: "org:admin" })) | none |
| GET /api/public/pricing | none; ordinary open read | at most a needs-triage note |
| POST /api/webhooks/clerk | signed (svix `wh.verify`) | none |
| action renameProject | login (auth() + throw) | none |
| action deleteAllProjects | OPEN (no check, writes) | `routes.no_auth`, high, blocking |
| page GET /dashboard | login (proxy.ts) | none |

## Result (scanner run after the expectations above were written)

**First run: App B (Clerk) 10/10 correct. App A (Supabase) wrong on 6 of 11 routes.** The Supabase template's
middleware is `return await updateSession(request)`, and the redirect *with its path condition*
(`!user && pathname.startsWith("/dashboard")`) lives inside that helper. The scanner treated the helper's redirect as
an unconditional refusal, so the middleware looked like it protected every path: `/api/admin/users`, the unsigned
webhook and `/api/health` showed "login" and the real findings disappeared (a false PASS). The answer keys missed it
because the subscription-payments template's helper never redirects.

**Fix:** a middleware whose whole body is `return [await] helper(request)` is now read as the helper itself, so the
path conditions are kept (`nextmiddleware.py`, `MiddlewareReader._delegate`; regression test
`test_middleware_delegating_to_helper_keeps_path_conditions`).

**Second run: 21/21 routes correct, every expected finding present:**
- App A: `middleware_bypass` (critical) on GET /dashboard only; `unverified_token` on updateProfile;
  `webhook_unverified` on /api/stripe/webhook; `no_auth` **critical** on /api/admin/users (service-role + admin);
  one RLS needs-triage finding listing GET /api/notes and deleteNote.
- App B: `no_auth` high, blocking, on deleteAllProjects; `admin_without_role` (needs triage) on /api/admin/stats;
  DELETE /api/projects/{id} recorded with an ownership check; the svix webhook shows "signed"; no bypass on Next 16.
