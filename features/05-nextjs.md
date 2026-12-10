# Feature 5 — Next.js in the code map

*Status: **BUILT 9 Dec 2026** (approved "Yes, build it", all four §11 recommendations accepted). Build notes in §12.*
*Related: BLUEPRINT §5 B10 (routes with no login check: "FastAPI and Next.js first"), Feature 4 (`04-code-map.md`:
the App Model, guard classification and the five route rules this feature reuses) · ARCHITECTURE §4.2 App Model.*

---

## 1. What this feature does (plain words)

Feature 4 taught the scanner to read FastAPI and Express apps as **applications**: every web address, and what must be
true before its code runs. This feature does the same for **Next.js**, the most common framework for AI-built
full-stack apps (v0, Bolt and most "Next.js + Supabase" starters).

Next.js is harder than Express in one specific way: **its web addresses are not written in code, they are folders.**
`app/api/orders/[id]/route.ts` *is* `GET/PUT/DELETE /api/orders/{id}`. And it has two kinds of hidden doors that AI
builders forget about:

- **Server Actions.** A function in a `"use server"` file looks like an ordinary function the page calls. In reality
  Next.js turns each one into a **public HTTP endpoint** anyone can call. Next.js's own docs and OWASP say: check
  login *inside every action*; hiding the button doesn't hide the action.
- **Middleware (`proxy.ts` since Next.js 16).** One file that runs before requests, often the *only* login check.
  It only covers the paths its `matcher` lists, it may not actually reject anyone, and on old Next.js versions an
  attacker can **skip it with one header** (CVE-2025-29927).

So this feature adds a Next.js adapter that maps all of those into the same App Model, and every rule from Feature 4
works on Next.js immediately. On top it adds **one new rule**: routes whose *only* protection is middleware, on a
Next.js version where middleware can be skipped.

---

## 2. Scope

**In this feature**
- **App Router route handlers**: `app/**/route.ts|js` exporting `GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS`
- **Pages Router API routes**: `pages/api/**` (apps mix both: taxonomy does)
- **Server Actions**: every exported function of a `"use server"` file (anywhere, not just `app/`) and inline
  `"use server"` functions
- **Middleware / proxy**: `middleware.ts` / `proxy.ts` (root or `src/`), its `matcher`, and what it actually does
- Next.js auth libraries judged by evidence: Auth.js / NextAuth v4 + v5, Clerk, Supabase, custom JWT, better-auth,
  iron-session
- **`@/…` import aliases** from `tsconfig.json` (`paths`), which every real Next.js app uses; Feature 4's JS index
  doesn't understand them yet
- New rule `routes.middleware_bypass` + two guard-level additions (Supabase `getSession()`, service-role client)
- **Pages (`page.tsx`) — only if you agree (question 1)**

**Not in this feature**
| Later | Why / how this prepares |
|---|---|
| Supabase row-level security (is RLS on? are the policies right?) | Needs the database schema/migrations; the map already marks routes that rely on it ("database rules") |
| IDOR (one user reads another's data) | Routes keep their `[id]` params and ownership checks, like Feature 4 |
| `getServerSideProps` / Pages Router pages | Old pattern, rare in new AI-built apps; same shape if needed |
| Remix, SvelteKit, Nuxt | Same file-routing idea; each its own adapter |

---

## 3. Verified facts (checked today, 9 Dec, on real code and current docs)

I downloaded four real Next.js apps with our own scanner and read how each one protects its routes:
**OopsSec Store** (a deliberately vulnerable Next.js shop for security training, like Juice Shop for Next.js),
**vercel/chatbot** (Vercel's official AI chatbot template, 21k stars, Next.js 16), **shadcn-ui/taxonomy** (19k stars,
NextAuth v4) and **vercel/nextjs-subscription-payments** (Supabase + Stripe, 7.7k stars).

1. **Addresses are folders, with special folder names.** `app/(chat)/api/chat/route.ts` is `/api/chat`: `(chat)` is a
   *route group* and doesn't appear in the URL. Also: `[id]` → `{id}`, `[...path]` → catch-all,
   `[[...path]]` → optional catch-all (OopsSec has both), `_folder` is private (not a route), `src/app` works too.
   The chatbot also has a `basePath` that depends on an environment variable (`/demo` or nothing).
2. **Half the protection hides in wrappers.** OopsSec writes `export const GET = withAdminAuth(async (req, ctx, user)
   => …)`; 29 of its 63 route files use `withAuth`/`withAdminAuth`, the other 34 export plain functions. And
   `withAdminAuth` is itself built on `withAuth` plus a role check returning 403: the same "guards made of guards"
   chain as FastAPI, so it must be followed to the definition (in `lib/server-auth.ts`, imported as `@/lib/server-auth`).
3. **Routes are often exported indirectly.** Auth.js routes are `export { GET, POST } from "@/app/(auth)/auth"`, where
   `auth.ts` has `export const { handlers: { GET, POST }, auth } = NextAuth(…)`. Re-exports and destructuring must be
   followed, and these are **login endpoints** (public on purpose).
4. **"Middleware matches this path" does not mean "protected". All three ways appear in these four apps:**
   - **taxonomy**: matcher covers only pages (`/dashboard/:path*`, `/editor/:path*`); **no API route** is covered, so
     every API route checks `getServerSession` itself (correctly).
   - **subscription-payments**: matcher covers everything, but the middleware only *refreshes* the Supabase session
     and never redirects or rejects: it protects nothing.
   - **chatbot**: matcher covers everything and verifies the token, but a missing token creates an anonymous **guest
     login** instead of rejecting. Inside the function, `/ping` and `/api/auth` are let through first.
   - **OopsSec**: covers one path (`/monitoring/internal-status`), checks `role === "ADMIN"`, but decodes the JWT with
     `atob` and **never verifies its signature**. Our `unverified_token` rule must fire on it.
   So middleware coverage = matcher paths ∩ the function's own `if (pathname…)` branches, and it counts only if it
   redirects/rejects with proof, exactly like an Express guard.
5. **Middleware can be skipped on old Next.js (CVE-2025-29927).** Sending the internal header
   `x-middleware-subrequest` made Next.js skip middleware entirely. Fixed in **15.2.3, 14.2.25, 13.5.9, 12.3.5**.
   Three of our four apps pin vulnerable versions: OopsSec **15.2.2** (one below the fix, surely on purpose),
   subscription-payments **14.2.3**, taxonomy **13.3.2-canary**. Feature 3 already reports the CVE as a vulnerable
   package; what it can't say is **which routes are actually exposed** (those whose only check is middleware). That
   is what turns "upgrade some day" into "this admin route is open right now".
6. **Next.js 16 renamed `middleware.ts` → `proxy.ts`** (function `proxy`, Node runtime; `middleware.ts` still works
   but is deprecated). The chatbot already uses `proxy.ts`. We must read both.
7. **Server Actions are public endpoints.** Next.js's data-security guide: an exported Server Action "creates a public
   HTTP endpoint"; OWASP's Next.js cheat sheet: page-level auth "does not extend to Server Actions". The chatbot does
   it right (`const session = await auth(); if (!session?.user?.id) …` plus an ownership check in every action).
   subscription-payments keeps its actions in `utils/`, not `app/`, so we look for `"use server"` everywhere.
8. **Refusals come in many shapes.** `return new Response(null, { status: 403 })` (taxonomy),
   `return new ChatbotError("unauthorized:chat").toResponse()` (chatbot), `if (!session?.user?.id) return [];`
   (a chatbot action silently returns nothing), `redirect("/login")` (throws), `notFound()`, and Next.js 15's
   `unauthorized()` / `forbidden()`. Feature 4's "has a 401/403" test would miss half of these. The rule becomes:
   **reads the caller's identity, and stops before doing the work when it's missing.**
9. **Supabase moves protection into the database.** subscription-payments' `updateName` action has no login check in
   code, but it calls `supabase.auth.updateUser(…)` with a client built from the caller's cookies: Supabase itself
   refuses without a session. Table queries through such a client are protected only by **row-level security**,
   which code can't show. And Supabase's docs say **never trust `getSession()` on the server** (it reads the cookie
   without verifying it); `getUser()`/`getClaims()` verify. The opposite trap: a client made with the
   **service-role key** bypasses all database rules.
10. **Per-record access counts.** The chatbot's `GET /api/messages` is public on purpose for chats marked public and
    returns 403 for private chats of other users. An ownership/visibility check is protection, not "no login".
11. **Matchers are regexes written by the app.** Real ones: `'/((?!_next/static|_next/image|favicon.ico).*)'`. Next.js
    requires them to be constant strings (it reads them at build time), so static reading is reliable, **but running
    a regex from untrusted code is a denial-of-service risk** (catastrophic backtracking). See §7.

---

## 4. How it works, step by step

```
 Snapshot ─► 1 Find Next.js projects ─► 2 Files → routes ─► 3 Middleware coverage ─► 4 Guards (Feature 4 + Next.js)
                                                                                              │
                     7 Report + `scanner map` ◄── 6 Route rules (5 old + 1 new) ◄── 5 Public on purpose?
```

### Step 1 — Find Next.js projects
From Feature 1's `project_roots` + `framework_hints` ("nextjs" already detected). For each: app directory
(`app/` or `src/app/`), pages directory, `middleware|proxy.(ts|js)` at the root or in `src/`, `tsconfig.json`
`paths`, `next.config.*` `basePath` (constant → applied; from an env var → shown as a note), and the installed `next`
version from Feature 3's lockfile parser (exact) or `package.json` (a range → lower confidence).

### Step 2 — Files → routes (no code is run)
- `app/**/route.(ts|js)`: path from the folders (rules of fact 1); methods from what the file exports: function
  declarations, `export const GET = …`, `export { GET, POST } from …`, destructured exports. The handler is the
  exported value; if it's a wrapper call (`withAuth(fn)`), the wrapper is a guard candidate and `fn` is the handler.
- `pages/api/**`: path from the file name; `export default handler`; methods from `req.method === "POST"` branches,
  otherwise "any method".
- Server Actions: each exported async function of a `"use server"` file, and inline `"use server"` functions →
  a route with method `POST`, path shown as `action: app/(chat)/actions.ts#deleteTrailingMessages`.
- Parsed with Feature 4's tree-sitter JS/TS index, extended with **tsconfig path aliases** and re-export following.

### Step 3 — Middleware coverage
1. Read `config.matcher` (string, array, or `{ source, has, missing }` objects; `has/missing` → coverage is
   conditional, medium confidence).
2. Turn each matcher into a safe path test **without running the app's regex**: Next.js's path syntax
   (`/dashboard/:path*`, `:id`, `(.*)`) is translated by our own code; the one raw-regex form real apps use
   (`/((?!a|b|c).*)`, "everything except these literal prefixes") is recognised; anything else → coverage
   **unknown** (shown, never counted).
3. Read the function's early exits on the path (`if (pathname.startsWith("/api/auth")) return NextResponse.next()`,
   `===`, `includes`, a regex constant `.test(pathname)`): those paths are excluded.
4. Judge the function like any guard: verifies a token/session **and** redirects/rejects → login (role if it checks
   a role); refreshes only → nothing; "logs you in as a guest" → login, labelled **guest allowed**.
A route is covered by middleware if a matcher matches its path and no early exit lets it through.

### Step 4 — Guards: Feature 4's evidence rules + Next.js knowledge
| Evidence | Verdict |
|---|---|
| Auth.js v5 `await auth()`, NextAuth v4 `getServerSession(authOptions)`, `getToken({ req, secret })`, `withAuth` from `next-auth/middleware` | login, if followed by an early exit when empty |
| Clerk `auth.protect()`, `await auth()` + `userId` check, `currentUser()`, `clerkMiddleware` + `createRouteMatcher` | login (`protect({ role })` / `has({ role })` → role) |
| Supabase `auth.getUser()` / `auth.getClaims()` + early exit | login (verified) |
| Supabase **`auth.getSession()`** as the server-side check | login **without verification** → `routes.unverified_token` fires (fact 9) |
| User-scoped Supabase client doing `auth.updateUser/…` | login, "Supabase enforces it" |
| User-scoped Supabase client querying tables, no check in code | **unclear: "relies on database rules (RLS)"** → needs-triage, until the RLS feature |
| Service-role / admin Supabase client, no check | **open**, and severity goes up one step ("bypasses database rules") |
| Custom JWT: `jwt.verify` / HMAC compare → verified; `atob`/`jwt.decode` only → unverified | as Feature 4 |
| Ownership/visibility test (`chat.userId !== session.user.id` → refuse) | protection per record (fact 10) |
| Refusal shapes of fact 8 | count as "stops before the work" |

Wrappers (`withAuth(handler)`) are followed into their definitions and judged by the same table; wrappers of
wrappers are followed (depth-limited). Middleware counts for route handlers and API routes, **not for Server
Actions** (Next.js and OWASP guidance, fact 7; question 2); it's still shown on them.

### Step 5 — Public on purpose
Feature 4's reasons (login/signup/password flows, health, docs, catalogue reads, OPTIONS/HEAD) plus Next.js ones:
Auth.js/NextAuth catch-all routes (`/api/auth/[...nextauth]`), OAuth callbacks (`/auth/callback`), `.well-known`,
`sitemap`/`robots`/`opengraph-image` route files; for Server Actions, by the **function name** (`signIn`,
`signInWithPassword`, `signUp`, `requestPasswordUpdate`, `SignOut` …).

### Step 6 — Route rules
All five Feature 4 rules run unchanged on Next.js routes (`no_auth`, `admin_without_role`, `unverified_token`,
`webhook_unverified`, `unconfirmed_guard`). New:

| Rule | When | Severity |
|---|---|---|
| `routes.middleware_bypass` | the route's **only** protection is middleware, and the installed Next.js is below the CVE-2025-29927 fix for its line | **critical**, blocks (high confidence from a lockfile, medium from a `package.json` range). One finding listing all exposed routes, linked to Feature 3's dependency finding |

Server Actions: `no_auth` treats them as writes (they're always POST), so an open action that changes data is
**high** and blocks unless public on purpose; an open action that only reads is medium, needs triage.

### Step 7 — Output
`scanner map` gets a **KIND** column (endpoint · action · page) and shows middleware as a guard
(`proxy.ts (guest allowed)`); `--json` adds `kind`, `middleware_only` and the coverage reason. Nothing else changes.

---

## 5. Data shape changes (small, backwards-compatible)

```python
Framework = Literal["fastapi", "express", "nextjs"]

class Route(BaseModel):            # existing fields unchanged, plus:
    kind: Literal["endpoint", "action", "page"] = "endpoint"
    middleware_only: bool = False  # its only proven guard is middleware/proxy (for routes.middleware_bypass)

class Guard(BaseModel):            # existing fields unchanged; new values only:
    applied_at: ... | "wrapper"    # withAuth(handler)
    # proof strings gain "guest allowed", "Supabase enforces it", "relies on database rules (RLS)"

class AppModel(BaseModel):         # plus:
    framework_versions: dict[str, str] = {}   # {"next": "15.2.2"}, from the lockfile when present
```
Route ids: `nextjs:GET:/api/orders/{id}`; actions `nextjs:ACTION:app/(chat)/actions.ts#deleteTrailingMessages`.

---

## 6. Where the code goes

| Module | Kind | Contains |
|---|---|---|
| `engine/appmodel/js_index.py` | pure | + tsconfig `paths` aliases, re-export / destructured-export following |
| `engine/appmodel/nextjs.py` | **pure** | the adapter: file → path rules, route handlers, `pages/api`, Server Actions |
| `engine/appmodel/nextmiddleware.py` | **pure** | matcher reading + safe translation, early-exit branches, coverage |
| `engine/appmodel/jsguards.py`, `vocab.py` | pure | + Next.js auth libraries, refusal shapes, Supabase client kinds |
| `engine/appmodel/public.py` | pure | + Next.js public reasons, action names |
| `engine/checks/routes.py` | pure | + `routes.middleware_bypass` |
| `runner/routes_check.py` | I/O | passes the `next` version (from Feature 3's parsers) |
| `cli/main.py` | entry | KIND column |

No new dependencies.

---

## 7. Security checklist for this feature

| Threat | Defence |
|---|---|
| Running the app (`next.config.js` is code!) | Never executed: `basePath` read only if it's a literal; otherwise noted |
| **ReDoS from the app's matcher regexes** | Never run them: our own translation of Next.js path syntax + one recognised literal-lookahead form; anything else = coverage unknown |
| Middleware that looks protective but isn't (refresh-only, guest login, unverified decode) | Judged by evidence, like any guard (fact 4) |
| False PASS when middleware coverage can't be worked out | Unknown coverage is shown and never counted as protection |
| Deep wrapper chains / re-export loops | Visited sets + depth ≤ 10, as Feature 4 |
| Prompt-injection comments | Comments aren't in the syntax tree (tested again here) |

---

## 8. How we'll test it

- **Pattern tests (~60 fixtures):** each folder rule of fact 1; all export forms (fact 3); `pages/api` method
  branches; wrappers and wrappers-of-wrappers; Server Actions in `app/` and `utils/`, inline actions; each matcher
  form, `has/missing`, early exits, refresh-only, guest-login and unverified middleware; `proxy.ts` and
  `middleware.ts`; each auth library row of Step 4; each refusal shape of fact 8; Supabase user vs service-role vs
  `getSession()`; a hostile matcher like `(a+)+$` (must finish instantly, coverage "unknown").
- **Answer keys (hand-labelled, pinned commits, committed as test data):**
  - **OopsSec Store** @ `10946a6`: all ~63 route files. Must flag its unverified middleware, and (Next 15.2.2)
    `routes.middleware_bypass` on `/monitoring/internal-status`.
  - **vercel/chatbot** @ `a8989b5`: 11 route files + its Server Actions; mostly protected, a good false-positive test.
  - **shadcn-ui/taxonomy** @ `298a885`: route handlers + the mixed `pages/api` route; middleware covers pages only.
  - **vercel/nextjs-subscription-payments** @ `bdd0813`: Server Actions in `utils/`, the Stripe webhook (verified
    with `constructEvent`, must **not** be flagged), refresh-only middleware.
  - Target **≥ 95% correct labels**; misses listed in the build notes.
- **Fresh apps** written before running, as in Feature 4's verification (it found bugs the answer keys missed): one
  AI-style Next.js + Supabase app, one Next.js + Clerk app.
- **Speed:** each of the four apps < 1 s map time; WorldMonitor stays < 10 s.
- **Gates:** pytest, `pytest -m network`, ruff, mypy --strict, import-linter.

---

## 9. How you'll see it working

```
> scanner map kOaDT/oss-oopssec-store
Next.js app (next 15.2.2) · ~90 routes · login … · role … · OPEN … · middleware covers 1 path

KIND      METHOD  PATH                           AUTH    WHY / GUARDS                               HANDLER
endpoint  GET     /api/admin                     role    withAdminAuth                              app/api/admin/route.ts:6
endpoint  GET     /monitoring/internal-status    role    middleware.ts  !! token NOT verified  !! middleware can be skipped (next 15.2.2)
endpoint  POST    /api/auth/login                public  login / signup / password flow             app/api/auth/login/route.ts
...

> scanner map vercel/nextjs-subscription-payments
action    POST    action: utils/auth-helpers/server.ts#updateName    login   Supabase enforces it      utils/auth-helpers/server.ts:308
endpoint  POST    /api/webhooks                                      public  webhook, signature verified (constructEvent)
...
```
*(Illustrative: real numbers get measured when it's built.)*

---

## 10. Ideas considered and rejected

| Idea | Why not |
|---|---|
| Run `next build` and read the route manifest | Executes the app's code and config; needs its dependencies installed; slow |
| Evaluate matcher regexes with Python `re` | ReDoS from untrusted patterns (fact 11) |
| Treat "middleware matches" as protected | Wrong in 3 of our 4 real apps (fact 4) |
| Count middleware for Server Actions | Next.js and OWASP both say page/middleware auth doesn't extend to actions |
| A separate rule per auth library | One evidence table feeds the existing rules; libraries are rows, not rules |
| Ask the AI which functions are server actions | `"use server"` is an exact marker; no guessing needed |

---

## 11. Questions for you before I build

1. **Pages (`page.tsx`) in the map?** A page is HTML, not an API, but it can show private data. Recommendation:
   **map pages, flag only admin-looking pages with no check anywhere** (page, layout or middleware), like NodeGoat's
   `/benefits`. Leave "this page leaks data" to the IDOR feature. Alternative: skip pages entirely for now.
2. **Middleware and Server Actions:** recommendation: middleware **does not count** as protection for Server Actions
   (Next.js/OWASP guidance), only for route handlers and API routes. It will still be shown.
3. **Supabase table queries with no check in code:** recommendation: show as **unclear, "relies on database rules"**,
   needs triage, never blocks, until a later feature checks row-level security. Alternative: treat as open.
4. **The new `routes.middleware_bypass` rule (critical, blocks):** include it here? Recommendation: yes; it reuses
   Feature 3's version data and points at the exact routes an attacker can reach today.

---

## 12. Build notes (9 Dec 2026)

**Your §11 answers, as built:** (1) pages are mapped; only admin-looking pages whose own server code reads data are
flagged (an admin page that only renders a client component is "admin page shell"); (2) middleware never counts
for Server Actions (shown as "middleware not counted"); (3) Supabase table queries with no check are "unclear,
relies on database rules": one needs-triage finding per app, never a block; (4) `routes.middleware_bypass` is in,
critical, one finding per app listing the exposed routes.

**Code:** `engine/appmodel/nextjs.py`, `nextmiddleware.py`, `nextguards.py`, `tsconfig.py` (new); `js_index.py`
(tsconfig aliases, destructured exports, `export default function`); `public.py`, `build.py`,
`checks/routes.py`, `runner/routes_check.py`, `cli/main.py` (KIND column, `signed` for verified webhooks, the bypass
flag on each listed route); `shared/appmodel.py` (`RouteKind`, `Route.kind`, `Route.middleware_only`,
`AppModel.framework_versions`). No new dependencies.

**Results**

| Check | Result |
|---|---|
| Old tests (Features 1-4) | all green, unchanged |
| New pattern tests (`tests/test_appmodel_nextjs.py`) | 91 cases (≈60 test functions, some parametrised) |
| Totals | **795 offline + 12 network passed**; ruff, mypy --strict, import-linter clean |
| Answer keys (`tests/data/answer_keys/nextjs_*.json`) | chatbot 28/28, taxonomy 22/22, subscription-payments 18/18, OopsSec 84/85 → **152/153 = 99.3%** (target ≥ 95%) |
| Older answer keys | NodeGoat 20/20, FastAPI template 23/23, Juice Shop 44/44 (unchanged) |
| Fresh apps (`../verify-f5/`, answers written first) | first run 15/21 (one false-PASS bug, below); after the fix **21/21**, every expected finding present |
| Speed (`scanner map`, model build) | OopsSec 0.78 s (116 routes), chatbot 0.20 s, taxonomy 0.18 s, subscription-payments 0.12 s; WorldMonitor 1.84 s (< 10 s) |

What the four real apps show: OopsSec gets `middleware_bypass` (next 15.2.2) **and** `unverified_token` on
`/monitoring/internal-status` (atob, no signature check); the chatbot's `proxy.ts` is "guest allowed" and the app has
**no** findings; taxonomy's middleware covers pages only (no API route relies on it, so no bypass finding even on
13.3.2-canary); subscription-payments' middleware is refresh-only and its webhook is "signed" (not flagged).

**Honest caveat on the answer keys:** the Next.js labels were written by reading the scanner's output side by side
with the source (every disagreement checked in the code), not labelled blind first. That is weaker evidence than the
fresh-app check, which is why the fresh apps were done with the answers written before running.

**Bugs found while building (all fixed, all with tests):**
1. `const token = await getToken({ req })` made every middleware path test "unknown" (any call with `req` in it
   was treated as a path test) → the chatbot's whole app showed "coverage unknown". Identity calls are now "not
   about the path".
2. The Auth.js pattern "`if (loggedIn) return X; return Y` → Y is the refusal" fired on **inverted** checks:
   the chatbot's guest route (`if (token) redirect("/"); return signIn("guest")`) and its `register` action
   (`if (user) return "user_exists"`) showed "login". Now only when the last return looks like a refusal.
   `return null` in middleware is a pass, not a refusal (taxonomy's `/login`, `/register`).
3. `if (!(await verifyCurrentUserHasAccessToPost(id))) return 403` (taxonomy) wasn't a gate: a refusal guarded by a
   local helper that reads the caller's identity now counts (ownership if the helper filters by owner).
4. "admin" in an error message ("contact a system administrator") and the `supabaseAdmin` client name made the
   Stripe actions look admin-only → string literals and service-role names are ignored for that test.
5. `pages/api` per-method checks never applied: `req.method === "POST"` didn't match (the test needed the text to
   *start* with `method`). Found by the pattern tests.
6. **False PASS (found only by the fresh app):** the Supabase template's `middleware(req) { return
   updateSession(req) }` keeps its redirect and path test (`!user && pathname.startsWith("/dashboard")`) inside the
   helper; the helper's redirect was lifted without its condition, so middleware "protected" every path and four
   real findings vanished. A middleware that only delegates is now read as the helper itself.
7. Speed: long case-insensitive alternations ran at ~1 MB/s; a lead-character lookahead (derived automatically
   from each pattern), a keyword pre-check and per-text caching made OopsSec 1.4 s → 0.78 s. A test checks the
   pre-check keywords cover every alternative.

**Decisions taken without you (easy to change):**
- Actions that only set a cookie in the caller's browser or only redirect the caller are "public"
  (`saveChatModelAsCookie`, `redirectToPath`): nothing on the server changes.
- A webhook with signature verification shows AUTH **signed** in `scanner map` (display only; the model is unchanged).
- "middleware not counted" is shown on actions only when the action is otherwise open (it was noise on every one).

**Known misses / limits:**
- OopsSec `GET /api/admin/diag` compares a header to a hard-coded token: a human says "api-key"; we say open and
  flag `no_auth` (the hard-coded token itself is Feature 2's job). Left in the answer key as a visible miss.
- Identity must be in a variable with a recognisable name (`session`, `user`, `userId`, `token` ...):
  `const s = await auth(); if (!s) …` is not seen as a check yet.
- Middleware that delegates through more than one helper with extra logic around the call is still read as the
  outer function only.
- `export { default } from "next-auth/middleware"` (no code to read) doesn't claim coverage.
- `getServerSideProps` pages and Remix/SvelteKit are out of scope (§2).
