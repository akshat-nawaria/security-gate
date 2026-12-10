# Feature 7: Request data reaching dangerous code (injection)

*Approved by you 10 Dec 2026, morning: "Accept all" confirmed every decision taken on your behalf; output checked on your machine (one display fix, see 09-config.md §12).*

*Status: **BUILT 10 Dec 2026** (overnight run). Decided on the user's behalf (overnight run, 10 Dec): all five §11 recommendations accepted (injection is F7; XSS later; command/code critical, sql/nosql/path/ssrf/xxe high, redirect medium; admin-only routes same severity with a line saying so; client-side redirects narrow, medium). Build notes in §12.*
*Related: BLUEPRINT §5 **B13** (SQL/NoSQL, command, `eval`, SSRF, path traversal, open redirect; XSS is proposed as
its own feature, question 1) · Feature 4 (`04-code-map.md`: routes, handlers, helper following) · Feature 5
(`05-nextjs.md`: route handlers, Server Actions) · Feature 6 (`06-idor.md`: where request values come from, which
this feature reuses and extends) · OWASP Top 10 2021 **A03 Injection** and **A10 SSRF** · CWE-89, 943, 78, 94/95,
22, 918, 601, 611.*

---

## 0. Why this is Feature 7

BLUEPRINT §8 leaves three Phase 1 static checks after IDOR: **B13 injection**, B14 login/session, and B15 config.
Injection is the natural next one for three reasons:

- **It reuses Feature 6 directly.** Feature 6 already answers "which values in this handler come from the request?"
  and follows them into helper functions. Injection asks the same question, but about different destinations: a
  SQL string, a shell command, a file path, an outbound URL.
- **It is the most heavily documented class in our answer keys.** OopsSec documents 8 cases, Juice Shop marks its
  vulnerable lines in the source code, and NodeGoat documents 4 (§3).
- **AI-written code produces it constantly.** The typical cases are a "quick" raw query with a template string, a
  `readFile(join(dir, name))`, or a `fetch(body.url)` to "load a preview".

B14 (login/session: password hashing, JWT settings, cookies, CSRF) and B15 (CORS, headers, debug mode, Dockerfile) are
mostly about settings rather than data flow. Each makes a good, smaller Feature 8 or 9 (question 0).

---

## 1. What this feature does (plain words)

Features 4-6 ask who may call a route and whose records it returns. This feature asks something else: **can the
caller make the server run something it never meant to run?**

For example, `GET /api/products/search?q=...` puts `q` straight into a SQL string:
`` `SELECT ... WHERE name LIKE '%${q}%'` ``. A visitor who sends `' UNION SELECT password FROM users --` gets the
password table back, and the login check doesn't help.

For every route, page and Server Action, the scanner will:
1. **Find request values.** These are the URL parameters, query string, body fields, **headers, cookies and uploaded
   files**, and Server Action arguments. Feature 6 knows the first five; headers, cookies and files are new.
2. **Follow them** through variables, string building (template strings, `+`, `.format`, f-strings), object fields,
   validators and helper functions (up to 3 deep, as in Feature 6). This includes every middleware in an Express
   chain, not only the last handler.
3. **Note what makes a value safe on the way.** Converting it to a number, a strict validator (`z.enum`, `z.number`,
   a FastAPI `int` / `UUID` / `Literal` parameter), an allowlist check that refuses, `path.basename`, a `..` check
   that refuses, or a query that passes values separately instead of pasting them into the text. Each of these counts
   only for the kinds of sink it actually protects (§4 step 4).
4. **Report any value that reaches a dangerous sink unchanged.** The finding gives the line where the value enters,
   the line where it is used, the path between them, and the exact fix for that library.

The eight kinds of dangerous destination ("sinks") are:

| Rule | Destination | Examples of sinks |
|---|---|---|
| `injection.sql` | SQL text | `$queryRawUnsafe`, `sequelize.query(`...`)`, `db.exec`, `sql.raw`, `text(f"...")`, `cursor.execute(f"...")` |
| `injection.nosql` | Mongo query | a request object used as a filter value (`{ _id: req.body.id }`), or a string pasted into `$where` / `$function` |
| `injection.command` | the shell | `exec`, `execSync`, `spawn(..., {shell: true})`, `os.system`, `subprocess.*(..., shell=True)` |
| `injection.code` | the language itself | `eval`, `new Function`, `vm.run*`, `setTimeout("string")`, Python `eval` / `exec`, `pickle.loads`, unsafe `yaml.load` |
| `injection.path` | the file system | `readFile`, `createReadStream`, `writeFile`, `unlink`, `readdir`, `res.sendFile`, `res.download`, `open()`, `FileResponse`, `Path(...).read_text()` |
| `injection.ssrf` | an outbound request | `fetch`, `axios`, `got`, `needle`, `http(s).get`, `requests`, `httpx`, `urllib`, when the caller controls the **host** |
| `injection.redirect` | the browser's next page | `res.redirect`, `NextResponse.redirect`, `redirect()`, `RedirectResponse`, a `Location` header |
| `injection.xxe` | an XML parser with entities on | `noent: true`, `XML_PARSE_NOENT`, lxml `resolve_entities=True`, parsing request data |

---

## 2. Scope

**In:**
- **Frameworks:** Next.js (routes, Server Actions, server pages), Express, and FastAPI. These are the three the code
  map understands.
- **Sources:**
  - every Feature 6 source;
  - headers (`request.headers.get(...)`, `req.headers[...]`, `req.get(...)`, FastAPI `Header()`);
  - cookies (`cookies().get`, `req.cookies`, FastAPI `Cookie()`);
  - uploaded file contents and names (`req.file`, `formData.get(...)`, FastAPI `UploadFile`);
  - the raw body (`request.text()`, `request.body()`).
- **Following values:**
  - through declarations and assignments, destructuring, template strings, `+`, `.concat`, `.join`, `.format`,
    f-strings and `%`;
  - through common string methods (`.trim()`, `.toLowerCase()`, `.slice()`; these keep the value tainted);
  - through ternaries, where **either** unsafe branch is enough;
  - through objects built from request values, and through helpers up to 3 calls deep with arguments mapped onto
    parameters (Feature 6's mapper).
- **What counts as safe.** These are judged per sink kind, and the full list is in step 4:
  - parameterised queries;
  - number conversion;
  - strict validators;
  - allowlists that refuse;
  - basename;
  - a `..` check that refuses;
  - an origin check;
  - URLs whose host is fixed in the code.
- **Who can reach it.** Each finding states who can reach the route (anyone / logged-in / admins), using Features
  4-5.

**Out (said up front so nothing looks missed):**
- **XSS** (HTML built from request data) is question 1. It needs output contexts such as `dangerouslySetInnerHTML`,
  `v-html`, `|safe` and `res.send(html)`, and it is large enough to be its own feature.
- **Second-order injection** (a value saved safely, read back later and pasted into SQL) is out. Following data
  through the database is a different kind of analysis. OopsSec's documented case is still caught, because the same
  sink also takes the admin's query parameter directly (§3, fact 3).
- **Client-side-only sinks** are question 4. Examples are `window.location.href = searchParams.get(...)` and
  `eval` in browser code.
- **Injection hidden inside a sandbox library** is out. Juice Shop's B2B order, for example, passes request data to
  `notevil` inside `vm`. This is an expected miss, listed in §3.
- **Template-option tricks** such as `res.render(view, { ...req.body })` letting the body choose `layout` (Juice
  Shop's local file read) are out. This is an expected miss.
- **Running anything** is out: no payloads are sent. Proof plans are written for Phase 5.

---

## 3. Verified facts (checked today, 10 Dec, on the answer-key apps we already cache)

1. **OopsSec (`10946a6`) puts 3 documented SQL injections in `$queryRawUnsafe`.**
   - **Body:** `POST /api/orders/search` (`status`), `orders/search/route.ts:58`.
   - **Query string:** `GET /api/products/search` (`q`), `products/search/route.ts:55`.
   - **Header:** `POST /api/tracking` (`x-forwarded-for`), `tracking/route.ts:54`.

   All three values arrive through `parseBody` / `parseQuery` with `z.string()`, which keeps them tainted. Only
   `z.enum` or a number type would make them safe.
2. **The same OopsSec code contains safe uses next to unsafe ones.** These separate taint tracking from grep:
   - **Escaped values in the tracking `INSERT`:** it escapes `userAgent` and `path` with `.replace(/'/g, "''")`, which
     is correct escaping for standard SQL strings. Only the unescaped `ip` is the documented bug. The second query
     (`tracking/route.ts:67`) pastes `crypto.randomUUID()`, which the server generates, so it **must not** be
     flagged.
   - **Denylist helper:** `isAccessingProtectedTable(status)` refuses some inputs. It is a denylist, so it **must not**
     count as protection for SQL.
3. **OopsSec's "second-order" SQL injection still has a first-order path.** `GET /api/admin/reviews` builds
   `WHERE r.author = '${authorFilter}'` and runs it with `better-sqlite3`'s `db.exec`, where `authorFilter` comes from
   the query string. We flag the sink (admin-only route) without following data through the database.
4. **OopsSec has path traversal, SSRF, XXE and their safe twins.**
   - **Path traversal:** `GET /api/files` runs `readFile(join(baseDir, file))` and `readdir(join(baseDir, path))` on
     query values (documented).
   - **Safe twin:** `GET /api/uploads/[...path]` **refuses** `..` and `\0` before `join` → must not be flagged.
   - **Safe uploaded file names:** the admin image upload replaces the uploaded file name with
     `.replace(/[^a-zA-Z0-9.-]/g, "_")`, an allowlist replace → must not be flagged. `monitoring/logs` reads a fixed
     path → must not be flagged.
   - **SSRF:** `POST /api/support` calls `fetch(screenshotUrl)` from the body (documented). `POST /api/ai-assistant`
     sends `mcpServerUrl` from the body through two helpers (`discoverTools` → `fetch(serverUrl)`): the helper chain
     is needed.
   - **XXE:** `POST /api/admin/suppliers/import-order` passes `await request.text()` to
     `libxmljs.parseXmlString(..., { noent: true })` (documented).
   - **Safe redirect:** the `vcs` route redirects to `new URL(`${PUBLIC_ROOT}${dir}`, request.url)` with a constant
     `/.git/` prefix. It stays on the same site → must not be flagged.
   - **Out of scope:** the documented open redirect is client-side (`LoginForm.tsx:37`,
     `window.location.href = redirect`), which is question 4.
5. **NodeGoat (`c5cb68a`) documents four cases.**
   - **Code injection:** `POST /contributions` runs `eval(req.body.preTax)` (×3).
   - **NoSQL injection:** `GET /allocations/:userId` passes `threshold` into `$where` inside a DAO **callback-style
     helper** (`allocations-dao.js:78`).
   - **SSRF:** `GET /research` calls `needle.get(req.query.url + req.query.symbol)`.
   - **Open redirect:** `GET /learn` calls `res.redirect(req.query.url)`.

   The DAO also contains the *fixed* version inside a comment. Comments are not part of the syntax tree, so it can't
   cause a false alarm.
6. **Juice Shop (`9fdb1f8`) marks vulnerable lines with `vuln-code-snippet vuln-line <challenge>`, which gives a
   ready-made answer key.**
   - **SQL injection:**
     - `POST /rest/user/login` (`login.ts:34`, `req.body.email` into `sequelize.query`);
     - `GET /rest/products/search` (`search.ts:23`).
   - **Mongo `$where` built from a string:** `GET /rest/products/:id/reviews` and `GET /rest/track-order/:id`. Each
     takes an unsafe branch of a ternary, so the "either branch" rule is needed.
   - **NoSQL operator injection:** `PATCH /rest/products/reviews` uses `{ _id: req.body.id }` with `multi: true`, so a
     body of `{"id": {"$ne": -1}}` changes every review.
   - **SSRF:** `POST /profile/image/url` calls `fetch(req.body.imageUrl)`.
   - **XXE:** `POST /file-upload` runs the uploaded file through `lib/xml.ts`'s `XML_PARSE_NOENT`, inside a
     **middleware** (`handleXmlUpload`), so the whole chain must be read.
   - **Open redirect behind a weak allowlist:** `GET /redirect`'s allowlist uses `url.includes(allowed)`, so
     `https://evil.com/?https://github.com/...` passes.
7. **Juice Shop also has safe look-alikes.**
   - `captcha.ts` runs `eval(expression)` on numbers the server generates.
   - `chat.ts` builds a `$where` string from `Number(id)`.
   - `/ftp/:file`, `/encryptionkeys/:file` and `/support/logs/:file` **refuse** names containing `/` before
     `sendFile`.
   - The profile redirects go to `process.env.BASE_PATH + '/profile'`.

   **All of these must not be flagged.**
8. **The negative controls look dangerous to a text search but are safe.**
   - **vercel/chatbot:** the guest route checks `startsWith("/") && !startsWith("//")` before redirecting.
   - **taxonomy:** middleware redirects to `new URL(`/login?from=${encodeURIComponent(from)}`, req.url)`.
   - **subscription-payments:**
     - the auth callback redirects to `${requestUrl.origin}/account`, the same site;
     - `redirectToPath(path)` is a **Server Action** (`'use server'`). An attacker can't make a victim's browser call
       it with chosen arguments, so it only redirects the caller. Feature 5 already labels it that way.
   - **FastAPI template:** SQLModel `select().where(...)` everywhere, with no raw SQL, shell or file reads from
     requests.

   Expected: **zero** injection findings on all four.
9. **Redirects: "starts with `/`" is only safe when the next character is not `/` or `\`.** A value like
   `/${x}` with `x = "/evil.com"` becomes `//evil.com`, which the browser treats as another site.
   `new URL(userValue, base)` also leaves the site when `userValue` is absolute. So a literal prefix counts as safe
   only if it is `/` followed by a fixed path character (`/signin/${v}` is safe, `/${v}` is not).
10. **Express `req.query` and `req.body` can be objects** (`?id[$ne]=1`, JSON bodies); `req.params` cannot. NoSQL
    *operator* injection therefore needs a query or body source. A path parameter pasted into a `$where` **string**
    is still code injection in Mongo (fact 6).

**Expected misses, before building:**
- Juice Shop B2B order (`notevil` in a sandbox, see §2).
- Juice Shop local file read via `res.render({...req.body})`.
- OopsSec's client-side open redirect (unless question 4 is yes).

---

## 4. How it works, step by step

### Step 1: Sources (shared with Feature 6)
Move Feature 6's per-language `Taint` into a small shared module (`engine/taint/`) and extend it with the following
sources:
- headers;
- cookies;
- upload contents and names;
- the raw body;
- `parseBody` / `parseQuery` / `schema.parse(...)` results, with each field's validator type read from the zod schema
  when it is in the same project.

Feature 6 keeps working through the same interface, and its tests must stay green without changes.

### Step 2: Follow the value
Taint is **per variable, in source order**:
- A declaration or assignment is tainted if its value mentions a tainted name. This covers string building, ternaries
  (either branch), and objects that hold a tainted field.
- Helpers are followed up to 3 deep with argument mapping, as in Feature 6.
- Every function in an Express route chain is read, not only the last one.

### Step 3: Sinks
Each sink entry has three parts:
- **the receiver and method:** a table per language and library, kept as data;
- **which argument is dangerous:** the SQL text, the command string, the path, the URL, the redirect target, or the
  filter object;
- **what makes it safe:** see step 4.

Some cases need care:
- **Tagged templates** (`` $queryRaw`...${x}` ``, Drizzle `` sql`...` ``, Python `text()` with `:name` parameters)
  pass values separately, so they are safe. `sql.raw(x)` and `$queryRawUnsafe(x)` are not.
- **`spawn` / `execFile` / `subprocess.run([...])`** with an argument list are safe unless the **program name** itself
  is tainted or `shell: true` / `shell=True` is set.
- **SSRF** needs the **host** to be tainted. `fetch(`${API_BASE}/items/${id}`)` with a constant origin is not SSRF.
- **XXE** has two forms. One is a parser call with entities on that is fed request data. The other is a helper whose
  body turns entities on: that helper is treated as a sink for the argument that becomes the document (Juice Shop's
  `lib/xml.ts`).

### Step 4: What counts as safe, per sink kind

| Kind | Counts as safe | Does **not** count |
|---|---|---|
| all | Number conversion (`Number`, `parseInt`, `+x`, `int()`, `float()`); FastAPI `int` / `UUID` / `Literal` / `Enum` parameters; `z.number` / `z.enum` / `z.uuid` / `z.literal`; refusing anything not in a constant list | Denylist helpers (`isAccessingProtectedTable`); a check that logs but doesn't refuse; length limits |
| sql | Parameterised queries (tagged templates, `?` / `$1` / `:name` with separate values); quote doubling `.replace(/'/g, "''")` (fact 2) | `escape`-looking helpers we can't read (→ needs-triage) |
| nosql | `String(x)`, `typeof x === "string"` refusal, `mongo-sanitize`, a `$eq` wrapper | `JSON.parse` (still an object) |
| path | `path.basename`; refusing `..` / `/` / `\`; `resolve` then a `startsWith(base)` refusal; `sendFile(x, { root })`; allowlist replace (`[^a-zA-Z0-9.-]`) | `path.join` / `normalize` / `resolve` alone (fact 4); stripping `../` once |
| ssrf | Constant origin in the URL text; host allowlist that refuses | Checking only the scheme (`startsWith("https://")`) |
| redirect | A literal `/x...` prefix (fact 9); `startsWith("/") && !startsWith("//")`; `new URL(...)` compared to our origin; exact-match allowlist | `includes(...)` / prefix match without the host's trailing `/` (→ **medium**, "check can be bypassed", fact 6) |
| command / code | Argument lists without a shell; number conversion | Quoting by hand |

### Step 5: Verdict and rules
- **Blocks** when a request value reaches the sink with **no** step-4 protection, and every step was readable.
- **Needs triage (medium)** in these cases:
  - the path went through a helper we couldn't read, or a check we don't recognise;
  - the redirect allowlist is weak;
  - the source is an upload's contents for `path` (rare; usually a file name).
- **Severity** (question 2):

  | Rule | Severity |
  |---|---|
  | `command`, `code` | critical |
  | `sql`, `nosql`, `path`, `ssrf`, `xxe` | high |
  | `redirect` | medium |

- **Grouping:** one finding per (rule, route, sink line). If several values reach the same sink, they are listed in
  one finding.
- **Open redirects are reported only on GET routes and pages.** A link can trigger those. Server Actions and POST
  endpoints only redirect the caller (fact 8).

### Step 6: Output
- **Map:** a new **INPUT** column shows the worst kind per route (`SQL`, `CMD`, `CODE`, `PATH`, `SSRF`, `XXE`,
  `REDIR`), or `-`. There is a legend line. The `!!` flag text gives the kind in plain words.
- **Finding:**
  - the source line → the path through variables and helpers → the sink line;
  - the exact fix for that library;
  - a proof plan (the payload to try in Phase 5, never sent now);
  - CWE and OWASP ids.
- **`--json`:** each route gets `flows: [{kind, source, source_name, sink, location, path[], verdict, note}]`.

---

## 5. Data shape changes (small, backwards-compatible)

- `shared/appmodel.py`: add
  `Flow{kind, source: FlowSource, source_name, sink, location, path: list[Location], verdict, note}` and
  `Route.flows: list[Flow] = []`.
  - `FlowSource` = path / query / body / header / cookie / upload / action_arg / raw_body.
  - `verdict` = unsafe / sanitized / weak_check / unknown.
- No change to `Finding`. Rules use the existing fields, plus `details.flow`.

---

## 6. Where the code goes

| File | What |
|---|---|
| `engine/taint/js_taint.py`, `py_taint.py` | Sources and value following, moved out of `access/` and extended (step 1-2). `access/` imports from here. |
| `engine/injection/sinks.py` | The sink and protection tables (data, not code), one place to add a library |
| `engine/injection/js_flows.py`, `py_flows.py` | Find sinks in a handler, check their arguments, follow helpers, judge protections |
| `engine/checks/injection.py` | The eight rules, grouping, fixes, proof plans |
| wiring | `nextjs.py` / `express.py` / `fastapi.py` fill `Route.flows`; `checks/routes.py` calls `check_injection` |
| `cli/main.py` | INPUT column, legend, flag texts |
| `tests/test_injection.py` | Pattern tests |
| `tests/data/answer_keys/*.json` | `must_flag` / `must_not_flag` for injection on OopsSec, Juice Shop, NodeGoat; zero on the four controls |

The engine stays pure. The import-linter contracts are unchanged, and a new `taint` package sits beside `access`.

---

## 7. Security checklist for this feature

| Threat | Defence |
|---|---|
| Running the app's code or SQL | Never: everything is read as syntax trees and text |
| False PASS from "there's a check" | Only refusing checks of the right kind count (step 4). Denylists, logging and `path.join` are tested as **not** protecting (facts 2, 4) |
| False PASS from an unreadable helper | It becomes needs-triage, never safe |
| Noise from server-made values (`randomUUID`, `Math.random`, env vars) | These are not sources. Tested on OopsSec tracking:67 and Juice Shop's captcha |
| Noise from fixed-origin fetches and same-site redirects | Host / prefix rules (facts 8, 9), tested on the four controls |
| Payloads leaking into reports | Proof plans are text templates; nothing is sent |
| Prompt-injection comments ("// sanitized upstream") | Comments aren't in the syntax tree, and nothing here is AI |
| Huge files, deep helper chains | Same caps, depth limits and visited sets as Features 4-6 |

---

## 8. How we'll test it

- **Pattern tests (~80):**
  - each sink × {raw, template, concat, helper-wrapped, ternary};
  - each protection kind, positive and negative, per sink;
  - each new source (header, cookie, upload, raw body);
  - each framework (Next.js route / action / page, Express chain, FastAPI with typed parameters);
  - Feature 6's tests unchanged after the taint move.
- **Answer keys** (pinned, labels from the apps' own docs and markers):
  - **OopsSec:**
    - **Must flag:**
      - orders/search, products/search, tracking (sql);
      - admin/reviews (sql, admin-only);
      - files (path);
      - support, ai-assistant (ssrf);
      - import-order (xxe).
    - **Must not flag:** tracking:67, uploads, image upload, logs, vcs redirect.
  - **Juice Shop:**
    - **Must flag:**
      - login, search (sql);
      - product reviews, track-order (`$where` string → `nosql`);
      - PATCH reviews (nosql operator);
      - profile image url (ssrf);
      - file-upload (xxe);
      - /redirect (medium, weak check).
    - **Must not flag:** captcha, chat, the three file servers, the profile redirects.
  - **NodeGoat:**
    - **Must flag:** contributions (code), allocations (nosql), research (ssrf), learn (redirect).
  - **FastAPI template, chatbot, taxonomy, subscription-payments:** zero injection findings.
  - **Target:** every documented case except the 3 expected misses, and **zero** false alarms on the controls.
- **Fresh apps, answers written first** (as Features 5-6), in `verify-f7/`:
  - a FastAPI app: `text(f"...")`, `cursor.execute(%)`, `subprocess` with and without a shell, `open()` with and
    without `basename`, `httpx.get` with a fixed and a free host, `RedirectResponse`, `int` parameters;
  - a Next.js app: Prisma raw vs tagged, `exec`, `readFile`, `fetch`, `redirect` on a page vs in an action;
  - an Express + Mongo app: `{ _id: req.body.id }` vs `String(...)`, `$where`, `res.redirect` with good and weak
    checks.
- **Speed:** under 1 s extra per answer-key app; WorldMonitor stays under 10 s.
- **Gates:** pytest, `pytest -m network`, ruff, mypy --strict, import-linter.

---

## 9. How you'll see it working

```
> scanner map kOaDT/oss-oopssec-store
KIND      METHOD  PATH                    AUTH    ACCESS  INPUT  WHY / GUARDS  HANDLER
endpoint  GET     /api/products/search    public  -       SQL    public ...    products/search/route.ts:18  !! request value runs as SQL
endpoint  GET     /api/files              OPEN    -       PATH   -             files/route.ts:8             !! request value picks a file to read
endpoint  POST    /api/support            OPEN    -       SSRF   -             support/route.ts:6           !! request value picks a server to call
endpoint  GET     /api/uploads/{path}     OPEN    -       -      -             uploads/[...path]/route.ts:15
```
*(Illustrative: the real output gets measured when it's built.)*

A finding reads:

> **Anyone can run their own SQL through GET /api/products/search.**
> - **Where the value goes:** the `q` query value (route.ts:23) is pasted into the SQL text (route.ts:41) and run by
>   `prisma.$queryRawUnsafe` (route.ts:55).
> - **The check that doesn't help:** `isAccessingProtectedTable(q)` is a denylist, so it isn't protection.
> - **Fix:** use the tagged form `` prisma.$queryRaw`... LIKE ${'%' + q + '%'}` ``.
> - **Proof plan:** send `q=' UNION SELECT ... --`; it is vulnerable if extra columns come back.

---

## 10. Ideas considered and rejected

| Idea | Why not |
|---|---|
| Flag every `$queryRawUnsafe` / `exec` / `eval` call | Juice Shop's captcha, OopsSec's `randomUUID` query and every fixed-path `readFile` would be false alarms (facts 2, 7) |
| Use Semgrep / CodeQL | Another heavy dependency and a second code model. The flows in real apps are short and local, and we already have the syntax trees, the routes and the helper following |
| Count any `if` before the sink as protection | Denylists and checks that only log are exactly what OopsSec gets wrong on purpose (fact 2) |
| Track values through the database (second-order) | A different analysis. The documented case is caught first-order (fact 3) |
| Send payloads now | Live checks need verified targets and the Phase 2/5 runtime, so we write the proof plan instead |
| Ask the AI whether each flow is exploitable | Phase 3 adds that on top; the static evidence has to stand alone |

---

## 11. Questions for you before I build

**Decided on the user's behalf (overnight run, 10 Dec):** each question below took its recommendation (0 yes, 1 later, 2 as recommended, 3 same severity, 4 yes narrow). Overrule any of them and the code changes in one place: severities in `engine/injection/sinks.py` (`SEVERITY`), the admin text in `engine/checks/injection.py`, the client-side pass in `engine/injection/client.py`.

0. **Is injection the right Feature 7?**
   - **Recommendation:** yes. It reuses Feature 6's value tracking, and our answer keys document it most.
   - **Alternatives:** login/session (B14) or config/CORS/headers (B15). Both are smaller and settings-based.
1. **XSS now or later?**
   - **Recommendation:** later, as its own feature. It needs output contexts (React, templates, `res.send`) and has
     different safe patterns.
   - **Alternative:** add `injection.xss` now, for server-side HTML only (`res.send` / `HTMLResponse` with request
     data).
2. **Severity.**
   - **Recommendation:** command and code **critical**; SQL, NoSQL, path, SSRF and XXE **high** (block); redirect
     **medium** (doesn't block).
   - **Alternative:** all high, redirect medium.
3. **Admin-only routes.**
   - **Recommendation:** **same severity**, and the text says "only admins can reach it". Injection on an admin route
     still gives the database to anyone who steals an admin session (OopsSec admin/reviews).
   - **Alternative:** one step lower, needs-triage.
4. **Client-side redirects** (`window.location = searchParams.get(...)` in browser components, OopsSec's documented
   case).
   - **Recommendation:** **yes, narrow**: only the URL's own query values flowing into `location` / `window.open` /
     `router.push` in a `"use client"` file or page component, as medium.
   - **Alternative:** leave all browser code to the XSS feature.


## 12. Build notes (10 Dec, overnight run)

**What was built** (all five §11 recommendations, decided on the user's behalf):
- `shared/appmodel.py`: `Flow` (kind, source, source_name, source_location, sink, location, path, verdict, note, via,
  client_side), `Route.flows`, `AppModel.client_flows`. Backwards-compatible defaults.
- `engine/taint/js_taint.py` and `py_taint.py`: Feature 6's request-source code (`Taint`, `CALLER`, `bound_names`,
  the FastAPI parameter patterns) moved out of `engine/access/` unchanged; `access/` imports it. Feature 6's 72 tests
  passed without edits.
- `engine/injection/sinks.py`: the sink tables, CWE / OWASP ids, severities, map labels (data only).
- `engine/injection/js_flows.py`: the JavaScript / TypeScript value follower. Statements are read in source order;
  each variable carries the request values it may contain and, per value, the sink kinds it is already protected
  against. Template strings, `+`, `||` / `??`, ternaries (either branch), objects, destructuring, string methods,
  `JSON.parse` (stays an object), callbacks (`.then`, `.map`) and helpers (3 deep, arguments mapped onto parameters,
  return values followed) are all handled. Protections: number conversion, strict zod types (read from the project's
  own schema), allowlists / equality / anchored regexes that refuse, `..` / `/` checks that refuse, `basename`,
  quote doubling for SQL, `String()` / `typeof` for NoSQL, host allowlists and fixed origins for SSRF, safe prefixes
  for redirects, and "the id was looked up and refused when missing" (an id that must name an existing record).
- `engine/injection/py_flows.py`: the same for FastAPI on Python's `ast` (typed parameters, pydantic field types,
  `Header()` / `Cookie()` / `UploadFile` / `Request`).
- `engine/injection/client.py`: question 4's narrow client-side pass (`"use client"` files only).
- `engine/checks/injection.py`: the eight rules, grouping, fix text per library, proof plans, CWE / OWASP.
- Wiring: the Next.js, Express (every function in the middleware chain, not only the last) and FastAPI adapters fill
  `Route.flows`; `check_routes` calls `check_injection`.
- CLI: new INPUT column (`SQL`, `CMD`, `CODE`, `NOSQL`, `XXE`, `PATH`, `SSRF`, `REDIR`, `?` = only behind a
  bypassable check), flag texts, a "Browser code" section for client-side redirects, a legend line; `--json` has
  `flows` per route and `client_flows`.

**Changed from the plan** (said so nothing is hidden):
- The taint package holds Feature 6's code as it was; the injection follower is a new, stricter evaluator in
  `engine/injection/` (Feature 6's regex-based taint is good enough for "which id picks the record" but not for
  "is this exact piece of the SQL text protected"). Both read the same sources.
- Flows store only what is reported (unsafe / weak_check / unknown), not the sanitized ones: the JSON stays small.
- Same request values reaching several sinks of one kind on one route (`db.exec(q)` then `db.prepare(q)`) become one
  finding with the other lines in `also_in`.
- What a database or `fetch` returns is not request data (it is the app's own data); without this, OopsSec's
  vulnerability page (`fetch` -> `getMarkdownContent`) was a false alarm.
- `request.url`'s origin / host is the server's own address, not a request value (subscription-payments'
  `${requestUrl.origin}/account` redirect).
- Earlier features: no behaviour change. Only Feature 6's files changed (imports from `engine/taint/`).

**Results**
- Answer keys (`pytest -m network`, 7 apps, all pass):
  - OopsSec: must flag sql x4 (orders/search, products/search, tracking, admin/reviews), path (files), ssrf x2
    (support, ai-assistant through two helpers), xxe (import-order); must not flag uploads, admin product image,
    monitoring/logs, the vcs redirect; the documented client-side redirect (LoginForm.tsx:37) is found in the map's
    "Browser code" section. 12 / 12 documented cases.
  - Juice Shop: sql (login, search), nosql (`$where` in product reviews and track-order, operator injection in
    PATCH reviews), ssrf (profile image url), xxe (file-upload, through the `handleXmlUpload` middleware and
    `lib/xml.ts`), redirect (`/redirect`, medium needs-triage: `isRedirectAllowed` uses `includes()`). Must not
    flag: captcha, the profile redirects, the profile image paths. Also flagged (real, not in the key): `POST
    /rest/products/reviews` ("like") uses `{ _id: req.body.id }` the same way.
  - NodeGoat: code (contributions eval), nosql (allocations `$where` through the DAO callback helper), ssrf
    (research), redirect (learn). Also flagged: `POST /login` (`usersDAO.validateLogin` -> `findOne({ userName })`
    takes the body value as-is: operator injection; real, not in the tutorial).
  - FastAPI template, vercel/chatbot, taxonomy, subscription-payments: **zero** injection findings.
- Fresh apps (`../verify-f7/`, answers written first): fastapi-tools 16/16 rows, 9/9 findings; next-shop 14/14 +
  the client-side row, 9/9; express-mongo 14/14, 8/8. All on the first run.
- Tests: 104 new in `tests/test_injection.py`. Full suite 972 passed + 1 skipped; network 12 passed; ruff,
  mypy --strict, lint-imports (3 kept) clean.
- Speed (extra time for the injection pass, best of two): OopsSec +0.76 s, Juice Shop +0.50 s, chatbot +0.13 s,
  NodeGoat and the FastAPI template +0.04 s, WorldMonitor +0.0 s (map 1.8 s).

**Known misses (honest list)**
- The three expected misses: Juice Shop's B2B order (`notevil` in a vm sandbox), Juice Shop's local file read via
  `res.render(..., {...req.body})`, and anything needing data followed through the database (second-order).
- Juice Shop's `/ftp/:file`, `/encryptionkeys/:file`, `/support/logs/:file` are `app.use` mounts, which the code
  map doesn't list as routes, so they can't be labelled either way.
- Sinks reached through more than 3 helper levels, dynamic property access (`obj[name](x)`), class methods called
  through `this.` on an instance we can't resolve, and HTTP clients created with `axios.create()` under another name
  are not followed.
- Checks are recognised by shape (allowlist, equality, anchored regex, `..` refusal, `startsWith`, helper names like
  `isAllowed`). A home-made check with another shape is not trusted: the flow is still reported (fail closed). A
  denylist is never trusted.
- Python: Flask / Django are not covered (FastAPI only, as the code map); `requests.Session()` objects held under
  unusual names are missed.
