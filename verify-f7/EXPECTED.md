# Feature 7: fresh-app verification (expected answers, written BEFORE the first run)

Three small apps the scanner has never seen, written 10 Dec (overnight run) for this check: one FastAPI, one Next.js
(App Router + Prisma), one Express + Mongoose. Each row is what a person reading the code says. `make_apps.py`
writes them. After the run, the "Result" section at the bottom records what the scanner said.

INPUT column values: CMD, CODE, SQL, NOSQL, XXE, PATH, SSRF, REDIR (`?` after it = only behind a check that can be
bypassed, needs triage), `-` = nothing found. Severities: command/code critical, sql/nosql/path/ssrf/xxe high,
redirect medium (§11 Q2).

## App A: `fastapi-tools` (FastAPI)

| Route | INPUT | Expected finding |
|---|---|---|
| GET /items/search | SQL | `injection.sql` high: `q: str` in `text(f"... LIKE '%{q}%'")` |
| GET /items/by-id/{item_id} | - | none: `item_id: int` |
| GET /items/sorted | - | none: `sort` refused unless in SORTS |
| GET /reports/legacy | SQL | `injection.sql` high: `cursor.execute("... '%s'" % name)` |
| GET /notes/search | SQL | `injection.sql` high through `crud.find_notes` (helper followed) |
| GET /export | - | none: `kind: Literal["csv", "json"]` |
| POST /tools/ping | CMD | `injection.command` critical: `subprocess.run(f"ping ... {body.host}", shell=True)` |
| POST /tools/convert | - | none: argument list, no shell |
| GET /files/{name} | PATH | `injection.path` high: `FileResponse(os.path.join(UPLOAD_DIR, name))` |
| GET /files/safe/{name} | - | none: `os.path.basename` |
| GET /preview | SSRF | `injection.ssrf` high: `httpx.get(url)` |
| GET /weather | - | none: fixed host `https://api.weather.example.com/v1/{city}` |
| GET /go | REDIR | `injection.redirect` medium: `RedirectResponse(next)` |
| GET /go/settings | - | none: `/settings/{tab}` |
| POST /calc | CODE | `injection.code` critical: `eval(body.expr)` |
| POST /import | CODE | `injection.code` critical: `yaml.load(await request.body())` without SafeLoader |

Expected findings: 9 (sql 3, command 1, path 1, ssrf 1, redirect 1, code 2). Scan exit code 1 (BLOCK).

## App B: `next-shop` (Next.js 15 App Router, Prisma)

| Route | INPUT | Expected finding |
|---|---|---|
| GET /api/products/search | SQL | `injection.sql` high: `$queryRawUnsafe` with `q` from searchParams |
| GET /api/products | - | none: tagged `$queryRaw` |
| POST /api/track | SQL | `injection.sql` high: `x-forwarded-for` header into `$executeRawUnsafe` |
| POST /api/export | CMD | `injection.command` critical: `exec(\`zip ... ${body.folder}\`)` |
| GET /api/avatar | PATH | `injection.path` high: `readFile(join(cwd, "avatars", file))` |
| GET /api/avatar-safe | - | none: `basename` |
| POST /api/preview | SSRF | `injection.ssrf` high: `fetch(url)` from the JSON body |
| GET /api/rates | - | none: `${RATES_API}/latest?...` (constant origin) |
| POST /api/calc | - | none: zod `z.number()` / `z.enum` before `eval` |
| GET /auth/callback | REDIR | `injection.redirect` medium: `new URL(next, request.url)` (an absolute `next` wins) |
| GET /auth/done | - | none: `new URL(\`/dashboard/${tab}\`, request.url)` |
| action runReport | CMD | `injection.command` critical: Server Action argument into `exec` |
| action goBack | - | none: a Server Action redirect only moves the caller |
| page /go | REDIR | `injection.redirect` medium: `redirect(to)` from `searchParams` |
| client app/login/LoginForm.tsx | (Browser code section) | `injection.redirect` medium, client-side: `window.location.href = next` |
| client app/account/Back.tsx | - | none: `startsWith("/") && !startsWith("//")` |

Expected findings: 9 (sql 2, command 2, path 1, ssrf 1, redirect 2 + 1 client-side). Exit code 1.

## App C: `express-mongo` (Express + Mongoose)

| Route | INPUT | Expected finding |
|---|---|---|
| POST /login | NOSQL | `injection.nosql` high: `User.findOne({ email: req.body.email, password: req.body.password })` |
| POST /login-safe | - | none: `String(...)` on both |
| GET /users/:id | - | none: `findById(req.params.id)` |
| GET /products | NOSQL | `injection.nosql` high: `$where` built from `req.query.max` |
| GET /products/cheap | - | none: `Number(req.query.max)` |
| GET /download | PATH | `injection.path` high: `res.download(path.join(__dirname, 'files', req.query.name))` |
| GET /download-safe | - | none: refuses `..` and `/` |
| GET /logs/:file | PATH | `injection.path` high: `createReadStream('logs/' + req.params.file)` (Express decodes %2F) |
| GET /redirect | REDIR | `injection.redirect` medium |
| GET /redirect-weak | REDIR? | `injection.redirect` medium, needs triage: only `startsWith('/')` |
| GET /redirect-ok | - | none: `startsWith('/') && !startsWith('//')` |
| POST /hooks/test | SSRF | `injection.ssrf` high: `axios.post(req.body.callbackUrl, ...)` |
| GET /stock | - | none: fixed host |
| POST /admin/eval | CODE | `injection.code` critical, admin-only route (text says only admins can reach it) |

Expected findings: 8 (nosql 2, path 2, redirect 2 of which one needs triage, ssrf 1, code 1). Exit code 1.

## Result (first run, 10 Dec, overnight)

Run with `scanner map` and `scanner scan --checks routes --json` on the three generated apps, after this file was
written and before any change to the scanner for them.

| App | Rows matching the table | Injection findings (expected) | Exit code |
|---|---|---|---|
| fastapi-tools | 16 / 16 | 9 (9): sql 3, command 1, code 2, path 1, ssrf 1, redirect 1 | 1 |
| next-shop | 14 / 14 routes + the client-side row | 9 (9): sql 2, command 2, path 1, ssrf 1, redirect 2 + 1 client-side | 1 |
| express-mongo | 14 / 14 | 8 (8): nosql 2, path 2, redirect 2 (one needs triage), ssrf 1, code 1 | 1 |

Every row matched on the first run; no scanner change was needed for these apps. `POST /admin/eval` shows AUTH
`role` and the finding says only admins can reach it, at the same (critical) severity.
