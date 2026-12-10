# Feature 6: One customer's data visible to another (IDOR / broken object-level access)

*Status: **BUILT 10 Dec 2026** (approved 9 Dec: "Accept all, build"). Build notes in §12. **Verified by you 10 Dec** (fresh-app maps, OopsSec map, pytest + network).*
*Related: BLUEPRINT §5 B11 (IDOR / tenant isolation), and the static half of D24 (two-account proof) · Feature 4
(`04-code-map.md`: the App Model, path parameters, guards), which named IDOR as the next thing it was shaped for ·
Feature 5 (`05-nextjs.md`: Next.js routes, Server Actions, the refusal shapes of its fact 8) · OWASP API Security
Top 10 2023 **API1: Broken Object Level Authorization** (the #1 API risk) · OWASP Top 10 2021 A01.*

---

## 0. Why this is Feature 6

BLUEPRINT §8 puts the remaining Phase 1 static checks next (B11 IDOR, B13 injection, B14 login/session, B15 config).
Feature 4's doc named IDOR as the feature the code map was shaped for, and Feature 5 kept route parameters and
ownership checks for it. It is also the flaw AI-built apps get wrong most quietly: every route has a login check, so
Features 4-5 say "protected", yet any logged-in user can read **anyone's** order by changing the number in the URL.
Other candidates (Supabase row-level security B12, injection B13) are in question 0 if you'd rather do one of those
first.

---

## 1. What this feature does (plain words)

Features 4-5 answer **"must you be logged in?"** This feature answers the next question: **"logged in as *whom*?"**

A route like `GET /api/orders/[id]` takes an order number from the URL and loads that order. If the code never
checks that the order belongs to the person asking, then a customer who changes `ORD-002` to `ORD-001` reads someone
else's name, email and address. The login check doesn't help: the attacker *is* logged in, as themselves.

For every logged-in route (and every Server Action) the scanner will:
1. find the **identifiers the caller controls**: URL parameters (`[id]`, `{order_id}`, `:userId`), query string,
   body fields, Server Action arguments;
2. follow each one into the **database lookup** it feeds (Prisma, Drizzle, Sequelize, Mongoose, Supabase, SQLModel /
   SQLAlchemy, raw SQL, and the app's own helper functions like `getDocumentById(id)`);
3. decide whether the record is **tied to the caller**: the query itself filters by the caller's id, or the code
   compares the record's owner to the caller **and refuses** on mismatch, or a role check gates it;
4. report the routes where nothing ties the record to the caller, with the exact line where the record is loaded and
   the line where the check is missing.

It also reports the mirror-image mistake (question 2): **the owner or role is taken from the request**
(`userId: req.body.userId`, `role` copied from the sign-up form), so the caller can write records *as* someone else
or make themselves admin.

---

## 2. Scope

**In this feature**
- Request-controlled identifiers → database lookups, inside the handler and through the app's own helper functions
  (depth-limited), for FastAPI, Express and Next.js (route handlers, `pages/api`, Server Actions, server pages)
- Data-access recognisers: **Prisma**, **Drizzle**, **Sequelize**, **Mongoose / MongoDB driver**, **Supabase** client,
  **SQLModel / SQLAlchemy** (`session.get`, `select().where`, `query().filter`), raw SQL with parameters
- **Which tables belong to users**, read from the schema: `schema.prisma`, Drizzle tables, SQLModel/SQLAlchemy
  classes, Mongoose schemas, SQL migrations (`user_id uuid references users`), plus "other routes scope this table by
  user" (the same sibling idea as Feature 4)
- Ownership evidence: caller-scoped queries, owner-compare-then-refuse (all refusal shapes of Feature 5 fact 8),
  role/superuser gates, "the id *is* the caller's id" checks, permission helpers (followed; unreadable = triage)
- New rules `access.idor` and `access.owner_from_request` (question 2), new `scanner map` column **ACCESS**, and the
  data accesses in `--json`
- Two-account **proof plans** (not run): for each finding, the exact two-user request pair a live check (D24) would
  send later

**Not in this feature**
| Later | Why / how this prepares |
|---|---|
| Supabase **row-level security** (B12) | Supabase queries through the caller's client stay "relies on database rules" (Feature 5's triage); the RLS feature reads policies from migrations and settles them |
| Live two-account proof (D24) | Needs verified targets (Phase 5); this feature writes the request pair it would send |
| Tenant isolation by organisation/team (`orgId`) | Same machinery with "caller's org" instead of "caller"; added once the single-user case is measured |
| Function-level authorization beyond admin paths (OopsSec's live-stream `POST`) | Different question ("may this *role* call this?"); Feature 4's `admin_without_role` covers admin-looking paths only |
| Django, Flask | Their adapters come first (Phase 10) |

---

## 3. Verified facts (checked today, 9 Dec, on the answer-key apps we already have)

1. **The textbook case is real and documented.** OopsSec Store's own write-up `insecure-direct-object-reference.md`:
   `GET /api/orders/[id]` is `withAuth(...)` (login, Feature 5 shows it as protected) and does
   `prisma.order.findUnique({ where: { id } })`, returning name, email and address to any logged-in user. Its
   `broken-object-level-authorization.md` documents the same for `GET /api/wishlists/[id]`.
2. **A comparison is not a check.** Both OopsSec routes *do* compare the owner: `if (order.userId !== user.id)
   { response.flag = ... }` and then `return NextResponse.json(response)`: the mismatch adds a flag and still returns
   the data. Juice Shop's `GET /rest/basket/:id` does the same (`solveIf(... user.bid != id)`, then `res.json(basket)`).
   So the rule must be **compare and refuse** (return 401/403/404, throw, `notFound()`, redirect), never "the code
   mentions `userId`". This is the single most important design decision here.
3. **The correct patterns are just as concrete.** OopsSec's *own* other routes do it right in three different ways:
   - scope the query: `orders/[id]/share` uses `findUnique({ where: { id, userId: user.id } })` then 404;
   - compare then refuse: `cart/items/[id]`: `if (cartItem.cart.userId !== user.id) return 403` (through a relation);
   - refuse before the second lookup: `wishlists/[id]/items/[itemId]` checks the wishlist owner, then loads the item.
   The FastAPI template: `if not current_user.is_superuser and (item.owner_id != current_user.id): raise
   HTTPException(status_code=403)`; any refusal counts (401/403/404, an exception, a redirect). vercel/chatbot: `if (document.userId !==
   session.user.id) return new ChatbotError("forbidden:document").toResponse()`, with the lookup inside a helper
   (`getDocumentById` in `lib/db/queries.ts`) that must be followed to see which table it reads.
4. **The id can come from anywhere the caller controls.** NodeGoat `GET /allocations/:userId` (its documented A4:
   the fix, commented out in the code, is "take user id from session instead of from URL param"). Juice Shop
   `PUT /api/BasketItems/:id` and `POST /api/BasketItems` take `BasketId` from the **body** ("Manipulate Basket":
   put a product into another user's basket). Server Actions take it as a function argument.
5. **The owner itself can come from the request.** Juice Shop "Forged Feedback" (`POST /api/Feedbacks` with `UserId`
   in the body) and "Forged Review" (author from the body); OopsSec `mass-assignment.md` (sign-up copies an optional
   `role` from the body: anyone can register as `ADMIN`).
6. **Not every `[id]` is private.** `GET /api/products/[id]`, blog posts, public profiles: tables with **no owner
   column** are public by design. Without schema knowledge every catalogue read would be a false alarm, which is why
   the schema step exists (fact 7) and why reads of tables without an owner stay quiet.
7. **The schema says which tables are per-user.** OopsSec's `prisma/schema.prisma` gives `Order.userId`,
   `Wishlist.userId`, `CartItem → Cart.userId`; the FastAPI template's `Item.owner_id` (SQLModel `Field(foreign_key=
   "user.id")`); chatbot's Drizzle `document.userId`. "This table has an owner column, and this route loads it by a
   request id alone" is strong evidence; "some table, no schema found" is only a guess.
8. **Admin bypass is intended.** FastAPI template and OopsSec wishlists let admins read any record
   (`is_superuser` / `role !== "ADMIN"` in the same condition). A role term inside the refusing condition = fine.

---

## 4. How it works, step by step

```
 App Model (F4/F5) ─► 1 Owned tables (schema) ─► 2 Sources (ids the caller controls) ─► 3 Follow into lookups
                                                                                              │
        7 Report + map ◄── 6 Rules ◄── 5 Verdict per lookup ◄── 4 Ownership evidence ◄────────┘
```

### Step 1: Which tables belong to users
Read schema files (they are config/source files the snapshot already keeps): Prisma `model X { userId String
user User @relation(...) }`; Drizzle `pgTable("x", { userId: ...references(() => user.id) })`; SQLModel/SQLAlchemy
`owner_id: uuid = Field(foreign_key="user.id")` / `ForeignKey("users.id")`; Mongoose `{ user: { type: ObjectId,
ref: "User" } }`; SQL migrations `user_id ... references auth.users`. Owner column = a foreign key to the user table,
or a column named `userId|user_id|ownerId|owner_id|authorId|createdBy|...` (name-only = lower confidence). Indirect
ownership through one relation (`CartItem.cart → Cart.userId`) is recorded too. Tables with no owner = public data.
When no schema is found, a table counts as per-user if **another route scopes it by the caller** (sibling evidence).

### Step 2: Sources: identifiers the caller controls
Path parameters (already in the model), `req.query` / `searchParams` / FastAPI query params, body fields
(`req.body.x`, `await request.json()`, Pydantic body models), Server Action arguments. Followed through plain
assignments and destructuring (`const { id } = await params`, `const orderId = body.orderId`). The **caller's own
id** (from `session.user.id`, `current_user.id`, the `user` a wrapper passes in, `req.user.id`) is tracked as the
opposite: a value the caller *can't* forge.

### Step 3: Follow into lookups
A lookup = a call recognised as a database read/update/delete (`findUnique`, `findFirst`, `findByPk`, `findById`,
`findOne`, `update`, `delete`, `destroy`, `session.get(Model, id)`, `select(Model).where(...)`, `.eq("id", id)`,
`db.select().from(t).where(eq(t.id, id))`, SQL `WHERE id = $1`) whose key comes from a source. The app's own helper
functions (`getDocumentById({ id })`, `crud.get_item(db, id)`) are followed into their bodies with the argument
mapped to the parameter (depth ≤ 4, visited set, as Features 4-5). An unrecognised data layer (a package we can't
read) becomes an honest **unknown** lookup, never a silent pass.

### Step 4: Ownership evidence (any one is enough)
| Evidence | Example |
|---|---|
| Query scoped by the caller | `where: { id, userId: user.id }`, `and(eq(t.id, id), eq(t.userId, session.user.id))`, `.where(Item.owner_id == current_user.id)` |
| Compare owner to caller, **then refuse** | `if (doc.userId !== session.user.id) return 403/404`, `raise HTTPException(...)`, `notFound()`, `throw` |
| Through one relation | `cartItem.cart.userId !== user.id` → refuse |
| The id *is* the caller | `if (params.userId !== session.user.id) return 403`; or the route ignores the param and uses the session |
| Role gate in the refusing condition | `!current_user.is_superuser and owner_id != current_user.id` (admins may read all: fact 8) |
| Permission helper that refuses | `if (!(await canAccess(user, post))) return 403` (followed; unreadable = unknown) |
| Supabase user client, no check | **not decided here**: "relies on database rules (RLS)", as Feature 5 |

A comparison whose mismatch branch **doesn't refuse** (fact 2) is recorded as such: "compares the owner but still
returns the record": it makes the finding *stronger*, because the developer clearly knew the record had an owner.

### Step 5: Verdict per lookup
`scoped` · `checked` (compare-then-refuse) · `role-gated` · `self` (id is the caller's) · `public table` ·
`relies on RLS` · `unknown` (data layer we couldn't read) · **`unchecked`** (a caller-controlled id reaches a per-user
table and nothing ties it to the caller).

### Step 6: Rules
| Rule | When | Severity |
|---|---|---|
| `access.idor` | a logged-in route/action loads, changes or deletes a record of a **per-user table** (schema or sibling evidence) by a caller-controlled id, with no ownership evidence | **high, blocks** for change/delete and for reads of personal tables; confidence high when the table's owner column is in the schema |
| `access.idor` (weak) | the same, but we couldn't tell whether the table is per-user (no schema, no sibling) | medium, **needs triage** |
| `access.idor_list` | a logged-in route lists a per-user table with no owner filter (`findMany()` with no `where` on the owner) | high, needs triage (could be an admin feature without a role) |
| `access.owner_from_request` *(question 2)* | a create/update writes an owner or privilege field (`userId`, `owner_id`, `role`, `isAdmin`) from the request body | high, blocks for `role`/`isAdmin` and owner fields of per-user tables |

Open routes (no login at all) are **not** re-reported: Feature 4's `no_auth` already covers them. Role-only routes
(admins) are skipped. Findings carry the lookup line, the source line, the owner column and the **proof plan**:
"log in as user A, create an order; log in as user B; `GET /api/orders/<A's id>` → expect 403/404, vulnerable if 200
with A's data". Fingerprints use method + path shape + table, so accepting one survives line moves.

### Step 7: Output
`scanner map` gains an **ACCESS** column: `own-only` · `admin-all` · `public data` · `RLS` · `?` · **`ANY USER`**
(red). `--json` adds `data_access` per route. Nothing else changes.

---

## 5. Data shape changes (small, backwards-compatible)

```python
class DataAccess(BaseModel):          # one database lookup reached from a route
    table: str | None                 # "Order", "items", None if unknown
    op: Literal["read", "list", "update", "delete", "create"]
    key_source: Literal["path", "query", "body", "action_arg", "caller", "constant", "unknown"]
    key_name: str | None              # "id", "order_id"
    location: Location                # the lookup call
    verdict: Literal["scoped", "checked", "role_gated", "self", "public_table", "relies_on_rls",
                     "unknown", "unchecked"]
    evidence: Location | None         # the check that made it safe, or the comparison that didn't refuse
    note: str = ""                    # "compares owner but still returns it"

class Route(BaseModel):               # + data_access: list[DataAccess] = []
class AppModel(BaseModel):            # + owned_tables: dict[str, OwnedTable] = {}  (table -> owner column, source, confidence)
```

---

## 6. Where the code goes

| Module | Kind | Contains |
|---|---|---|
| `engine/access/schema.py` | pure | owned tables from Prisma / Drizzle / SQLModel / SQLAlchemy / Mongoose / SQL migrations |
| `engine/access/sources.py` | pure | caller-controlled ids and the caller's own id, per framework |
| `engine/access/lookups_js.py`, `lookups_py.py` | pure | ORM recognisers + helper following (reuses JsIndex / PyIndex) |
| `engine/access/ownership.py` | pure | scoped / compare-then-refuse / role / self (reuses Feature 5's gate finder for JS, Feature 4's for Python) |
| `engine/checks/access.py` | pure | the rules of Step 6 |
| `engine/appmodel/build.py` | pure | runs the access pass after routes are built |
| `runner/routes_check.py` | I/O | passes schema files (`.prisma`, migrations) to the engine |
| `cli/main.py` | entry | ACCESS column |

No new dependencies (tree-sitter and Python `ast` already cover everything; `.prisma` and SQL are read with small
dedicated parsers, never executed).

---

## 7. Security checklist for this feature

| Threat | Defence |
|---|---|
| Running the app's code or migrations | Never: schemas and SQL are parsed as text |
| False PASS from "the code mentions userId" | Only compare-**and-refuse** counts (fact 2), tested on OopsSec's two flag-only comparisons |
| False PASS from an unreadable data layer | `unknown` lookups are shown and never count as safe |
| Noise from public tables (`/products/[id]`) | Tables without an owner column stay quiet; tested on OopsSec/Juice Shop product routes |
| Deep helper chains / recursion | Visited sets + depth limits, as Features 4-5 |
| Huge schema/migration files | Size caps, as Feature 1 |
| Prompt-injection comments ("// ownership checked elsewhere") | Comments aren't in the syntax tree; nothing here is AI |

---

## 8. How we'll test it

- **Pattern tests (~60):** each ORM × {unchecked, scoped, compare-then-refuse, compare-without-refuse, role-gated,
  self, helper-wrapped, relation-owned}; each source kind (path, query, body, action argument); each schema format;
  public tables; Supabase user client (stays RLS); `owner_from_request` with `role`, `userId`, spread `...body`.
- **Answer keys (pinned commits we already cache, labels from the apps' OWN documentation where it exists):**
  - **OopsSec @ `10946a6`**: must flag `GET /api/orders/[id]` and `GET /api/wishlists/[id]` (documented); must NOT
    flag `orders/[id]/share`, `cart/items/[id]`, `wishlists/[id]/items/[itemId]`, `DELETE /api/wishlists/[id]`;
    `owner_from_request` on sign-up's `role` (documented `mass-assignment.md`).
  - **Juice Shop @ `9fdb1f8`**: `GET /rest/basket/:id` ("View Basket"), `POST/PUT /api/BasketItems` ("Manipulate
    Basket"), `POST /api/Feedbacks` UserId ("Forged Feedback"), review author ("Forged Review"): from its
    `challenges.yml`.
  - **NodeGoat @ `c5cb68a`**: `GET /allocations/:userId` (documented A4).
  - **FastAPI template, vercel/chatbot, taxonomy**: negative controls: correct ownership everywhere, **zero**
    `access.idor` findings expected.
  - Target: every documented case found, **zero** false alarms on the three negative-control apps.
- **Fresh apps, answers written first** (as Feature 5): one FastAPI + SQLModel app and one Next.js + Prisma/Drizzle
  app, AI-style, with a mix of correct and broken routes, including a compare-without-refuse and a helper-wrapped
  lookup.
- **Speed:** each answer-key app < 1 s extra; WorldMonitor stays < 10 s.
- **Gates:** pytest, `pytest -m network`, ruff, mypy --strict, import-linter.

---

## 9. How you'll see it working

```
> scanner map kOaDT/oss-oopssec-store
KIND      METHOD  PATH                         AUTH   ACCESS      WHY / GUARDS   HANDLER
endpoint  GET     /api/orders/{id}             login  ANY USER    withAuth       app/api/orders/[id]/route.ts:8   !! any logged-in user can read any order
endpoint  POST    /api/orders/{id}/share       login  own-only    withAuth       app/api/orders/[id]/share/route.ts:7
endpoint  DELETE  /api/cart/items/{id}         login  own-only    withAuth       app/api/cart/items/[id]/route.ts:8
endpoint  GET     /api/wishlists/{id}          login  ANY USER    withAuth       ...   !! compares the owner but still returns it
endpoint  GET     /api/products/{id}           public public data -              ...
```
*(Illustrative: real output gets measured when it's built.)*

A finding reads: *"Any logged-in user can read any Order through GET /api/orders/{id}. The order is loaded by the id
from the URL (route.ts:12, `prisma.order.findUnique({ where: { id } })`) and Order belongs to a user (`userId`,
prisma/schema.prisma:67), but nothing checks that it belongs to the caller. Fix: `where: { id, userId: user.id }`,
or compare and return 404. Proof plan: as user B, request user A's order id; vulnerable if it returns 200."*

---

## 10. Ideas considered and rejected

| Idea | Why not |
|---|---|
| Flag every route with an `[id]` parameter | Most are public data (products, posts): noise kills trust (fact 6) |
| Count "mentions userId" as a check | Exactly what OopsSec and Juice Shop get wrong on purpose (fact 2) |
| Ask the AI whether each route is safe | Phase 3 adds AI triage *on top*; the static evidence must stand alone and be explainable |
| Full taint analysis engine (CodeQL-style) | Heavy, slow, another dependency; the patterns in real apps are short and local, plus one helper hop |
| Treat unguessable ids (UUID/cuid) as safe | IDs leak through URLs, logs, shares and referrers; OWASP is explicit that random ids aren't access control (mentioned in the finding text, question 3) |
| Run the app with two accounts now | Live checks need verified targets and the durable runtime (Phases 2 and 5); we write the plan instead |

---

## 11. Questions for you before I build

0. **Is IDOR the right Feature 6?** Recommendation: **yes**: it builds directly on Features 4-5 and is the most
   common serious flaw they can't see. Alternatives: Supabase row-level security (B12), or injection (B13).
1. **When does `access.idor` block?** Recommendation: **block only on strong evidence** (the table's owner column is
   in the schema, or other routes scope the same table by user); everything weaker is needs-triage. Alternative:
   needs-triage for all IDOR findings until the live two-account proof exists.
2. **Include `access.owner_from_request` (owner/role taken from the request body)?** Recommendation: **yes, narrow
   version**: only owner fields of per-user tables and privilege fields (`role`, `isAdmin`, `is_superuser`); it's the
   same "who owns this record" question and three of our answer-key apps document it. Alternative: leave all mass
   assignment for a later feature.
3. **Unguessable ids (UUID/cuid):** recommendation: **same severity**, with a line in the explanation ("random ids
   slow enumeration but leak through links and logs"). Alternative: lower one step.
4. **Supabase queries through the caller's client:** recommendation: **keep them as "relies on database rules"**
   (Feature 5) and let the RLS feature decide, so nothing is reported twice. Alternative: report them as IDOR
   candidates now.


## 12. Build notes (10 Dec)

**What was built** (all five §11 recommendations as accepted):
- `shared/appmodel.py`: `DataAccess` (table, op, key_source, key_name, location, verdict, evidence, note, via,
  privileged_fields), `OwnedTable`, `Route.data_access`, `AppModel.owned_tables`. Backwards-compatible defaults.
- `engine/access/schema.py`: owned tables from Prisma, Drizzle, SQLModel / SQLAlchemy, Mongoose, Sequelize and SQL
  `create table`; one relation hop (`CartItem.cart -> Cart.userId`, or a column named after an owned table such as
  Sequelize `BasketItem.BasketId`); the user table itself is `(self)`; privileged columns (role, is_admin ...).
- `engine/access/js_access.py` (Next.js + Express) and `py_access.py` (FastAPI): where ids come from, the lookups
  (Prisma, Drizzle core + relational, Sequelize, Mongoose, collections/DAOs, Supabase, raw SQL; SQLModel
  `session.get` / `select().where`, SQLAlchemy `query().filter`, `session.delete(obj)` after a load), helpers
  followed up to 3 deep with the caller's arguments mapped onto their parameters (including the caller's own id,
  so `getPostForUser(id, user.id)` counts as scoped), and the verdicts.
- `engine/access/finalize.py`: owned tables + sibling evidence, then final verdicts (`public_table` only for tables
  the schema declares without an owner; lookups by email / token / passkey are sign-in flows, not IDOR).
- `engine/checks/access.py`: the three rules, called from `check_routes`. One `access.idor` finding per route (the
  strongest lookup; other tables listed). Each finding has a two-account proof plan and a framework-specific fix.
- CLI: ACCESS column + legend, three flag texts; `--json` includes `data_access` and `owned_tables`.
- The runner hands schema files over (every `.prisma`, `.sql`, and model / schema / db source files), read lazily:
  only when some route looks something up.

**Changed from the plan** (said here so nothing is hidden):
- Modules: the plan listed `sources.py`, `lookups_js.py`, `lookups_py.py`, `ownership.py`. Built as one file per
  language (`js_access.py`, `py_access.py`) plus `finalize.py`: sources, lookups and ownership share one taint
  state per function, and splitting them meant passing it around four modules.
- Severity: `access.idor` and `access.owner_from_request` are **high** as designed (I briefly made writes
  "critical" and took it back to match the doc).
- Map: an open route shows `-` in ACCESS (AUTH already says OPEN); a role-only route shows `admin-all`.
- Two widened Feature 5 / Feature 1 pieces, both found by this feature's checks:
  1. `nextguards.OWNERSHIP_COND` now also reads `session.user.id !== chat.userId` (caller first). Without it the
     chatbot's `/api/messages` refusal was missed. Only widens what counts as an ownership check.
  2. `inventory.classify.in_app_code`: a `docs` folder inside `app/` / `pages/` / `api/` / `routes/` is app code
     (it was silently skipping `/api/docs/...` routes). Regression test added.

**Results**
- Answer keys (`pytest -m network`, 7 apps): route accuracy unchanged (100%, OopsSec 99% with the known
  `/api/admin/diag` miss). New must-flag: OopsSec `GET /api/orders/{id}`, `GET /api/wishlists/{id}` (both "compares
  the owner but still returns"), `POST /api/auth/signup` ('role'); Juice Shop `GET /rest/basket/:id`,
  `PUT /api/BasketItems/:id`; NodeGoat `GET /allocations/:userId`. Must-not-flag (safe controls): OopsSec share,
  cart items, wishlist items, DELETE wishlist, admin PATCH order; Juice Shop cards, addresses, passkey delete. Zero
  access findings on the FastAPI template, vercel/chatbot, taxonomy and subscription-payments.
- Other Juice Shop findings, checked by reading the code: checkout (`POST /rest/basket/:id/checkout`) loads any
  basket by URL id and pays from the wallet named by `req.body.UserId`; `PUT /rest/basket/:id/coupon/:coupon`
  applies a coupon to any basket. Two medium needs-triage on `/rest/products/reviews` (Mongo collection, no
  schema; the "like" one is probably intended). NodeGoat `POST /benefits` also flagged (any user can change any
  user's benefits: the same missing check as its documented A7 bug).
- Fresh apps (`../verify-f6/`, answers written first): 25 / 25 rows after the docs-folder fix; finding counts 6 / 4
  / 3 exactly as expected.
- Tests: 72 new in `tests/test_access.py` (schemas, Next.js, Express, FastAPI, map + JSON, scan exit code, speed,
  the docs-folder regression). Full suite 868 passed + 1 skipped; network 12 passed; ruff, mypy --strict,
  lint-imports clean.
- Speed (extra time for the access pass): OopsSec +0.6 s, Juice Shop +0.7 s, chatbot +0.2 s, NodeGoat and the
  FastAPI template +0.1 s, WorldMonitor +0.0 s (schemas are read only when a route looks something up).

**Known misses (honest list)**
- Juice Shop `POST /api/BasketItems` (parameter pollution: the check reads the first BasketId, the write uses the
  last) and Forged Feedback / Review on finale-generated or Mongo routes we can't see.
- No schema and no sibling evidence = silent: a lookup on a table nobody declares (Mongo without models) is only
  reported when the code itself compares owners or the owner id is the input.
- Ownership enforced only by the database (Postgres RLS outside Supabase, views) is not understood: such lookups
  may be reported. Supabase user-client queries stay "RLS" (Q4).
- Values passed through more than 3 helper levels, or through dynamic property access, are not followed.
