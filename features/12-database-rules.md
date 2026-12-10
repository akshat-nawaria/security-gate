# Feature 12: database access rules (Supabase row-level security, Firebase rules)

*Design written 10 Dec 2026 (deploy day). Per `PLAN-TODAY.md` and `DECISIONS-TODAY.md` #2, today's plan is the
approval: decisions below take the recommendation, each listed in §8 so the user can overrule it.*

## 1. The problem

Apps built on Supabase or Firebase talk to the database **straight from the browser**. The browser holds a public
key (Supabase's anon key, Firebase's config) by design; the only thing between a visitor and every row is the
database's own access rules:

- **Supabase:** every table in the `public` schema is served by the Data API. Without
  `alter table ... enable row level security`, anyone holding the anon key (everyone: it ships in the bundle) can
  read, change and delete every row. With RLS on, a policy `using (true)` opens it again.
- **Firebase:** `firestore.rules`, `database.rules.json`, `storage.rules`. The console's "test mode" rule
  (`allow read, write: if request.time < timestamp.date(...)`) lets anyone read and write everything until that
  date, and many AI-built apps ship it.

This is the headline bug of the blueprint's demo: *"your database lets anyone read every customer's orders"*.

## 2. What it reads (static only, never connects to a database)

| Source | What |
|---|---|
| `*.sql` (Supabase migrations, `schema.sql`, seed files) | `create table`, `alter table ... enable/disable row level security`, `drop table`, `create policy` |
| `firestore.rules`, `storage.rules` | `allow <ops>: if <cond>;` and bare `allow <ops>;` |
| `database.rules.json` (Realtime Database) | `".read"` / `".write"` set to `true` |
| Browser code and env | `createClient(` from `@supabase/*` in client files; `NEXT_PUBLIC_/VITE_ SUPABASE_URL/ANON_KEY` references: the attack path |

**Is it a Supabase project?** A `supabase/` folder, an `@supabase/*` dependency, a `supabase` Python dependency, or
a `SUPABASE_URL` reference. Plain Postgres apps get no RLS findings: there, the database isn't reachable from the
browser.

SQL is read as text: comments and `$$...$$` function bodies are removed, statements split on `;`, files applied in
path order (migrations are named by date), so a table created in one migration and secured in a later one is
secure. Only the `public` schema counts (`auth.`, `storage.`, `private.` tables are not served).

## 3. Rules (check `database`)

| Rule | When | Severity |
|---|---|---|
| `db.rls_disabled` | Supabase project, a `public` table whose final state has RLS off | **critical** if the table holds people's data (an owner column such as `user_id`, or columns like `email`, `phone`, `address`, `password`); otherwise **high** |
| `db.policy_open` | `create policy` with `using (true)` / `with check (true)` for everyone (no `to`, `to public`, `to anon`) or for any signed-in user (`to authenticated`) | `for all/update/delete`: **critical**. `for select` on a table with people's data: **high**. `for insert` only: **medium**, needs triage (a sign-up or contact form may be meant to accept anyone). `select using (true)` on a table without people's data (products, posts): **no finding** (public catalogue) |
| `db.firebase_open` | Firestore/Storage `allow write` (or read+write) with `if true` / no condition / the test-mode date rule; RTDB `".write": true` | **critical** |
| `db.firebase_open` (read) | `allow read: if true` / RTDB `".read": true` | **high**; needs triage when the matched path is named like public content (`products`, `posts`, `public` ...) |

Each finding names the table (or rules path), the exact statement and line, and, when found, where the browser
gets the key: *"the anon key ships in `src/lib/supabase.ts:4`; anyone can call
`supabase.from('profiles').select('*')` and get every row"*. Fix text gives the exact SQL / rule to write.

CVSS 3.1 (Feature 10, `PR:N`: anyone with the public key):
`rls_disabled` personal `C:H/I:H/A:N` (9.1), other `C:L/I:L/A:N` (6.5); `policy_open` write `C:H/I:H/A:N`, read
`C:H/I:N/A:N` (7.5), insert `C:N/I:L/A:N`; `firebase_open` write `C:H/I:H/A:N`, read `C:H/I:N/A:N`.

## 4. What must stay quiet (false-positive control)

- RLS enabled with owner policies (`using (auth.uid() = user_id)`), or enabled with no policy (deny all).
- `select using (true)` on catalogue tables: Vercel's `nextjs-subscription-payments` (an answer-key app) does this
  for `products` and `prices` on purpose.
- Tables outside `public`; plain Postgres projects; SQL in test fixtures.
- Firebase rules that check `request.auth`, ownership (`request.auth.uid == userId`), or `false`.

## 5. Testing

1. **Unit tests** for the SQL reader (comments, `$$` bodies, quoted names, schema prefixes, migration order,
   `disable`, `drop`) and the Firebase readers.
2. **Fresh test apps** in `verify-f12/` with the answers written in `EXPECTED.md` **before** the first run:
   a Supabase Next.js app (every rule plus every quiet case), a Firebase app (test mode, open read, safe rules), and
   a plain Postgres app (must be silent).
3. **Answer keys (network tests):** `nextjs-subscription-payments` must stay silent; all seven keep passing.
4. **VulnCart:** v1 gets a Supabase chat-history table with RLS off and the anon key in the bundle (the demo's
   headline finding); v2 enables RLS with an owner policy and must still PASS.
5. **The website:** a new "Database rules" step in the live timeline; redeploy and re-run the live test.

## 6. Out of scope (said openly)

- Connecting to the database to prove the exposure (the blueprint's "live proof", counts only). That needs the
  user's own project and consent: a later, opt-in feature.
- Policies whose condition is a function we can't read (`using (is_member(org_id))`): trusted, not flagged.
- Supabase Storage bucket policies, Postgres `grant`s to `anon`, MongoDB Atlas / other hosted databases.

## 7. Where the code goes

`engine/dbrules/` (pure: text in, facts out): `sql.py`, `firebase.py`. `engine/checks/database.py` (facts →
findings). `runner/routes_check.py` gets `run_database`; `runner/scan.py` adds the check and the `database`
progress step; the web UI gets the step label and check name.

## 8. Decisions taken for the user (overrule any)

1. Its own check, `--checks database`, like `auth` and `config`.
2. `select using (true)` on a table with no people's data is not reported at all (not even info).
3. Insert-only open policies are medium and need triage (never block).
4. Firestore open **read** on public-looking paths needs triage; everything else open is high or critical.
5. No live database connection in this feature.

## 9. Build notes (10 Dec 2026)

**Built:** `engine/dbrules/sql.py`, `engine/dbrules/firebase.py`, `engine/checks/database.py`,
`runner/database_check.py`; `database` added to `ALL_CHECKS`, the live timeline step and the UI labels; CVSS vectors
for the three rules. Tests: `tests/test_database.py` (17), VulnCart and CVSS tables updated.

**Fresh test apps (`verify-f12/`, answers written first):** every row of `EXPECTED.md` matched after two fixes:
1. Firestore `match` paths were cut at the first `{` (`/databases/{database}/...`), so every path showed as `/` and
   the "public-looking path → needs triage" note was lost on `/products`. The path is now read up to the space.
2. No CVSS scores for the new rules (vectors added; the vector table test covers them).
Plus a cosmetic one: the CLI CHECK column was exactly as wide as "database"; widened.

**Answer keys:** all seven still pass. `vercel/nextjs-subscription-payments` (a real Supabase app) is silent, and
for the right reason: it reads all 5 tables with RLS on, and its two `using (true)` policies are on `products` and
`prices` (no people's data). Checking it found a real flaw: the "browser gets the key here" link pointed at a
server route (`app/auth/callback/route.ts`) because the project's own helper is also called `createClient()`, and
the real browser client `createBrowserClient<Database>(` was missed because of the TypeScript type parameter.
Fixed (server files skipped, type parameters allowed) with a regression test copying that layout.

**VulnCart:** v1 now stores the AI chat history in Supabase with RLS off (critical, CVSS 9.1, linked to
`frontend/src/supabase.js:4`): 16 blocking. v2 enables RLS with "own messages" policies and still PASSes.
