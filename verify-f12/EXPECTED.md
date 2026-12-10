# Feature 12: expected results (written before the first scan)

Command: `scanner scan ../verify-f12/<app> --checks database`

## A. `next-supabase-rls` (Supabase + Next.js)

| # | Where | Expected | Why |
|---|---|---|---|
| A1 | `profiles` (20250101000000_init.sql:2) | `db.rls_disabled` **critical** | public table, RLS never enabled, has `email`/`phone` |
| A2 | `messages` policy "Enable all access" | `db.policy_open` **critical** | `for all using (true)`, everyone |
| A3 | `orders` policy "logged in users read orders" | `db.policy_open` **high** | `to authenticated using (true)` on a table with `user_id` |
| A4 | `waitlist` policy "anyone can join" | `db.policy_open` **medium**, needs triage | insert-only `with check (true)` |
| A5 | `app_settings` (20250301000000_secure_invoices.sql) | `db.rls_disabled` **high** | RLS disabled again; no people's data |
| - | `posts` select `using (true)` | none | catalogue: no people's data |
| - | `tasks` owner policy | none | |
| - | `invoices` created without RLS, secured in the next migration | none | migration order |
| - | `private.audit_log` | none | not in `public` |
| - | `fake_table` inside a `$$` function body | none | |
| - | `tmp_import` created then dropped | none | |

Every Supabase finding mentions the browser client at `src/lib/supabase.ts`.
**Totals:** 5 findings (critical 2, high 2, medium 1). Verdict BLOCK.

## B. `firebase-shop`

| # | Where | Expected | Why |
|---|---|---|---|
| B1 | firestore.rules `/products` `allow read: if true` | `db.firebase_open` **high**, needs triage | open read on a public-looking path |
| B2 | firestore.rules `/orders` test-mode date rule | `db.firebase_open` **critical** | anyone reads and writes until the date |
| B3 | firestore.rules `/reviews` `allow create, update: if true` | `db.firebase_open` **critical** | open write |
| B4 | storage.rules `/avatars` `allow read: if true` | `db.firebase_open` **high**, needs triage | `avatars` isn't a public-content word... see note |
| B5 | database.rules.json `chat` `".read": true` | `db.firebase_open` **high** | open read |
| - | `/users/{userId}` owner rule, products admin write, avatars owner write, chat `.write: auth != null` | none | |

Note on B4: avatars are usually meant to be public, but the path name isn't in the public-content list, so the
expected result is **high without triage**. (Recorded honestly; if it comes out differently, that's a finding.)

**Totals:** 5 findings (critical 2, high 3; one of the highs needs triage). Verdict BLOCK.

## C. `firebase-safe` and `express-postgres`

No findings at all. Verdict PASS. (`express-postgres` has tables without RLS, but it isn't a Supabase project.)
