# Feature 6: fresh-app verification (expected answers, written BEFORE the first run)

Three small apps the scanner has never seen, written 10 Dec for this check: one FastAPI, two Next.js (Prisma and
Drizzle). Each row is what a person reading the code says. `make_apps.py` writes them. After the run, the "Result"
section at the bottom records what the scanner said.

ACCESS column values: own-only, admin-all, public, RLS, ?, ANY USER, `-` (no record picked by a request id).

## App A: `fastapi-notes` (FastAPI + SQLModel)

Schema: `Note.owner_id`, `Project.owner_id` -> user.id; `Tag` has no owner; `User.is_admin`.
Input models written the "AI way": `UserSignup` includes `is_admin`, `ProjectCreate` includes `owner_id`.

| Route | AUTH | ACCESS | Expected finding |
|---|---|---|---|
| GET /notes/{note_id} | login | ANY USER | `access.idor` high, blocks (session.get, no check) |
| PUT /notes/{note_id} | login | own-only | none (owner_id != current_user.id -> 403) |
| DELETE /notes/{note_id} | login | ANY USER | `access.idor` "delete", blocks (through crud.delete_note) |
| GET /notes/{note_id}/history | login | ANY USER | `access.idor`, blocks: compares the owner, only logs a warning |
| GET /notes/ | login | - | none (filtered by owner_id == current_user.id) |
| GET /notes-export | login | - | `access.idor_list`, needs triage (select(Note), no owner filter) |
| GET /tags/{tag_id} | login | public | none (Tag has no owner) |
| POST /projects/ | login | - | `access.owner_from_request` (owner_id from ProjectCreate), blocks |
| GET /projects/{project_id} | login | own-only | none (where id AND owner_id == caller) |
| POST /signup | public (sign-up) | - | `access.owner_from_request` (is_admin from UserSignup), blocks |
| GET /admin/notes/{note_id} | role | admin-all | none (superuser dependency) |

## App B: `next-prisma-invoices` (Next.js 15.3, Auth.js, Prisma)

Schema: `Invoice.userId` -> User; `Payment.invoice` -> Invoice (owned through invoice); `Plan` has no owner;
`User.role`.

| Route | AUTH | ACCESS | Expected finding |
|---|---|---|---|
| GET /api/invoices/{id} | login | ANY USER | `access.idor`, blocks |
| PATCH /api/invoices/{id} | login | own-only | none (findFirst where id + userId, then update) |
| DELETE /api/invoices/{id} | login | ANY USER | `access.idor` "delete" via lib/data.ts deleteInvoice, blocks |
| GET /api/invoices | login | - | none (where userId: session.user.id) |
| GET /api/payments/{id} | login | own-only | none (payment.invoice.userId !== session.user.id -> 404) |
| GET /api/plans/{id} | login | public | none |
| POST /api/account | login | - | `access.owner_from_request` 'role' (whole body into user.update), blocks |
| action markPaid | login | ANY USER | `access.idor` (invoice.update by the action's argument), blocks |
| GET /api/admin/invoices/{id} | login (role check in handler) | admin-all | none |

## App C: `next-drizzle-docs` (Next.js 15.3, Clerk auth(), Drizzle)

Schema: `docs.ownerId` references users.id; `comments.docId` references docs.id (owned through the doc).

| Route | AUTH | ACCESS | Expected finding |
|---|---|---|---|
| GET /api/docs/{id} | login | ANY USER | `access.idor`, blocks |
| PUT /api/docs/{id} | login | own-only | none (where and(eq id, eq ownerId userId)) |
| DELETE /api/docs/{id} | login | own-only | none (getDocById, ownerId !== userId -> 403) |
| GET /api/comments/{id} | login | ANY USER | `access.idor`, blocks (comments owned through docs) |
| action renameDoc | login | ANY USER | `access.idor` "change", blocks |

Totals expected: A 6 access findings (3 idor + 1 idor_list + 2 owner_from_request), B 4 (3 idor +
1 owner_from_request), C 3 idor. Zero access findings on any "none" row.

## Result (first run, 10 Dec)

| App | Rows matching | Access findings (expected) |
|---|---|---|
| A `fastapi-notes` | 11 / 11 | 6 (6): 3 idor, 1 idor_list (triage), 2 owner_from_request |
| B `next-prisma-invoices` | 9 / 9 | 4 (4): 3 idor (incl. action markPaid), 1 owner_from_request ('role', whole body) |
| C `next-drizzle-docs` | 5 / 5 after one fix (1 / 5 before) | 3 (3) |

- B, `GET /api/admin/invoices/{id}`: I wrote AUTH "login (role check in handler)"; the scanner says `role`, which
  is more exact (the handler refuses non-admins before the lookup). ACCESS `admin-all` as expected.
- C first run found only 1 route: every file under a folder named `docs` was treated as documentation (Feature 1's
  classifier), so `app/api/docs/[id]/route.ts` and `app/docs/actions.ts` were never read. Fixed narrowly: a `docs`
  folder inside `app/`, `pages/`, `api/` or `routes/` is a URL segment. Regression test added. After the fix C
  matched 5 / 5 with no other change.
- Zero access findings on any row marked "none".
