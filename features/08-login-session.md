# Feature 8: How the app handles passwords, tokens and sessions (login and session)

*Approved by you 10 Dec 2026, morning: "Accept all" confirmed every decision taken on your behalf; output checked on your machine (one display fix, see 09-config.md §12).*

*Status: **BUILT 10 Dec 2026** (overnight run; design written the same night). Decided on the user's behalf (overnight run, 10 Dec):
the §11 recommendations were taken as the answers (normally you approve the doc first; for this run you delegated
it). Build notes in §12.*
*Related: BLUEPRINT §5 **B14** (login/session: password hashing, JWT settings, cookies, CSRF) · Feature 2
(`02-secrets.md`: hard-coded secrets, masking; reused for JWT keys) · Feature 4 (`04-code-map.md`: the
`routes.unverified_token` rule already covers "decodes a token without verifying it") · Feature 7 (`07-injection.md`:
the value follower, reused to know when a logged value is the request's password) · OWASP Top 10 2021 **A07
Identification and Authentication Failures** and **A02 Cryptographic Failures** · OWASP ASVS V2 / V3 · CWE-916,
256, 321, 347, 614, 1004, 384, 532, 330, 307, 352.*

---

## 0. Why this is Feature 8

BLUEPRINT §8 leaves two Phase 1 static checks after injection: **B14 login/session** and B15 configuration. Login and
session come first because:
- **Our answer-key apps document it the most.** OopsSec has nine write-ups on it, NodeGoat's tutorial A2 is about
  it, and Juice Shop marks the md5 hash and the JWT verifier with challenges.
- **AI-written login code gets these wrong in a few predictable ways**: `md5(password)`, `jwt.sign(..., "secret")`,
  `res.cookie("token", t)` with no flags, `Math.random().toString(36)` as a reset code, `console.log(req.body)` on the
  login route.
- **It needs little new machinery.** Most checks look at a handful of library calls and their options; the one data
  question ("is this the request's password?") is answered by Feature 7's value follower.

---

## 1. What this feature does (plain words)

Features 4-7 ask who may call a route, whose records it returns, and whether request data runs as code. This feature
asks: **if an attacker gets one database dump, one log file or one token, how far does it go?**

- A password stored as `md5(password)` is cracked in seconds from a leaked database.
- A JWT signed with `"secret"` lets anyone mint an admin token.
- A session cookie without `httpOnly` is stolen by any XSS; without `secure` it travels in clear text.
- A reset code from `Math.random()` (or from `md5(email + time)`) can be predicted.
- A login that writes the password to the log hands every password to whoever reads the logs.

The scanner reads the app's own code (not only the route handlers: also `lib/`, `utils/`, DAOs, config) and reports
each of these with the exact line and the library-specific fix.

---

## 2. Scope

**In (the rules, §4 step 3):**
| Rule | What |
|---|---|
| `auth.weak_password_hash` | passwords hashed with a fast, unsalted hash (md5, sha1, sha256, CryptoJS, hashlib) |
| `auth.plaintext_password` | a password from the request stored or compared as is |
| `auth.jwt_weak_secret` | the JWT / HMAC signing key is written in the code (including `env || "secret"` fallbacks) |
| `auth.jwt_algorithm` | the verifier lets the token choose its algorithm: no `algorithms` with a public key, `none` allowed, `alg` read from the token's own header, PyJWT `verify_signature: False` |
| `auth.cookie_flags` | a session / auth cookie without `httpOnly`, without `secure`, or `sameSite: "none"` without `secure` (Express `res.cookie`, Next `cookies().set`, `express-session`, FastAPI `set_cookie`) |
| `auth.session_fixation` | an Express login stores the user in `req.session` without `req.session.regenerate()` |
| `auth.password_in_logs` | a password (from the request, or a variable named like one) written to a logger, `console.*` or `print` |
| `auth.weak_random` | a token, reset code, OTP, session id, API key, gift-card / coupon code made with `Math.random`, Python `random`, a hand-written LCG, or a hash of guessable values (`md5(email + time)`) |
| `auth.no_rate_limit` | the app checks passwords itself and there is no rate limiting anywhere in it (static evidence only) |
| `auth.rate_limit_bypass` | the rate limiter keys on a header the client sets (`X-Forwarded-For`) |
| `auth.csrf` | Express with cookie sessions, state-changing routes, no CSRF middleware and no `sameSite` (question 2) |

**Frameworks:** JavaScript / TypeScript (Express, Next.js, any Node code) and Python (FastAPI and plain modules).
These checks read every application source file, not only route handlers.

**Out (said up front):**
- "Decodes a token without verifying it": Feature 4's `routes.unverified_token` already reports it; not repeated.
- Hard-coded secrets in general: Feature 2. This feature only adds "this literal is the JWT signing key" (and the
  weak ones Feature 2 skips on purpose, such as `"secret"`, which look like words).
- Password policy (length / complexity rules), account lockout UX, MFA presence: a later product feature; too
  app-specific to judge from code.
- OAuth / OIDC flow mistakes (state, PKCE, redirect URI checks): a later feature.
- OopsSec's "session fixation" write-up is really mass assignment in a support-token endpoint (the body chooses the
  user); Feature 6's `access.owner_from_request` family is the right home. Expected miss here, listed in §3.

---

## 3. Verified facts (checked today, 10 Dec, in the cached answer-key apps)

1. **OopsSec (`10946a6`) hashes passwords with md5.** `lib/server-auth.ts:15` `crypto.createHash("md5")` inside
   `hashMD5(text)`; `app/api/auth/login/route.ts:27` `hashMD5(password)` and compares `user.password !==
   hashedPassword` (documented: `weak-md5-hashing.md`).
2. **OopsSec's JWT key falls back to a word.** `lib/server-auth.ts:12` `const JWT_SECRET = process.env.JWT_SECRET ||
   "secret"`, used by a hand-written HS256 signer (`createHmac("sha256", secret)`) at lines 27 and 39 (documented:
   `weak-jwt-secret.md`). Feature 2 doesn't report `"secret"` (it is a dictionary word, skipped on purpose).
3. **OopsSec's partner API lets the token choose the algorithm.** `lib/partner-auth.ts` reads `alg` from the token
   header and branches to `crypto.verify` (RS256) or `createHmac` (HS256) with the same key variable, the RSA public
   key (documented: `jwt-algorithm-confusion.md`).
4. **OopsSec logs the password.** `app/api/auth/login/route.ts:24` `logger.warn({ email, password, ... },
   \`... password=${password} ...\`)` (documented: `plaintext-password-in-logs.md`).
5. **OopsSec's codes are predictable.** `lib/gift-card.ts` makes gift-card codes with a hand-written LCG
   (`Math.imul(state, 1103515245) + 12345`) seeded with the creation time (`app/api/gift-cards/route.ts:52`,
   `generateGiftCardCode(createdAt.getTime())`; documented: `insecure-randomness-gift-card.md`). The reset token is
   `hashMD5(email + timestamp)` (documented: `insecure-password-reset.md`).
6. **OopsSec's login has no rate limit** (documented: `brute-force-no-rate-limiting.md`); there is no limiter package
   or limiter code in the project.
7. **OopsSec's cookie flags are correct.** `authToken` is `httpOnly: true, secure: NODE_ENV === "production",
   sameSite: "lax"` (`lib/server-auth.ts:72`). Its CSRF write-up depends on `lax` plus a same-site request chain, which
   static code can't prove. **Must not flag** cookie flags here; CSRF is question 2.
8. **NodeGoat (`c5cb68a`) documents A2 in its own code comments.**
   - `app/data/user-dao.js:25` stores `password` as received ("Fix for A2-1": `bcrypt.hashSync`, commented out).
   - `app/routes/session.js:116` sets `req.session.userId = user._id` with no `regenerate` (the comment above it is
     the fix).
   - `server.js:78` `express-session` with no `cookie` options (the `httpOnly` / `secure` fix is commented out); the
     session cookie travels over plain HTTP. `csurf` is commented out (A8 CSRF).
9. **Juice Shop (`9fdb1f8`)**:
   - `lib/insecurity.ts:41` `hash = md5`, used for passwords (`routes/login.ts:34` `security.hash(req.body.password)`;
     challenges.yml `weirdCryptoChallenge`).
   - `lib/insecurity.ts:52` `expressJwt({ secret: publicKey })` with no `algorithms` (challenges `jwtUnsignedChallenge`
     and `jwtForgedChallenge`: an unsigned token and an HS256 token signed with the public key are accepted).
   - `server.ts:376` the reset-password rate limiter's `keyGenerator` returns `headers['X-Forwarded-For']` (vuln-line
     marker `resetPasswordMortyChallenge`).
   - `res.cookie('token', token)` with no options (`lib/insecurity.ts:192`, `routes/updateUserProfile.ts:42`): the
     frontend reads it on purpose, but it is still an auth token readable by any XSS.
10. **The negative controls do it right.** FastAPI template: `pwdlib` Argon2 / bcrypt, PyJWT with
    `algorithms=[ALGORITHM]`, `SECRET_KEY` from settings. vercel/chatbot: `bcrypt-ts`, Auth.js cookies.
    subscription-payments: Supabase cookies (names from the library, not literals). taxonomy: Auth.js with GitHub.
    `Math.random` appears only in sidebar skeleton widths and chatbot's client-side `generateUUID` for message ids.
    Expected: **zero** findings except `auth.no_rate_limit` (low, needs triage) where the app checks passwords
    itself (FastAPI template `/login/access-token`, chatbot's credentials `authorize`): neither has a limiter, which
    ASVS 2.2.1 asks for; said so in the answer keys.

**Expected misses, before building:** OopsSec's support-access "session fixation" (mass assignment, §2), and
password checks hidden inside a library we can't read (Passport strategies are recognised by name only).

---

## 4. How it works, step by step

### Step 1: Read every source file once
The App Model build already parses every JS/TS and Python application file (Features 4-7). A new pass walks each
module's syntax tree once and records **auth facts** (`AppModel.auth_issues`), independent of routes. Rules turn
facts into findings.

### Step 2: What counts as a password, a token, a session cookie
- **Password values:** a request value (Feature 7's sources) whose name contains `password` / `passwd` / `pwd` /
  `pass` (not `passport`, `bypass`, `compass`), or a function parameter / variable named that way.
- **Token-like names** (for randomness): `token`, `secret`, `otp`, `code` (with reset / verify / invite / gift /
  coupon / voucher / promo / referral / sms / email / login), `nonce`, `salt`, `session_id`, `api_key`, `password`,
  `pin`, `key`; and functions named `generate*Token|Code|Secret|Key|Password|Otp`.
- **Session cookie names:** `token`, `session`, `sid`, `auth`, `jwt`, `access`, `refresh`, `connect.sid`, `remember`.

### Step 3: Recognisers
| Rule | Recognised shapes | Not counted |
|---|---|---|
| weak hash | `createHash("md5"|"sha1"|"sha256")` / `CryptoJS.MD5|SHA1|SHA256` / `hashlib.md5|sha1|sha256` whose input is a password value, directly or through a helper (`hashMD5(password)`) | the same hashes on non-passwords (file checksums, cache keys, git object ids); HMAC; `pbkdf2` / `scrypt` / bcrypt / argon2 |
| plaintext | a create / insert / update whose `password` field is a request value or a password parameter, not hashed on the way; `user.password === password` comparisons | a field that went through a hash / `bcrypt.hash` first |
| JWT secret | `jwt.sign|verify(x, KEY)`, `expressJwt({ secret })`, `jose` `SignJWT().sign(KEY)`, PyJWT `encode|decode(x, KEY)`, a hand-written HS256 (`createHmac` in a file that builds `alg: "HS256"` headers), where KEY resolves to a literal or `env || "literal"` | `process.env.X` / `settings.X` with no literal fallback; asymmetric private keys (Feature 2 reports PEM keys) |
| JWT algorithm | `jwt.verify` / `expressJwt` without `algorithms` when the key is a public key (name or PEM); `algorithms` containing `none`; code that reads `alg` from the token header and branches; PyJWT `options={"verify_signature": False}` or `algorithms=["none"]` | `algorithms: ["HS256"]` with an HMAC secret |
| cookie flags | `res.cookie(name, v, opts)`, `cookies().set(name, v, opts)` / `response.cookies.set(...)`, `express-session({ cookie })`, `cookie-session`, FastAPI `response.set_cookie(...)`, for session-like names | `secure: process.env.NODE_ENV === "production"` (counts as set); non-session cookies (theme, locale); names we can't read |
| session fixation | Express handler assigning `req.session.<user-ish> =` without `req.session.regenerate(` in the same function | Next.js / Auth.js / iron-session (they issue a new cookie) |
| password in logs | `console.*`, `logger.*`, `log.*`, `winston`/`pino` calls, Python `logging.*` / `logger.*` / `print`, whose arguments include a password value (object field, template, f-string, `%`) or the whole `req.body` on a route that receives a password | `"password reset requested"` (a word in a string), `password: "[redacted]"` |
| weak random | `Math.random()`, Python `random.*` (not `secrets` / `SystemRandom`), a home-made LCG (`Math.imul`, `* 1103515245`), or `md5|sha1(… Date / time …)`, assigned to / returned as a token-like value | `crypto.randomBytes`, `randomUUID`, `getRandomValues`, `secrets.token_*`, `nanoid`, `uuid.v4` |
| no rate limit | the project checks passwords itself (bcrypt / argon2 / hash compare on a login path or `authorize`) and has no limiter (`express-rate-limit`, `rate-limiter-flexible`, `@upstash/ratelimit`, `slowapi`, `fastapi-limiter`, `express-brute`, a `*RateLimit*` / `*limiter*` function, a login-attempts counter) | apps whose login is fully delegated (Auth.js OAuth only, Clerk, Supabase Auth) |
| rate-limit bypass | a limiter `keyGenerator` / `key_func` returning `x-forwarded-for` / `x-real-ip` headers | `req.ip` with `trust proxy` set to a number |
| CSRF | Express app using `express-session` / `cookie-session`, at least one POST / PUT / PATCH / DELETE route, no `csurf` / `csrf-csrf` / `lusca` / `tiny-csrf` / `csrf-sync` middleware, and the session cookie has no `sameSite` | Next.js Server Actions (built-in origin check); token-in-header APIs (no cookies) |

### Step 4: Severity (question 1)
| Rule | Severity |
|---|---|
| `jwt_weak_secret` (weak / word / fallback literal), `jwt_algorithm` (public key without `algorithms`, `none`, alg from token) | **critical**: anyone can mint an admin token |
| `weak_password_hash`, `plaintext_password`, `password_in_logs`, `weak_random` for auth tokens (reset, session, OTP, API key, password) | **high** |
| `jwt_weak_secret` with a strong-looking literal (Feature 2 also reports the literal), `weak_random` for codes (gift card, coupon, invite) | **medium** |
| `cookie_flags` (httpOnly missing on an auth cookie: medium; secure missing: medium; sameSite none without secure: medium), `session_fixation`, `rate_limit_bypass`, `csrf` | **medium** |
| `no_rate_limit` | **low**, needs triage (a proxy / WAF / platform may do it) |

### Step 5: Output
- **Findings** with the line, the value's path (for passwords from the request), and the fix for that library.
- **Map:** a "Login & session" section after the routes table, one line per finding, plus a legend line.
- **`--json`:** `auth_issues: [{rule, location, detail, evidence}]` on the App Model.

---

## 5. Data shape changes (small, backwards-compatible)

- `shared/appmodel.py`: `AuthIssue{rule, location, detail, evidence, severity_hint, extra}` and
  `AppModel.auth_issues: list[AuthIssue] = []`.
- No change to `Finding`.

---

## 6. Where the code goes

| File | What |
|---|---|
| `engine/session/js_auth.py` | the JS / TS recognisers (one pass per module) |
| `engine/session/py_auth.py` | the Python recognisers (one pass per module) |
| `engine/session/words.py` | the name lists (password-like, token-like, session cookies, limiter evidence) |
| `engine/checks/session.py` | the eleven rules, fixes, CWE / OWASP |
| wiring | `appmodel/build.py` runs the pass; `checks/routes.py` calls `check_session` |
| `cli/main.py` | the "Login & session" section |
| `tests/test_session.py` | pattern tests |

The engine stays pure. JWT literals are judged with Feature 2's `is_placeholder` / `entropy` and masked with its
`mask`, so a secret value never appears in a finding.

---

## 7. Security checklist for this feature

| Threat | Defence |
|---|---|
| Printing the secret we found | Evidence uses Feature 2's mask (`"se...et (6 chars)"`), never the value |
| Noise from md5 used for checksums | Only hashes whose input is a password value count; tested on OopsSec's git-object sha1 and Juice Shop's other hashes |
| Noise from `Math.random` in UI code | Only token-like names; tested on the controls' sidebar skeletons and captcha numbers |
| False PASS from a limiter we don't know | Rate-limit absence is low + needs triage, never blocking |
| False PASS from env-conditional flags | `secure: NODE_ENV === "production"` counts as set (the usual, correct pattern) |
| Prompt-injection comments (`// passwords are hashed upstream`) | Comments are not in the syntax tree; nothing here is AI |

---

## 8. How we'll test it

- **Pattern tests (~60):** each rule positive and negative per language; helper-wrapped hashes; env-fallback
  secrets; alg-from-header; cookie flags per library; logging shapes; randomness sources and safe ones; limiter
  evidence; CSRF with and without middleware / sameSite.
- **Answer keys** (labels from the apps' own documentation):
  - **OopsSec:** weak hash, jwt secret, jwt algorithm (partner-auth), password in logs, weak random (gift card,
    reset token), no rate limit. **Must not flag:** cookie flags (correct).
  - **NodeGoat:** plaintext password (A2-1), session fixation (A2), cookie flags (no `secure`), CSRF (A8).
  - **Juice Shop:** weak hash (weirdCryptoChallenge), jwt algorithm (jwtUnsigned / jwtForged), rate-limit bypass
    (resetPasswordMortyChallenge), cookie flags (`res.cookie('token')`).
  - **Controls:** no rule except `auth.no_rate_limit` where the app checks passwords itself.
- **Fresh apps, answers written first** (`verify-f8/`): an Express + Mongo app, a Next.js app with a custom JWT
  login, a FastAPI app; each mixes the bad and the correct version of every rule.
- **Speed:** under 1 s extra per answer-key app; WorldMonitor under 10 s.
- **Gates:** pytest, `pytest -m network`, ruff, mypy --strict, import-linter.

---

## 9. How you'll see it working

```
> scanner map kOaDT/oss-oopssec-store
...
Login & session (7):
  lib/server-auth.ts:15        !! passwords hashed with md5 (fast, unsalted)
  lib/server-auth.ts:12        !! JWT signing key falls back to a word ("se...et")
  lib/partner-auth.ts:41       !! the token chooses its own algorithm (alg read from its header)
  app/api/auth/login/route.ts:24  !! the password is written to the log
  lib/gift-card.ts:9           !! gift-card codes from a predictable generator
```
*(Illustrative: measured when built.)*

---

## 10. Ideas considered and rejected

| Idea | Why not |
|---|---|
| Flag every md5 / sha1 call | Most are checksums, ETags, git ids (OopsSec's exposed-git challenge) |
| Flag every `Math.random` | UI widths, captchas and jitter would drown the real ones |
| Report every JWT verify without `algorithms` | jsonwebtoken 9 and PyJWT 2 already refuse `none` and HS-with-a-public-key; only the public-key / old-library case is the documented bug |
| Treat "no rate limit" as high | Platforms and proxies often do it; static code can't see them |
| Detect CSRF everywhere | Next.js Server Actions check the origin; token-in-header APIs aren't exposed; only cookie sessions with no middleware and no `sameSite` are a clear case |

---

## 11. Questions (answered on your behalf for this run)

**Decided on the user's behalf (overnight run, 10 Dec):** each question took its recommendation.

0. **Is login / session the right Feature 8?** Recommendation: **yes** (most documented, little new machinery).
   Alternative: configuration (B15) first.
1. **Severity** (step 4). Recommendation: as in the table: JWT forging critical; password storage / logging and
   auth-token randomness high; cookies, fixation, CSRF, codes medium; missing rate limit low + triage.
   Alternative: everything high except rate limit.
2. **CSRF: in or out?** Recommendation: **in, narrow**: Express apps with cookie sessions, state-changing routes,
   no CSRF middleware and no `sameSite`. Medium. Reasons: NodeGoat documents it (A8) and the shape is unambiguous;
   Next.js Server Actions already check the origin, and token-in-header APIs aren't exposed, so a broad rule would
   be mostly noise. OopsSec's CSRF needs `lax` plus a same-site chain (static code can't prove it): not flagged.
   Alternative: out entirely, leave CSRF to the live phase.
3. **`auth.no_rate_limit` on the controls.** Recommendation: **report it, low + needs triage** (it never blocks),
   and say so in the answer keys. Alternative: only report when the app also leaks which emails exist.
4. **JWT literal that looks strong** (Feature 2 already reports it as a secret). Recommendation: **medium**, with a
   note "this literal signs your tokens", so the two findings explain each other. Alternative: skip it here.


## 12. Build notes (10 Dec, overnight run)

**What was built** (all §11 recommendations, decided on the user's behalf):
- `shared/appmodel.py`: `AuthIssue{rule, location, detail, evidence, level, related}` and `AppModel.auth_issues`.
- `engine/session/words.py`: what counts as a password, a token, a session cookie; limiter / CSRF packages; weak JWT
  secrets (on top of Feature 2's `is_placeholder` and `entropy`; Feature 2's `mask` hides every value).
- `engine/session/js_auth.py`: one walk per module for hashing (direct and through helpers such as `hashMD5(pw)`,
  followed into the files that import them), plaintext storage and comparison, JWT keys (jsonwebtoken, express-jwt,
  jose, hand-written HS256 modules, `env || "literal"` fallbacks), JWT algorithms (public key without `algorithms`,
  `none`, `alg` read from the token), cookie flags (Express, Next.js, express-session, cookie-session), session
  fixation, passwords in logs, weak randomness (Math.random, home-made LCGs, hashes of the time), rate-limit
  evidence and limiter keys, CSRF for Express cookie sessions.
- `engine/session/py_auth.py`: the same for Python (hashlib, PyJWT, `set_cookie`, logging / print, `random`,
  `os.getenv` fallbacks, table models only for plaintext storage).
- `engine/checks/session.py`: the eleven `auth.*` rules with fixes per language, CWE / OWASP.
- **A new check, `auth`**, in the runner (`ALL_CHECKS = secrets, deps, routes, auth`): `scanner scan` runs it by
  default; `--checks auth` runs it alone. The map shows a "Login & session" section; `--json` has `auth_issues`.

**Changed from the plan** (said so nothing is hidden):
- The plan said `checks/routes.py` would call the rules. Doing that changed the output of `--checks routes`, which
  the existing route tests pin exactly (their fixture signs JWTs with a literal key). Instead the findings are their
  own check (`auth`), the route check is unchanged, and `check_app` (routes + auth) feeds the map and the answer
  keys. No existing test was edited; `tests/test_answer_keys.py` gained file-based labels (`must_flag_files`,
  `must_not_flag_files`) and calls `check_app`.
- Comments are stripped before looking for fixes (`req.session.regenerate`, `bcrypt.hash`): NodeGoat keeps its fixes
  in comments, and a commented-out fix is not a fix.
- Browser code (`frontend/`, `components/`, `"use client"`) and Juice Shop's challenge snippet files are not checked:
  an Angular service sending `{ password }` to the API is not storage.
- A model setter or pre-save hook that hashes (`setDataValue('password', hash(...))`, Mongoose `pre('save')`) means
  creates / updates with a plain password are fine (Juice Shop).
- Speed: a first version parsed nearly every JS file (WorldMonitor +73 s). Now cheap case-sensitive substring gates
  decide which files are parsed, limiter evidence is found without regexes over whole files, and files over 400 KB
  (bundles, data, generated scripts) are skipped.

**Earlier feature changed (small, with a regression test):**
- `engine/inventory/classify.py` (Feature 1): any file whose name started with `security`, `history`, `license`,
  `changes`, `notice`, `authors` ... was labelled documentation, so `app/security.py` was never read by any check.
  Found by this feature's fresh-app check. Now those names mark docs only when the file isn't code (`SECURITY.md`,
  `LICENSE`, `CHANGES.txt` are still docs). Test: `test_inventory_regression_security_py_is_source`.

**Results**
- Answer keys (`pytest -m network`, 7 apps, all pass):
  - OopsSec: weak hash (`lib/server-auth.ts` hashMD5, also the seed script), JWT fallback `"secret"` (critical),
    alg chosen by the token (`lib/partner-auth.ts`, critical), password in logs, gift-card LCG (medium), reset token
    = md5(email + time) (high), no rate limit (low, triage). authToken's cookie flags not flagged (correct). Also
    flagged: the SIEM `siem_session` cookie has no `secure` flag (real). Expected miss: the support-access
    "session fixation" write-up (it is mass assignment).
  - NodeGoat: plaintext password (A2-1), session fixation (A2), session cookie without `secure`, CSRF (A8).
  - Juice Shop: md5 password hash (weirdCryptoChallenge), public-key JWT verify without `algorithms` (x3:
    jwtUnsigned / jwtForged), rate limiter keyed on X-Forwarded-For (resetPasswordMortyChallenge), token cookie
    without httpOnly / secure (x2). Also flagged: denyAll's `'' + Math.random()` secret.
  - Controls: chatbot, taxonomy, subscription-payments **zero**; FastAPI template only `auth.no_rate_limit` (low,
    needs triage: it checks passwords and has no limiter).
- Fresh apps (`../verify-f8/`, answers written first): 7/7, 6/6, 7/7 (fastapi-auth after the Feature 1 fix above).
- Tests: 52 new in `tests/test_session.py` (incl. the Feature 1 regression). Full suite 1024 passed + 1 skipped;
  network 12 passed; ruff, mypy --strict, lint-imports clean.
- Speed (extra for this pass): OopsSec +0.12 s, Juice Shop +0.33 s, NodeGoat / FastAPI template / chatbot <0.1 s,
  WorldMonitor +4.2 s (model 7.0 s; under the 10 s limit, but the largest cost of any feature so far).

**Known misses (honest list)**
- Password checks inside libraries we can't read (Passport strategies, Auth.js credentials `authorize` that calls an
  external API) don't count as "the app checks passwords", so `no_rate_limit` stays quiet there.
- Plaintext storage through an ORM call we don't recognise, or an object built far from the write, is missed.
- `jwt.verify(token, SECRET)` with an HMAC secret and no `algorithms` is not reported (jsonwebtoken 9 and PyJWT 2
  refuse `none` and HS-with-a-public-key already; very old versions don't, and the dependency check reports them).
- Rate-limit evidence is project-wide: a limiter on the chat API (vercel/chatbot) also silences login. That keeps
  the low-value rule quiet rather than noisy; a per-route check needs the live phase.
- Files over 400 KB are not read by this feature.
