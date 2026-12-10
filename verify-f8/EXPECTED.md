# Feature 8: fresh-app verification (expected answers, written BEFORE the first run)

Three small apps the scanner has never seen, written 10 Dec (overnight run): Express + Mongoose, Next.js with a
custom JWT session (jose), and FastAPI + SQLModel. Each mixes the wrong and the right way of every check.
`make_apps.py` writes them. The "Result" section at the bottom records what the scanner said.

Severities (§11 Q1): JWT forging critical; password storage / logging and auth-token randomness high; cookies,
fixation, CSRF, limiter keys and guessable codes medium; missing rate limit low + needs triage.

## App A: `express-auth` (Express + Mongoose)

| Where | Expected | Why |
|---|---|---|
| lib/hash.js (`hashPassword`: sha1) | `auth.weak_password_hash` high | used for passwords in routes/auth.js |
| routes/admin.js `Admin.create({ email, password })` | `auth.plaintext_password` high | body password stored as is |
| routes/auth.js login compares `user.passwordHash === hashPassword(password)` | none | hashed, not plain |
| config/jwt.js `JWT_SECRET = process.env.JWT_SECRET \|\| "supersecret"` | `auth.jwt_weak_secret` critical | word fallback |
| middleware/auth.js `jwt.verify(token, JWT_SECRET)` | none for jwt_algorithm | HMAC key, not a public key |
| routes/auth.js `res.cookie("token", token, { httpOnly: true })` | `auth.cookie_flags` medium | no `secure` |
| server.js express-session `cookie: { secure, httpOnly, sameSite: "lax" }` | none (no cookie_flags, no csrf) | correct |
| routes/auth.js login: `req.session.regenerate(...)` | none | renewed |
| routes/sso.js callback: `req.session.user = profile` | `auth.session_fixation` medium | no regenerate |
| routes/auth.js `console.log("login attempt", req.body)` | `auth.password_in_logs` high | the body has the password |
| routes/reset.js `resetCode = ... Math.random()` | `auth.weak_random` high | reset code |
| routes/invite.js `inviteCode = crypto.randomBytes(...)` | none | secure random |
| server.js `rateLimit({ keyGenerator: (req) => req.ip })` | none (no bypass, no missing limit) | keyed on req.ip |

Expected `auth` findings: 7. `scanner scan --checks auth` exit code 1.

## App B: `next-jwt` (Next.js 15, jose, Prisma)

| Where | Expected | Why |
|---|---|---|
| lib/session.ts `secretKey = new TextEncoder().encode(process.env.SESSION_SECRET ?? "dev-session-secret")` | `auth.jwt_weak_secret` critical | fallback literal signs the session JWT |
| lib/session.ts `jwtVerify(token, secretKey, { algorithms: ["HS256"] })` | none | pinned |
| lib/session.ts `cookies().set("session", ..., { httpOnly, secure, sameSite })` | none | correct |
| app/api/login/route.ts `logger.info({ email, password })` | `auth.password_in_logs` high | |
| app/api/login/route.ts `bcrypt.compare` with no limiter in the project | `auth.no_rate_limit` low, needs triage | |
| lib/otp.ts `generateOtp()` with `Math.random()` | `auth.weak_random` high | |
| app/api/reset/route.ts `crypto.randomUUID()` | none | |
| app/api/partner/verify/route.ts `jwt.verify(token, PARTNER_PUBLIC_KEY)` (jsonwebtoken, no algorithms) | `auth.jwt_algorithm` critical | public key without a fixed algorithm |
| app/api/remember/route.ts `cookies().set("remember_token", t, { secure: true })` | `auth.cookie_flags` medium | no httpOnly |

Expected `auth` findings: 6. Exit code 1.

## App C: `fastapi-auth` (FastAPI + SQLModel)

| Where | Expected | Why |
|---|---|---|
| app/security.py `legacy_hash(password)`: `hashlib.sha1(password.encode())` | `auth.weak_password_hash` high | |
| app/security.py `pwd_context` bcrypt | none | |
| app/config.py `SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-change-me")`, used by `jwt.encode` | `auth.jwt_weak_secret` critical | fallback literal |
| app/security.py `jwt.decode(..., algorithms=["HS256"])` | none | |
| app/routes/auth.py `response.set_cookie("access_token", token, httponly=True)` | `auth.cookie_flags` medium | no secure |
| app/routes/auth.py signup `User(email=..., password=body.password)` (table model) | `auth.plaintext_password` high | |
| app/routes/admin.py `User(email=..., hashed_password=get_password_hash(...))` | none | |
| app/routes/auth.py `logger.info("login %s %s", form.username, form.password)` | `auth.password_in_logs` high | |
| app/routes/auth.py `otp_code = str(random.randint(...))` | `auth.weak_random` high | |
| `verify_password` and no limiter | `auth.no_rate_limit` low, needs triage | |

Expected `auth` findings: 7. Exit code 1.

## Result (10 Dec, overnight)

| App | Expected | Scanner | Exit code |
|---|---|---|---|
| express-auth | 7 | 7, every row as the table | 1 |
| next-jwt | 6 | 6, every row as the table | 1 |
| fastapi-auth | 7 | first run 5: `app/security.py` was never read. Root cause: Feature 1 labelled any file named `security.*` (also `history.*`, `license.*` ...) as documentation. Fixed (doc names count only for non-code files) with a regression test; second run 7, every row as the table | 1 |

The first fastapi-auth run is the useful one: it found a Feature 1 bug that would have hidden `security.py` /
`history.ts`-style files from every check (secrets, routes, IDOR, injection), not only this one.
