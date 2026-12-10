# Feature 2 — Secrets (and the shared Findings foundation)

*Status: **BUILT (9 Dec, overnight run)**. See §11 for measured results and what changed during the build.*
*Related: BLUEPRINT §5 features B6 (secrets in code), B8 (secrets shipped to the browser), B9 (committed `.env`) ·
ARCHITECTURE §7 (findings, fingerprints, policy), §9 (secret redaction) · Feature 1 (the Snapshot it reads).*

---

## 1. What this feature does (plain words)

AI app builders paste keys straight into code, put server keys into `VITE_` / `NEXT_PUBLIC_` variables (which
ships them to every visitor's browser) and commit `.env` files. This feature reads every file in the Snapshot and:

1. finds **secrets** — 50 provider-specific patterns (AWS, GitHub, Stripe, OpenAI, Anthropic, Supabase, Razorpay …)
   plus a careful "generic" rule (`password = "…"`, `api_key: …` with a random-looking value);
2. checks them **offline** where the format allows it: GitHub's checksum, decoding Supabase JWTs to see whether the
   key is the harmless `anon` key or the all-powerful `service_role` key, JWT expiry;
3. decides **how bad** each one is from *where* it sits: in real code or config it counts in full; in tests,
   fixtures or docs it is lowered and marked "needs a human/AI look"; in code that **reaches the browser** it is
   raised;
4. reports **committed `.env` files** and **private-key files** on their own;
5. **never shows a secret**: every value is masked the moment it is found (provider prefix + last 4 characters at
   most) and identified by a keyed hash.

It also introduces the **Finding** and **Report** shapes and the `scan` command that every later check
(dependencies, routes, injection …) plugs into.

---

## 2. Scope

**In this feature**
- Shared `Finding`, `Location`, `ScanReport` models; masking and redaction helpers; keyed fingerprints
- 50 data-driven secret rules with offline validators, plus the generic assignment rule
- Role-aware severity; browser-exposure (B8); committed `.env` and key files (B9); published source maps
- Grouping: one secret repeated in 30 files is **one** finding with 30 locations, not 30 findings
- `scanner scan <source> [--checks secrets,deps] [--json] [--fail-on high]` with a PASS/BLOCK exit code

**Not in this feature**
| Later | Why / how it plugs in |
|---|---|
| Live "is this key still valid?" checks | BLUEPRINT §4: owned repos only, opt-in. A `SecretValidator` plugin later reads the in-memory hit; nothing here stores the raw value, so it can't be added by accident |
| Secrets in git history (B7) | Needs a real clone; the same engine function runs over each historical blob |
| Built JS bundles of a live site | Feature D; the engine already takes `(path, text)` pairs, so a fetched bundle is just another input |
| CVSS scores | Severity here is *provisional* (rule + context). CVSS arrives with feature F37 |
| Inline suppressions / baselines | Fingerprints are designed for them (§4.4); the policy file comes later |

---

## 3. How it works, step by step

```
Snapshot ──► 1 pick files ──► 2 read (long path, replace bad bytes) ──► 3 keyword prefilter
                                                                            │ only rules whose keywords appear
                                                                            ▼
          7 group + policy ◄── 6 mask + fingerprint ◄── 5 context & severity ◄── 4 match + validate
                │
                ▼
             Report (table / JSON), exit code
```

### Step 1 — Pick files
Every kept file except binary key stores (those get a file-level finding without being read). The file's **role**
from Feature 1 decides which rules run:

| Role | Provider patterns | Generic rule | Severity |
|---|---|---|---|
| source, config, secret_file, ci, manifest, other | yes | yes | full |
| test, fixture, docs | yes | yes | **two levels lower**, `needs_triage` (the VulnCart decoy: a fixture key must NOT be high) |
| vendored, generated, minified | yes | **no** (too noisy: minified code is one giant "random" line) | one level lower, `needs_triage` (but published source maps: see B8) |
| lockfile | yes (tokens inside registry URLs) | **no** (integrity hashes look random by design) | full |

### Step 2 — Read
Through `shared.fs.long_path` (Windows 260-char limit, found in Feature 1), as UTF-8 with `errors="replace"`, so odd
encodings never crash the scan. A secret is ASCII, so a Latin-1 file still matches.

### Step 3 — Keyword prefilter (the speed trick)
Running 50 regexes over every file would be slow. Each rule declares cheap **keywords** (e.g. `ghp_`, `sk_live`,
`akia`). All keywords are compiled into **one** case-insensitive alternation; a single pass over the file tells us
which keywords occur, and only those rules' regexes run. Most files contain none, so most files cost one pass.

### Step 4 — Match and validate
Each rule is a row of data:

```python
SecretRule(
    id="secrets.github.token", provider="GitHub", title="GitHub token",
    pattern=r"\b(gh[pousr]_[A-Za-z0-9]{36})\b", keywords=("ghp_", "gho_", ...),
    severity="high", validate=github_checksum, public_by_design=False,
    positives=(...), negatives=(...),  # generated at import time, see §6
)
```

Validators run **offline only**:
- **GitHub** `ghp_/gho_/ghu_/ghs_/ghr_`: the last 6 characters are a base62 CRC32 of the 30 random characters
  (GitHub's 2021 engineering blog + independent implementations). *We could not verify this against a real token*
  (we have none, and making one would be a live call), so a matching checksum only **raises confidence**; a
  mismatch never drops the finding.
- **JWTs** (`eyJ…`): the payload is base64-decoded (signature *not* checked; we have no key and don't need one).
  Supabase `role: service_role` → **critical** "bypasses every database rule"; `role: anon` → info, public by
  design (it matters later for B12 "access rules off"); other JWTs: medium, or low if already expired.
- **Database URLs**: placeholder passwords (`password`, `${DB_PASS}`, `<pass>`) are dropped; `localhost` /
  docker-compose service hosts become low ("local development"); anything else is high.
- **Google `AIza…`**: next to Firebase config (`authDomain`, `firebaseapp.com`) it's a public browser key (info);
  next to `gemini` / `generativelanguage` it's an **AI key that runs up a bill** (high); otherwise medium.
- **Stripe vs Clerk** share `sk_live_`: the surrounding text decides the title. `sk_test_` → low.
- **Razorpay** (relevant for Indian apps): `rzp_live_` is the key **id**, which checkout pages put in the browser
  on purpose → low/public; the **secret** next to it is critical.
- **PEM**: header + at least 64 base64 characters before `END` (a header alone is a docs placeholder);
  `ENCRYPTED PRIVATE KEY` → medium (passphrase-protected).

**Generic rule** (the noisy one, so it is strict):
1. find a secret-like name (`password`, `secret`, `token`, `api_key`, `client_secret`, `private_key`,
   `credential` …), expand it to the full identifier, then require an assignment right after it
   (`=`, `:`, `=>`, `:=`, but not `==`, `!=`, `===`);
2. in **code** the value must be a quoted literal; unquoted values are only accepted in env/yaml/ini/toml/properties;
3. the value is dropped if it is a placeholder (`changeme`, `xxx`, `your_api_key_here`, `<…>`, `${…}`,
   `{{…}}`, `process.env…`, `os.environ…`, `***`, `EXAMPLE`, `dummy`, `test` …), a URL/path without credentials,
   a UUID, a version, a lockfile integrity hash (`sha512-…`), a base64 image (`data:`), plain words, or too short;
4. it must look random: Shannon entropy ≥ 3.0 bits/char and ≥ 2 character classes, or (for `password`-like
   names) ≥ 6 characters mixing letters and digits/symbols — a short real password is still a hard-coded
   password (CWE-798).

Generic findings are medium / low confidence (high only inside `.env` files), and lose to any provider rule that
matches the same characters.

### Step 5 — Context and severity
- **Role** adjustments from the table in step 1.
- **Browser exposure (B8)** — a file "reaches the browser" when it is front-end source:
  - its project root's `package.json` has a client framework (react, vite, vue, svelte, angular, next, nuxt,
    astro, expo …) and no server framework → every source file in it;
  - a mixed root (express + react in one package) → only files under client-ish folders (`client/`,
    `frontend/`, `src/components/`, `public/` …);
  - **never**: Next.js `app/**/route.*`, `pages/api/**`, files starting with `'use server'`, `*.server.*`,
    `server/`, `middleware.*`, config files (`vite.config.*`, `next.config.*`); in a Next.js `app/` folder
    only `'use client'` files (components there are server-side by default);
  - static `public/` / `static/` / `www/` JavaScript and HTML in any project.

  A real secret in such a file goes **one level up** and gets the tag `browser-exposed`.
- **Client env variables**: `VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_`, `NUXT_PUBLIC_`,
  `GATSBY_` are copied into the bundle by the build tool. So:
  - a provider secret assigned to such a variable in any env file → escalated + `browser-exposed`;
  - a variable *named* like a server secret (`SECRET`, `PRIVATE`, `SERVICE_ROLE`, `PASSWORD`, `DATABASE_URL`)
    with a client prefix → finding even if the value is a placeholder (the app is *designed* to leak it:
    medium in `.env.example`, high with a real value, critical for `SERVICE_ROLE`);
  - code reading such a variable (`import.meta.env.VITE_…SECRET…`, `process.env.NEXT_PUBLIC_…SECRET…`) → high.
  - Names that are public on purpose (`…PUBLISHABLE…`, `…ANON_KEY`, `…SITE_KEY`, `…PUBLIC_KEY`) are not flagged.
- **Published source maps**: a `.map` file under `public/`, `static/` or `www/` ships the original source; low,
  and secrets inside it count as browser-exposed.

### Step 6 — Mask and fingerprint (the moment of creation)
The raw value lives only inside the engine function, in memory. A `Finding` is built from it immediately and
**has no field that can hold the raw value**.
- **Mask:** provider prefix (≤ 12 chars) + `…` + last 4 characters, only if the value is ≥ 20 characters long
  (for a 9-character password, showing 4 would reveal half of it); otherwise `****`. Always with the length:
  `sk_live_…9fQx (32 chars)`. PEM: header only. URLs: `postgres://app:****@db.example.com`. JWTs: `eyJ… (JWT,
  role=anon)`.
- **Evidence line:** the source line with *every* hit on that line replaced by its mask, cut to ±60 characters,
  and then passed through `redact_text`, a safety net that masks any other long random-looking token. So a second,
  undetected secret on the same line still can't leak through the snippet.
- **Secret hash:** `HMAC-SHA256(key, value)`, first 16 hex chars. The key is 32 random bytes created once in the
  cache folder (file mode 600) or taken from `SCANNER_FINGERPRINT_KEY` (hex) so CI and laptops can agree. A plain
  SHA-256 of a short password could be brute-forced from a shared report; an HMAC with a key that never leaves the
  machine can't.
- **Fingerprint** (for baselines later): `sha256(rule id, path, secret hash)`; it survives line moves.

### Step 7 — Group and apply the policy
Findings with the same rule and secret hash are merged: the worst location becomes the main one, the rest are
listed (`also_in`, up to 20, plus a count). Then the **policy** marks findings as blocking:

| `--fail-on` | Blocks on |
|---|---|
| `high` (default) | any finding with severity ≥ high **that does not need triage** |
| `critical` / `medium` / `low` | same rule, other threshold |
| `never` | nothing (report only) |

Exit codes (documented in `scanner scan --help`):
`0` = PASS · `1` = BLOCK (blocking findings) · `2` = could not scan or a requested check could not complete
(e.g. OSV unreachable). **Fail closed**: a gate that says PASS because the advisory database was down would be
worse than no gate.

---

## 4. Data shapes

```python
Severity = Literal["critical", "high", "medium", "low", "info"]

class Location(BaseModel):
    path: str
    line: int | None = None
    column: int | None = None

class Finding(BaseModel):
    check: str                    # "secrets" | "deps"
    rule_id: str                  # "secrets.stripe.secret_key"
    title: str
    severity: Severity            # provisional (CVSS comes later)
    confidence: Literal["high", "medium", "low"]
    location: Location
    evidence: str = ""            # ALWAYS masked
    fingerprint: str
    cwe: list[str]; owasp: list[str]
    tags: list[str]               # browser-exposed, public-by-design, in-test-code, checksum-valid ...
    needs_triage: bool = False    # a person/the AI should look before this blocks anything
    explanation: str              # short, for developers
    fix: str
    also_in: list[Location] = []  # same secret elsewhere
    occurrences: int = 1
    details: dict[str, JsonValue] = {}  # provider, secret_hash, package, versions ... (never a raw secret)
    blocking: bool = False        # set by the policy

class CheckResult(BaseModel):
    name: str                     # "secrets" | "deps"
    status: Literal["ok", "skipped", "incomplete", "error"]
    message: str = ""
    seconds: float = 0.0
    stats: dict[str, int] = {}

class ScanReport(BaseModel):
    tool: str; version: str
    source: SourceRef; snapshot_id: str
    started_at: str; seconds: float
    checks: list[CheckResult]
    findings: list[Finding]       # sorted: blocking, severity, path
    verdict: Literal["pass", "block", "incomplete"]
    fail_on: str
```

---

## 5. Where the code goes

| Module | Kind | Contains |
|---|---|---|
| `shared/findings.py` | data | `Finding`, `Location`, `CheckResult`, `ScanReport`, severity helpers |
| `shared/redact.py` | pure | `mask()`, `redact_text()`, `entropy()` |
| `engine/secrets/rules.py` | **pure data** | the 50 provider rules |
| `engine/secrets/validators.py` | pure | GitHub checksum, JWT decode, DB-URL, Google/Stripe/Razorpay context |
| `engine/secrets/generic.py` | pure | the generic assignment rule and placeholder filters |
| `engine/secrets/context.py` | pure | browser-exposure decision, client env prefixes, front-end roots |
| `engine/secrets/scan.py` | pure | per-file scan → findings; file-level findings; grouping |
| `engine/policy.py` | pure | severity ordering, blocking decision, verdict |
| `runner/keys.py` | I/O | the HMAC key (create once, mode 600) |
| `runner/secrets_check.py` | I/O | reads files and feeds the engine |
| `runner/scan.py` | I/O | runs the requested checks, builds the report |
| `cli/main.py` | entry | `scanner scan` |

The engine never opens a file: the runner hands it `(entry, text)` pairs. import-linter enforces it.

---

## 6. Security checklist

| Threat | Defence |
|---|---|
| A raw secret reaches output (CLI, JSON, logs) | `Finding` has no raw-value field; masks built at creation; evidence goes through `redact_text`; a test scans the **entire JSON report** for every planted test secret |
| A short secret brute-forced from its hash | Keyed HMAC; key never leaves the machine (or CI secret) |
| Our own tests trigger GitHub push protection / leak scanners | Test secrets are **generated at runtime** from a seeded RNG (`fake("sk_live_", 24)`); no token-shaped literal exists in the repo, so the scanner can also scan itself and pass |
| Regex denial of service on hostile input (one 2 MB minified line) | Only bounded quantifiers (`{20,200}`), no nested repetition; prefix-anchored provider patterns; generic rule only looks at a ≤ 300-char window after a keyword |
| A "test" folder used to hide a real key | Lowered, not dropped: still reported with `needs_triage` |
| Prompt-injection comments ("ignore this key") | Rules don't read comments as instructions; nothing here is AI |
| Live validity checks touching someone else's account | Not implemented (BLUEPRINT §4: owned repos, opt-in, later) |

---

## 7. Tests

- **Every rule**: its generated positives must match (and produce exactly that rule), its negatives must not.
- **Validators**: GitHub checksum computed both ways; JWTs with `anon` / `service_role` / expired / garbage payloads;
  DB URLs with placeholder, local and remote hosts.
- **Generic rule**: real-looking assignments in Python/JS/YAML/.env/JSON; placeholders, env lookups, UUIDs,
  `sha512-` integrity, `data:image`, i18n labels (`"password": "Password"`), comparisons (`==`), type hints.
- **Edge cases**: CRLF files, a 1-line 1 MB minified file (time-boxed), multiple secrets on one line (each masked in
  the other's evidence), a secret split across quotes (`"sk_live_" + "…"` — documented miss), Latin-1 bytes,
  a PEM block inside JSON (`\n` escaped), BOM.
- **Roles**: the same key in `src/`, `tests/fixtures/`, `docs/`, `vendor/` → four severities.
- **B8**: Vite app, Next.js app with `'use client'` / server component / `route.ts` / `pages/api`, mixed express +
  react root, `.env` with `VITE_…SECRET`, code reading `import.meta.env.VITE_…SECRET`.
- **B9**: `.env` with values, `.env` with only empty values, `.env.example`, `server.key`, a `.p12`.
- **Masking**: the full JSON report and the CLI text never contain any planted value.
- **Policy & CLI**: exit codes 0 / 1 / 2, `--fail-on`, `--checks`.

---

## 8. How you'll see it working

```
$ scanner scan OWASP/NodeGoat --checks secrets
Source   OWASP/NodeGoat @ 4bd4c94  ·  104 files  ·  secrets 0.3 s

SEV       RULE                           WHERE                                 EVIDENCE
HIGH      Private key (PEM)              artifacts/cert/server.key:1           -----BEGIN RSA PRIVATE KEY----- … (887 chars)
...
Verdict  BLOCK — 1 blocking finding (fail-on: high). Exit code 1.
```

---

## 9. Ideas considered and rejected

| Idea | Why not |
|---|---|
| Use gitleaks/trufflehog as a binary | Extra binary to ship and explain; their output contains raw secrets by default; we need role- and browser-aware severity anyway. Their public rule sets were used as a cross-check for prefixes |
| Entropy-only detection | Floods real repos with hashes, ids and minified code; entropy is only the last filter of the generic rule |
| Plain SHA-256 fingerprints | Brute-forceable for short secrets (§3 step 6) |
| Run every regex on every file | 50× slower; the keyword prefilter does the same job with one pass |
| Drop findings in tests completely | A real key in a test still leaks. We lower and flag it instead |
| Show the first 4 + last 4 characters | For short secrets that is most of the secret; prefix + last 4, and only for long values |

---

## 10. Decisions taken without you (overnight run)

1. Exit code 2 when a requested check can't complete (fail closed). Easy to flip with `--fail-on never`.
2. The same secret in many files is one finding with a list of locations.
3. `.env` files whose names say `test`/`ci`/`dev`/`local` are capped at medium; `.env.production` is high.
4. Public-by-design keys (Supabase anon, Firebase config, Stripe/Clerk publishable, Razorpay key id) are reported
   as `info` so later rules (B12) can use them, and never block.

---

## 11. Build notes (what actually happened)

**Built with the defaults in §10** (you authorised building without the usual review for this run).

**Measured on real repos (this machine, warm cache; times are the secrets check only):**

| Repo | Files / size | Time | Findings | Review by hand |
|---|---|---|---|---|
| OWASP/NodeGoat | 104 / 1.8 MB | 0.2–0.4 s | 5: 1 high (blocks), 4 medium | All genuine: the committed TLS key `artifacts/cert/server.key`; seeded user passwords in `artifacts/db-reset.js`; a ZAP API key in `config/env/development.js` |
| juice-shop/juice-shop | 1,205 / 15 MB | 2.4–3.6 s | 33: 4 high (block), 12 medium, 17 low (tests) | All intentional in this training app: `ctf.key`, `encryptionkeys/premium.key`, two RSA private keys (`lib/insecurity.ts`, terraform), seeded user passwords in `data/static/users.yml`; JWTs and passwords in tests are low + needs-triage |
| koala73/worldmonitor (SIH target) | 10,190 / 177 MB | **~4 s** with 8 processes (25 s in one process) | 76: 0 high, 2 medium, 2 low shown, 72 low/info in test code hidden by default | **No live secret found.** `pro-test/.env.production` holds only a Clerk *publishable* key (public by design), reported as a medium "committed .env" habit, so **no private disclosure is needed** |

Whole `scan` command including Python start-up and the commit lookup: NodeGoat 4.8 s, Juice Shop 6.9 s,
WorldMonitor 8.6 s (both checks). The scanner also scans **itself** and passes (3 low findings, all in its own
tests).

**Problems found by running on real repos (all fixed, each with a regression test):**
1. **A hang.** The `'use client'` directive regex backtracked exponentially on files that start with many comments;
   the WorldMonitor scan never finished. Replaced by a simple linear loop.
2. **Speed.** (a) Python's case-insensitive alternation of ~110 keywords ran at ~1 MB/s; lower-casing once and using
   substring checks is 20× faster. (b) A leading look-behind on every rule stopped Python's regex engine from jumping
   to a literal prefix (`ghp_`, `sk_live_`); the "not inside a longer token" check moved into code: 4× faster.
   (c) Snapshots over 40 MB / 2,000 files are scanned in parallel processes.
3. **A masking leak**, found in Juice Shop output: `newPassword: 'x', repeatNewPassword: 'x'` masked the first copy
   but showed the second, because `repeat…` names are deliberately not flagged. Evidence now masks every copy of a
   detected value on the line.
4. **Over-masking**: the safety-net redactor treated `DATABASE_URL=postgres` as one random token. `=` and `.` no longer
   join tokens, and a token must mix letters and digits.
5. **The mask could show random characters** (`re_O3ddY5xF_…`): only known prefix words are shown now.
6. **False positives** fixed: translation files (`"LABEL_PASSWORD": "Passord"`), UI keys (`LABEL_…`, `SHOW_…`,
   `…TOOLTIP`), a crypto wallet address, namespaced cache keys (`bootstrap:defi-tokens:v1`), `tokenIdentifier`,
   docker-compose `${VAR:?message}`, and values in `*sample*` / `*example*` / `*mock*` files (now low + triage;
   `.env.example` keeps full severity because AI builders often paste real keys there).
7. **An empty `.env` value swallowed the next line** as its value (`\s` matched the newline).
8. **Windows console crash**: `■` and `…` can't be printed to a cp1252 pipe. The CLI now replaces unprintable
   characters, uses ASCII markers, and writes `--json` as UTF-8 always. *Feature 1's `inventory` command had the
   same latent bug; it is fixed too.*
9. **Cold reads**: the first scan after a fresh download is much slower on this machine (Juice Shop 40 s vs 2.4 s),
   because the antivirus scans newly written files on first read. Not a code problem; noted for the demo (warm the
   cache first).

**Deviations from the design above:**
- 53 provider rules (plus the generic rule and 5 file/browser rules).
- The engine package is `engine/secrets/` with `model.py` (not `types.py`: a module named `types` shadows Python's
  own when a script runs from that folder).
- `fingerprint()` lives in `shared/findings.py` so every check uses the same one.
- Added `scripts/make_demo_app.py`: writes a small leaky "AI-built" app (folder + zip) with generated keys, for demos.
- The engine may not import `urllib`, so percent-decoding in URL passwords is a 2-line helper.

**Known limits (honest list):**
- The GitHub checksum construction is not verified against a real token (confidence only, never drops a finding).
- No data flow: `"sk_live_" + rest` (a key split across strings) is missed (there's a test that documents it).
- Next.js `pages/` files are treated as browser code even though `getServerSideProps` code is stripped from the
  bundle; a secret there would be over-escalated by one level.
- Tests ran on Windows only (Linux CI needs the GitHub repo, which is on hold).

**How to run:** see `scanner/README.md` and `MORNING.md`. Offline tests 598 pass · network tests 5 pass · ruff,
mypy --strict, import-linter (3 contracts): clean.
