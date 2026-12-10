# Feature 3 — Dependencies: known-vulnerable and made-up / suspicious packages

*Status: **BUILT (9 Dec, overnight run)**. See §11 for measured results and what changed during the build.*
*Related: BLUEPRINT §5 C17 (known-vulnerable packages) and C19 (made-up / typo-squat / suspicious packages) ·
ARCHITECTURE §10A.2 (supply-chain intelligence) · Feature 1 (lockfiles are always kept) · Feature 2 (Findings,
policy, `scan` command).*

---

## 1. What this feature does (plain words)

An app is mostly other people's code. This feature reads the app's **package lists** (lockfiles and manifests,
for JavaScript and Python) and answers two questions:

1. **Is any package version known to be vulnerable?** It asks OSV.dev (Google's open vulnerability database, which
   merges GitHub, PyPI and npm advisories) and turns the answer into *one actionable finding per package*:
   "lodash 4.17.15 has 5 known vulnerabilities (1 high). Upgrade to 4.17.21: it fixes all 5."
2. **Is any package made up or suspicious?** AI assistants invent package names. A USENIX Security 2025 study of
   576,000 generated code samples found **~19.7%** of recommended packages did not exist (5.2% for commercial
   models, 21.7% for open-source ones); **43%** of the invented names came back on every re-run of the same
   prompt, so attackers can predict them and publish malware under them ("slopsquatting"). Only 13.4% were 1–2
   characters away from a real name, so a typo check alone is not enough: we ask the registry whether the
   package exists at all. (Socket's 2025 follow-up measured 4.6–6.1% for frontier models.) We also flag brand-new
   packages, near-copies of popular names, and install scripts in unknown packages.

---

## 2. Scope

**In this feature**
- Pure parsers: npm `package-lock.json` v1/v2/v3 (+ `npm-shrinkwrap.json`), `yarn.lock` v1 and Berry (v2+),
  `pnpm-lock.yaml` v5/v6/v9, `requirements*.txt` (pins, ranges, extras, markers, hashes, `-r` includes inside
  the snapshot, pip-compile `# via` comments), `poetry.lock`, `uv.lock`, `Pipfile.lock`; and, **only when a
  project has no lockfile**, `package.json` / `pyproject.toml` / `Pipfile` ranges
- Direct vs transitive and **dev vs prod** (from lock flags, or computed by walking the lockfile's dependency graph)
- npm semver (with prereleases and ranges) and PEP 440 (via `packaging`) version logic
- OSV batch query + advisory details, cached on disk; severity from GHSA labels or a CVSS 3.x calculator;
  smallest fixing version; aliases (CVE/GHSA/PYSEC) merged
- Registry checks (npm, PyPI) for **direct** dependencies: missing, brand-new, near a popular name, install scripts,
  deprecated, version not published; private registries and dependency-confusion setups
- `scanner scan --checks deps` (and `--offline` = parse only)

**Not in this feature**
| Later | How it plugs in |
|---|---|
| Reachability (C18) | Findings carry package + version; the App Model's import graph will adjust severity |
| Licences (C20), SBOM (C21) | The parsed `Dependency` list *is* the SBOM's component list |
| New-advisory alerts (H48) | Re-run the OSV step over a stored component list; no rescan |
| Maintainer-change signal | Needs per-version maintainer history; a later registry pass |
| Other ecosystems (Go, Rust, Ruby) | One parser + an OSV ecosystem name each |

---

## 3. How it works, step by step

```
Snapshot ─► 1 find package files ─► 2 parse (pure) ─► 3 dedupe + dev/prod ─┬─► 4 OSV batch ─► 5 details (cached) ─► 6 match + group
                                                                           └─► 7 registry checks (direct deps) ─────────────────► 8 findings
```

### Step 1 — Find package files, per project
For each project root from Feature 1 (monorepos have several), take its lockfile(s); the matching manifest
(`package.json`, `pyproject.toml`, `Pipfile`) tells us which dependencies are **direct** and which are **dev**.
A manifest is parsed *as the dependency list* only if the project has **no lockfile** ("unpinned: can't be sure").
Workspace lockfiles at the repo root cover their member packages. `.npmrc`, `requirements` index options and
`[[tool.poetry.source]]` / `[[tool.uv.index]]` tell us about private registries.

### Step 2 — Parse (pure, never crashes)
Each parser takes text and returns `ParseResult(deps, warnings)`. Malformed input (bad JSON/YAML/TOML, a
truncated file) produces a **warning**, never an exception, so one broken lockfile can't hide the others.
PyYAML is the one new parsing dependency (see §9): `pnpm-lock.yaml` and Berry `yarn.lock` are real YAML with
quoting rules a hand parser would get wrong. It is used with `safe_load` only (no arbitrary object construction).

| Source | Direct / dev from |
|---|---|
| package-lock v2/v3 | `packages[""]` (and workspace entries) + `dev`/`devOptional` flags |
| package-lock v1 | `package.json` + `dev` flags |
| yarn v1 / Berry | `package.json` + **graph walk** over each entry's `dependencies` |
| pnpm v5/v6 | `importers` + `dev` flags; v9 (no flags) → **graph walk** over `snapshots` |
| requirements*.txt | file name (`requirements-dev.txt`, `requirements/test.txt` → dev); pip-compile `# via -r` → direct |
| poetry.lock / uv.lock / Pipfile.lock | `pyproject.toml` / root package entries / `Pipfile` |

**Graph walk:** a package reachable from any *prod* direct dependency is prod; reachable only from dev ones →
dev. This is better than "unknown": dev-only findings are lowered, and that must be earned, not assumed.

### Step 3 — Dedupe
Key: `(ecosystem, normalized name, version)`. Names are normalised (PyPI: PEP 503 `Django_REST.framework` →
`django-rest-framework`; npm: lower-case). If any occurrence is prod, the package is prod; if any is direct,
it is direct. Locations of all occurrences are kept for the report.

### Step 4 — OSV batch query
`POST https://api.osv.dev/v1/querybatch` with ≤ 1000 queries per request (verified: the response has, per query,
only `{id, modified}` pairs, and `{}` when there are none). A query that returns `next_page_token` is re-sent
with that token, alone, until done. Ecosystems: `npm`, `PyPI`.
**Unpinned ranges** (manifest-only projects): we query the **lowest version the range allows** (`^4.17.0` →
4.17.0; `>=2.0,<3` → 2.0). If that version is vulnerable we then check whether the *fix* is inside the range:
- fix inside the range → "a fresh install gets the fixed version; pin it with a lockfile" (low);
- fix outside the range, or no fix → every allowed version is affected: the advisory's own severity, confidence medium.

### Step 5 — Advisory details, cached
`GET https://api.osv.dev/v1/vulns/{id}` for each **unique** id, 8 at a time, cached on disk for 24 h. The
`modified` time from step 4 invalidates a cached copy early, so a changed advisory is refetched.
Batch answers are cached for 6 h (new advisories show up within hours, not a day).

### Step 6 — Match, score, group
For each advisory: find the `affected` entry for *this* package (one advisory often lists several packages,
e.g. `lodash` and `lodash-es`), then:
- **Fixed version:** the smallest `fixed` event greater than our version whose range we're inside
  (events `introduced` / `fixed` / `last_affected`; SEMVER ranges compared with npm semver, ECOSYSTEM ranges with
  PEP 440 for PyPI). `last_affected` only → "no fix released yet".
- **Severity:** GitHub's reviewed label (`database_specific.severity`: LOW/MODERATE/HIGH/CRITICAL) if present,
  else our **CVSS 3.x base-score calculator** on the `CVSS_V3` vector (tested against published NVD scores),
  else `medium` with the tag `unscored`. (CVSS 4 vectors are kept as data; a calculator comes with F37.)
- **Aliases:** advisories that share a CVE/GHSA/PYSEC id are merged (OSV returns both `PYSEC-2019-217` and
  `GHSA-462w-v97r-4m45` for the same Jinja2 bug).

Then **one finding per package version**: severity = worst advisory; title "lodash 4.17.15: 5 known
vulnerabilities"; fix = "upgrade to 4.17.21 (fixes 5 of 5)"; the upgrade target is the smallest version that fixes
*all* fixable advisories. Adjustments: **dev-only** → one level down, tag `dev-only`; **transitive** → note
"comes in through another package: upgrade the parent or add an override".

### Step 7 — Registry checks (C19), direct dependencies only
Transitive packages were chosen by package authors, not by the app's (AI) author, and checking thousands of them
would be slow and noisy. For each direct dependency from the public registry:
1. **Popular names are skipped** (bundled top-5,000 npm list + a curated top PyPI list): they exist and are
   reputable, and this saves most requests.
2. npm: `GET registry.npmjs.org/<name>` (scoped names `@scope%2Fname`) with the small "abbreviated" format;
   `GET api.npmjs.org/downloads/point/last-week/<name>`. PyPI: `GET pypi.org/pypi/<name>/json`.
3. Signals:

| Signal | Finding | Severity |
|---|---|---|
| 404 from the registry | **Package does not exist**: likely made up by an AI; anyone can register it | critical |
| …but the name is under a private registry / scope | can't verify (info) | info |
| …and pip has an `--extra-index-url` | **dependency confusion**: pip may pick a public impostor | high |
| first published < 30 days ago | new package | medium (high with any other signal) |
| ≤ 2 edits from a popular name (len ≥ 5), or separator/scope swap (`react_dom`, `types-react`) | possible typo-squat | high if new or < 1,000 weekly downloads, else low |
| the locked/declared version has an install script, package not popular | runs code on `npm install` | high if barely used (< 1,000 downloads/week); not reported on its own for established packages |
| locked version not published | version missing (yanked or invented) | medium |
| deprecated version | deprecated | low |
| git / url / file dependency | not checked (noted in stats) | — |

The typo check uses a **deletion index** (all 1-character deletions of every popular name, built once): a
candidate pair shares a deletion, then a Damerau–Levenshtein check confirms distance ≤ 2. That is O(name length)
per lookup instead of 5,000 distance computations.

### Step 8 — Network behaviour (all in `scanner/intel`, none in the engine)
- `httpx` with `trust_env=True` (honours `HTTPS_PROXY`, which this network needs), connect 10 s / read 30 s.
- Retries on 429 / 5xx / connection errors: 3 attempts, exponential backoff, `Retry-After` honoured (capped).
- A polite `User-Agent` naming the tool and version (no personal data).
- If the first request fails to connect: one clear message ("Can't reach api.osv.dev. Offline or behind a
  proxy? Set HTTPS_PROXY, or use --offline to only parse.") and the deps check is **incomplete** → exit code 2
  (fail closed). Registry failures for single packages become warnings.
- `--offline`: parse and count only; the check says so; the verdict is not "incomplete" (you asked for it).

---

## 4. Data shapes

```python
class Dependency(BaseModel):          # shared: becomes the SBOM component list later
    ecosystem: Literal["npm", "PyPI"]
    name: str                         # normalised
    version: str | None               # exact if locked/pinned, else None
    spec: str | None                  # declared range ("^4.17.0", ">=2,<3")
    direct: bool
    dev: bool
    source: Literal["registry", "git", "url", "file", "workspace"]
    path: str                         # the lockfile/manifest it came from
    line: int | None
    project: str                      # project root

class Advisory(BaseModel):            # one merged OSV advisory for one package version
    id: str; aliases: list[str]; summary: str
    severity: Severity; cvss_vector: str | None; cvss_score: float | None
    fixed: str | None                 # smallest fixing version for OUR version
    url: str

class PackageMeta(BaseModel):         # registry facts (intel layer → engine)
    exists: bool | None               # None = couldn't check
    created: datetime | None; weekly_downloads: int | None
    versions: list[str]; install_script_versions: list[str]; deprecated_versions: list[str]
```

Findings use Feature 2's `Finding`, with `details` = package, version, ecosystem, direct, dev, advisories
(id, aliases, severity, fixed), fix version.

---

## 5. Where the code goes

| Module | Kind | Contains |
|---|---|---|
| `shared/deps.py` | data | `Dependency`, `ParseResult`, `Advisory`, `PackageMeta` |
| `engine/deps/npm_semver.py` | pure | semver parse/compare, ranges, lowest-allowed version |
| `engine/deps/pyversions.py` | pure | PEP 440 helpers (packaging), PEP 503 names, Poetry `^`/`~` ranges |
| `engine/deps/parsers/*.py` | pure | one module per format + `collect.py` (per-project orchestration) |
| `engine/deps/cvss.py` | pure | CVSS 3.x base score |
| `engine/deps/osv.py` | pure | advisory matching, fixed version, severity, alias merge, grouping → findings |
| `engine/deps/suspicious.py` | pure | popular lists, deletion index, Damerau–Levenshtein, registry signals → findings |
| `intel/http.py` | network | client factory, retries, offline detection |
| `intel/cache.py` | disk | JSON cache with TTLs, atomic writes |
| `intel/osv_client.py`, `intel/registry.py` | network | OSV and npm/PyPI calls |
| `runner/deps_check.py` | I/O | reads files, calls parsers → intel → engine |

import-linter: the engine may not import `scanner.intel`, `httpx`, `urllib`, `http`, `socket`, `ssl`,
`subprocess`, `concurrent`, `multiprocessing`; `shared` may not import any of our layers.

---

## 6. Security checklist

| Threat | Defence |
|---|---|
| Hostile lockfile (huge, deeply nested, YAML tricks) | Size cap from Feature 1 (20 MB); `yaml.safe_load` (no object construction; CSafeLoader when available); recursion-free parsers (npm v1's nested tree walked with an explicit stack) |
| Package names injected into URLs | Names validated against npm/PyPI name rules before any request; path-quoted (`@scope%2Fname`) |
| Leaking which private packages a company uses | Names under a private registry/scope are **never sent** to the public registry; OSV is still asked (it's an anonymous public database) but can be skipped with `--offline` |
| A slow or hostile server stalling the scan | Timeouts, capped retries, capped `Retry-After`, at most 8 parallel requests |
| Cache poisoning across scans | Cache stores only public data (OSV, registry metadata), keyed by URL; atomic writes |
| False "PASS" when OSV is down | Check becomes `incomplete`; verdict incomplete; exit 2 |

---

## 7. Tests (all offline; network tests marked)

- Each parser: real-shaped samples (scoped names, aliases, workspaces, git/file deps, peer suffixes, CRLF), plus
  malformed/truncated/empty input → warnings, never exceptions; a 20,000-package synthetic lockfile (time-boxed).
- Graph walk: dev-only vs shared transitive packages.
- npm semver: ordering incl. prereleases and build metadata; `^ ~ x * - ||` ranges; lowest allowed version.
- PEP 440 / Poetry ranges; PEP 503 names.
- CVSS 3.x: published NVD vectors → scores.
- OSV matching with **recorded real advisories** (lodash, jinja2): affected entry selection, fixed version,
  alias merge, grouping, dev-only lowering, unpinned-range logic.
- Client: fake `httpx` transport: batching > 1000, pagination tokens, 429 with Retry-After, 503 then success,
  connection refused → incomplete, cache hit = zero requests, `modified` invalidation.
- Registry: 404 → missing; private scope → not requested; extra-index-url → dependency confusion; typo-squat
  (`expres`, `reqeusts`, `react_dom`); new package; install script.
- `pytest -m network`: real OSV for lodash 4.17.15 and a real 404 from npm and PyPI.

---

## 8. How you'll see it working

```
$ scanner scan juice-shop/juice-shop --checks deps
  deps     packages 1,4xx (direct 9x) · lockfiles 2 · advisories 1xx · registry checks 2x
! CRITICAL deps  jsonwebtoken 0.4.0: 3 known vulnerabilities         package.json:..   upgrade to 9.0.0 (fixes 3 of 3)
...
```

---

## 9. Ideas considered and rejected

| Idea | Why not |
|---|---|
| Write our own YAML parser for pnpm/yarn Berry | YAML quoting/anchors are easy to get subtly wrong; PyYAML `safe_load` is the standard, safe choice. **One new dependency, justified** |
| `rapidfuzz` for name similarity | A 30-line Damerau–Levenshtein plus a deletion index is fast enough and explainable line by line |
| Run `npm audit` / `pip-audit` | Needs the package managers installed and network access to their own services; can execute code (install hooks). We never execute target code |
| Check every transitive package on the registry | Thousands of requests per scan; the AI-hallucination risk is in what the app *declares* |
| Bundle hugovk/top-pypi-packages | Its repository declares no licence, so we can't redistribute it. We ship a hand-curated list of well-known PyPI names instead (names are facts) and document the gap |
| Fail the scan when one registry lookup fails | One flaky request would block every deploy; per-package failures become warnings, only OSV being unreachable fails closed |

---

## 10. Decisions taken without you (overnight run)

1. Registry checks only for **direct** dependencies; transitive ones get OSV only.
2. Manifest-only projects are scanned (lowest allowed version), clearly marked lower confidence.
3. Bundled popular lists: npm top 5,000 (npm-high-impact, MIT, attributed in the file); PyPI: a hand-curated list.
4. A missing direct package is **critical** (it blocks), because an attacker can publish it at any time.

---

## 11. Build notes (what actually happened)

**Built with the defaults in §10.** New dependencies: `pyyaml` (+ `types-pyyaml` for mypy) and `packaging`, made
explicit (it was already installed through pytest).

**Measured on real repos (deps check only):**

| Repo | Packages (direct / dev-only) | Package files | Cold (empty cache) | Warm | Result |
|---|---|---|---|---|---|
| OWASP/NodeGoat | 1,091 (36 / 711) | 1 | 12–21 s | 1.5 s | 84 vulnerable packages (grouped from 142 package versions), incl. **fsevents 1.2.9 flagged as known malware** (`MAL-2023-462`); 4 deprecated |
| juice-shop/juice-shop | 1,679 (154 / 604) | 2 | 15–25 s | 1.0 s | 40 vulnerable packages, 7 critical, incl. the deliberately ancient `jsonwebtoken` 0.1.0/0.4.0 and `marsdb` (no fix exists) |
| koala73/worldmonitor | 2,645 (136 / 1,146) | 14 (monorepo) | 14 s | 1–2 s | 5 vulnerable packages (2 high, both inside `docker/umami/runtime`), 1 deprecated. A well-maintained project |
| demo app (`scripts/make_demo_app.py`) | 8 | 2 | 4 s | — | Finds the invented npm and PyPI packages (critical), the `reqeusts` typo (and "did you mean requests"), lodash 4.17.15 and jinja2 2.10 |

Cold time is dominated by fetching advisory details (hundreds of GETs through the proxy, 16 at a time).

**Problems found while building and on real repos (all fixed, with tests):**
1. **Monorepo coverage**: a root lockfile was treated as covering *every* sub-project, so a separate `tools/`
   package was ignored. Now a sub-project counts as covered only if the ancestor lockfile mentions its path
   (npm/pnpm/yarn/uv workspaces all do).
2. `name @ https://…/x.tar.gz` requirements were skipped as local archives.
3. `requirements/dev.txt` style files were missed (Feature 1 only labels `requirements*.txt` as lockfiles);
   the deps check now recognises any `.txt` inside a `requirements/` folder.
4. **Noise**: NodeGoat produced 142 findings because each version of a package was its own finding. Now one
   finding per package lists all its vulnerable versions and one upgrade target.
5. **Malware advisories** (`MAL-*`, from OpenSSF's malicious-packages feed) had no severity and showed as
   "medium". They are now critical, titled "Known MALICIOUS package version", and never lowered for dev-only.
6. **Locations**: nested lockfile copies all pointed at the first copy's line; pnpm entries had no line. Each lock
   entry now gets its own line, and direct dependencies point at `package.json` / `pyproject.toml` /
   `requirements.txt`, the line you actually edit.
7. **Install-script noise**: packages with millions of weekly downloads (sqlite3, fontawesome) were flagged just for
   having an install script. An install script now only counts for barely-used packages.
8. **A 44-second re-scan with zero network requests**: 2,600 small cache files, each scanned by the antivirus on
   first read. The cache is now 16 shard files per kind; the warm re-scan dropped to 1–2 s.
9. Counts added after a result object was created were silently lost (pydantic copies dicts on creation).

**Deviations from the design above:**
- Typo check: OSA (Damerau–Levenshtein) distance ≤ 1 for names of 5–7 characters, ≤ 2 for longer ones; names under 5
  characters are never compared (everything short is near something).
- Registry results are cached 24 h; OSV batch answers 6 h; advisory details 24 h (or until OSV says they changed).
- `Pipfile.lock` without a `Pipfile`: every entry is treated as direct (we can't tell), which only means a few
  extra registry lookups.
- Not done: CVSS 4 scoring (GitHub labels and CVSS 3 cover every advisory seen in the trials), `bun.lock`,
  the maintainer-change signal, PyPI download counts (PyPI's JSON API has none; the first-release date is used instead).

**How to run:** see `scanner/README.md` and `MORNING.md`.
