# Feature 1 — Get the code in (safely and efficiently)

*Status: **BUILT (9 Dec)** — see §11 for measured results and what changed during the build.*
*Related: BLUEPRINT §5 feature A1–A3 · ARCHITECTURE §4 step 2 "Snapshot", §6 isolation · TECH_SPEC §2.3.*

---

## 1. What this feature does (plain words)

Before we can check an app, we need a clean, trustworthy copy of its code. This feature:
1. accepts code from **a GitHub repo, a zip file, or a folder on your computer**;
2. pins it to an **exact version** (a commit), so a scan is repeatable;
3. downloads it **without wasting space**: junk is thrown away while it streams in;
4. unpacks it **safely**, because the code may be hostile;
5. **labels every file** (what language, what role: real code, test, config, secret file and so on);
6. **remembers** versions it has already fetched, so the same version is never downloaded twice.

The output is a **Snapshot**: a folder of the files that matter, plus an inventory describing each one. Every later feature (secrets, routes, packages, AI review) reads the Snapshot instead of fetching anything itself.

---

## 2. Scope

**In this feature**
- Three ways in: GitHub repo URL (public), zip upload, local folder
- Resolve "branch / tag / commit / nothing" to an exact commit
- Streamed download with skip-while-streaming filters and hard limits
- Safe unpacking (path tricks, links, archive bombs, device files)
- File inventory: language, role, size, content hash, minified/binary flags
- Project hints: where the sub-projects are (monorepos) and likely frameworks
- Cache by commit
- A developer command to try it: `inventory <repo-or-zip-or-folder>`
- The project skeleton it lives in (uv workspace, tests, lint, type checks)

**Not in this feature (planned to plug in later without rework)**
| Later feature | How Feature 1 prepares for it |
|---|---|
| Private repos (GitHub App) | The downloader already accepts an optional access token |
| "Only fetch what changed" (incremental) | Every file gets a content hash; Snapshots record their commit, so the next scan can diff against them |
| URL-only scanning | Separate input type; the Snapshot simply has no code files |
| Secrets in git history | Needs a real `git clone`; it will be a separate, opt-in source type |
| GitLab / Bitbucket | Downloaders sit behind one interface; adding a host = one new adapter |
| Web API + UI | Feature 1 is a library + dev command; the API calls the same functions later |

---

## 3. How it works, step by step

```
 input ──► 1 Parse & validate ──► 2 Resolve to commit ──► 3 Cache check ──┬─ hit ──► Snapshot (0 bytes downloaded)
                                                                         └─ miss
                                                                             ▼
                          6 Inventory & hints ◄── 5 Safe write ◄── 4 Stream + filter ◄── download
                                   │
                                   ▼
                          7 Save to cache ──► Snapshot
```

### Step 1 — Parse and validate the input
Accepted GitHub forms (all normalized to `owner/repo` + optional ref):
- `https://github.com/owner/repo`
- `https://github.com/owner/repo/tree/<branch-or-tag-or-sha>`
- `https://github.com/owner/repo/commit/<sha>`
- `github.com/owner/repo`, `owner/repo`, trailing `.git` or `/` tolerated

Rejected with a clear message: other hosts (for now), malformed names, `..` tricks.
Owner/repo names are checked against GitHub's allowed characters **before** they go anywhere near a URL.

### Step 2 — Resolve to an exact commit
**Improvement over the obvious approach:** the obvious way is GitHub's REST API, but that allows only **60 requests/hour** without a login, which a demo with many scans would exhaust. Instead we use `git ls-remote https://github.com/owner/repo <ref>`, the same lightweight call `git` uses. It is not subject to that REST limit and returns the exact commit in one small request.
- No ref given → the default branch (`HEAD`).
- A full 40-character commit → used as-is.
- A short commit (e.g. `a1b2c3d`) → refused with "please give the full commit or a branch name". Short hashes can be ambiguous, and resolving them needs the rate-limited API.
- "Not found" → *"Repo not found, or it's private. Private repos will be supported through our GitHub App."* GitHub deliberately returns the same answer for both cases.

**Verified on 9 Dec** (against OWASP/NodeGoat):
- default branch → commit in **one call (~3 s from this machine)**;
- a missing repo → `git` exits with code **128** + "Repository not found";
- **a missing branch → empty output with exit code 0**, *not* an error. We must treat "no lines returned" as "branch/tag not found" explicitly, or we'd scan nothing and report "clean";
- `git` must run with **`GIT_TERMINAL_PROMPT=0`** (and no credential helper), otherwise a private/missing repo can make it **wait forever for a password prompt** on a server.

### Step 3 — Cache check
The cache key is `github:owner/repo@<commit>`. Code at a commit never changes, so a hit is always valid.
For zips the key is the file's SHA-256; local folders are never cached (they change, and are already on disk).

### Step 4 — Stream and filter (the space saver)
Download `https://codeload.github.com/owner/repo/tar.gz/<commit>`: one compressed file of the latest code, **without git history**.
The archive is read **as it streams in**, entry by entry, and each entry is kept or skipped **before** anything touches disk:

| Skipped (counted, never written) | Rule |
|---|---|
| Dependency folders | `node_modules/`, `.venv/`, `venv/`, `site-packages/`, `bower_components/`, `vendor/bundle/` |
| Build output | `dist/`, `build/`, `.next/`, `out/`, `coverage/`, `__pycache__/`, `.turbo/`, `.cache/` |
| Media and fonts | images, audio, video, fonts, `.pdf`, `.psd` (by extension) |
| Archives and binaries | `.zip`, `.tar`, `.gz`, `.jar`, `.exe`, `.dll`, `.so`, `.wasm`, `.pyc`, and anything whose first 8 KB contains a NUL byte |
| Oversized files | > 2 MB for source/config files (most real source files are far smaller; huge ones are usually generated) |

| **Always kept** even if they look skippable | Why |
|---|---|
| `.env`, `.env.*` (not `.env.example`… that's kept too, but labelled differently) | Secret files are exactly what we're looking for |
| Lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, `requirements*.txt`) up to **20 MB** | Needed for the package checks |
| Dotfiles and config (`.npmrc`, `.github/workflows/*`, `firebase.json`, `supabase/**`) | Common places for leaked tokens and open database rules |
| Source maps (`*.map`) up to 5 MB | They can contain the original source, including secrets |

### Step 5 — Safe writing (the code may be hostile)
Every entry passes Python's built-in archive safety check (`tarfile.data_filter`, Python 3.12+) **and** our own rules:
- the path, after removing GitHub's top folder (`owner-repo-<sha>/`), must stay **inside** the snapshot folder: no `../`, no absolute paths, no Windows drive letters;
- **symlinks and hardlinks are not created**; they're recorded in the inventory as "link → target" (a link pointing outside the repo is itself suspicious, so a later feature can flag it);
- device files and other special entries are dropped;
- file names are checked for **case collisions** (`Config.py` vs `config.py`), which would overwrite each other on Windows/macOS; the second one is renamed and noted;
- **hard limits** stop the download immediately: 200 MB downloaded, 500 MB unpacked, 20,000 kept files, 2 minutes total;
- **archive-bomb check for zips:** reject if total unpacked size > 500 MB, or any entry expands more than 100× its compressed size;
- nested archives are **not** unpacked.

When a limit is hit, the user gets an honest message, e.g. *"This repo is larger than the web scanner's limit (200 MB). Run the scanner in GitHub Actions or on your machine instead."*, and a list of what was skipped and why. Never a silent partial result.

### Step 6 — Inventory and project hints
For each kept file:

| Field | How |
|---|---|
| `path`, `size` | from the archive |
| `sha256` | computed while writing (no second read); enables incremental scans and AI caching later |
| `language` | by extension + special names (`Dockerfile`, `Makefile`): python, javascript, typescript, jsx/tsx, json, yaml, toml, sql, html, css, shell, dockerfile, env, markdown, other |
| `role` | **source · test · fixture · config · secret-file · lockfile · manifest · docs · generated · vendored · ci** |
| `minified` | `.min.js`, or average line length > 500 characters |
| `generated` / `vendored` | path patterns **plus the repo's own `.gitattributes` `linguist-generated` / `linguist-vendored` marks**, the same convention GitHub itself uses |
| `encoding` | UTF-8 if valid, otherwise flagged; text is read with replacement so odd bytes never crash a later step |

**Why roles matter:** later features treat them differently. A key in `tests/fixtures/` is probably fake (lower severity, AI double-checks); a key in `src/config.py` is serious; a vendored minified file isn't the user's code.

**Project hints** (cheap now, valuable later):
- **project roots:** every folder with its own `package.json` / `pyproject.toml` / `requirements.txt` (monorepos often hold a `frontend/` and a `backend/`);
- **framework hints** from manifests: `fastapi`, `flask`, `django` in Python dependencies; `next`, `react`, `vite`, `express`, `fastify` in `package.json`; `supabase` / `firebase` usage;
- **package managers** in use.

These are *hints*, not conclusions; the route-reading features confirm them from the code.

### Step 7 — Save to the cache
`<cache>/github/owner/repo/<commit>/` + `manifest.json` (the inventory). A **lock per commit** stops two scans of the same commit from downloading it twice at the same moment.
**Eviction:** oldest-first once the cache exceeds 2 GB, and anything older than 24 hours is removed. The host's disk is temporary anyway, so the cache is a speed-up, never a source of truth.

---

## 4. What the Snapshot looks like (data shape)

```python
class SourceRef(BaseModel):
    kind: Literal["github", "zip", "local"]
    display: str                    # "OWASP/NodeGoat@a1b2c3d" — what we show users
    owner: str | None = None
    repo: str | None = None
    requested_ref: str | None = None   # what the user typed ("main", a tag, ...)
    commit_sha: str | None = None      # what we actually scanned

class FileEntry(BaseModel):
    path: str                        # always forward slashes, relative to the snapshot root
    size: int
    sha256: str
    language: str
    role: Literal["source", "test", "fixture", "config", "secret_file", "lockfile",
                  "manifest", "docs", "generated", "vendored", "ci"]
    minified: bool = False
    link_target: str | None = None   # set for symlinks (not created on disk)

class SkipSummary(BaseModel):
    by_reason: dict[str, int]        # {"node_modules": 1834, "media": 120, "too_large": 3, ...}
    examples: dict[str, list[str]]   # up to 5 example paths per reason

class Snapshot(BaseModel):
    id: str                          # cache key
    source: SourceRef
    root: str                        # folder on disk
    files: list[FileEntry]
    skipped: SkipSummary
    project_roots: list[str]
    framework_hints: list[str]
    stats: SnapshotStats             # bytes downloaded, bytes kept, file counts, seconds, cache_hit
```

---

## 5. Where the code goes (keeps the engine pure)

| Module | Kind | Contains |
|---|---|---|
| `packages/engine/inventory/` | **pure** (no network, no disk writes) | path rules, classification, language/role detection, `.gitattributes` parsing, project hints |
| `packages/ingest/` | I/O | `github.py` (resolve + stream), `zipfile_source.py`, `local.py`, `safe_write.py`, `cache.py`, `limits.py` |
| `packages/cli/` | entry point | `inventory` developer command |

The pure part decides *what* to keep and *how* to label it; the I/O part only moves bytes. So all the tricky rules are testable without a network.

---

## 6. Security checklist for this feature

| Threat | Defence |
|---|---|
| Path traversal / absolute paths in archives | `data_filter` + our containment check on the final resolved path |
| Symlink tricks (link to `/etc/passwd`, link then write through it) | Links are never created on disk; only recorded |
| Archive / zip bombs | Byte caps during streaming; per-entry expansion ratio for zips |
| Huge repos exhausting disk/memory | Streaming (never whole-archive in memory), hard caps, early abort |
| Slow-drip downloads holding a worker | Connect timeout 10 s, idle-read timeout 30 s, total 2 min |
| Injection via repo names | Strict name validation; `git ls-remote` called with an argument list, never a shell string |
| Windows reserved names (`CON`, `NUL`) / case collisions | Detected and renamed, noted in the inventory |
| Code ever executed | Never. No install, no build, no scripts |
| Other users' code leaking between scans | One folder per commit, read-only after writing; the cache is per source |

---

## 7. How we'll test it

- **Unit (pure rules):** ~60 path/role/language cases from a table, e.g. `tests/fixtures/keys.py` → `fixture`, `frontend/.env.production` → `secret_file`, `static/app.min.js` → `vendored`+`minified`, `supabase/migrations/001.sql` → `config`.
- **Attack archives** (built inside the tests, never downloaded): `../../evil.txt`, an absolute path, a symlink to outside, a hardlink, a device entry, a 1 GB "bomb" that's tiny compressed, 25,000 tiny files, a `CON.txt` entry, case-colliding names. Each must be **refused or neutralized**, with the reason recorded.
- **Cache:** the second run of the same commit makes **zero** network requests (checked with a fake transport that counts calls).
- **Real repos (online, run separately):** a tiny public repo, OWASP NodeGoat, and one repo that must hit the size limit and fail politely.
- **Windows + Linux:** you develop on Windows, the server runs Linux, so tests run on both in CI.

---

## 8. How you'll see it working

```
> inventory https://github.com/OWASP/NodeGoat

Source     OWASP/NodeGoat @ <commit>  (default branch)
Download   x.x MB in y.y s
Kept       nnn files (x.x MB)    Skipped  nnn files
  skipped: media 31 · too_large 2 · binary 4 ...
Roles      source 80 · test 12 · config 9 · docs 15 · lockfile 1 ...
Languages  javascript · html · json · yaml ...
Projects   . (package.json)
Hints      express, mongodb
Cache      saved

> inventory https://github.com/OWASP/NodeGoat
...
Cache      HIT — 0 bytes downloaded
```
(The numbers above are placeholders; the real ones get measured when it's built.)

**Targets:** NodeGoat in under 10 s on a normal connection; memory stays flat however big the repo (streaming); a cache hit in under 1 s.

---

## 9. Ideas I considered and rejected (and why)

| Idea | Why not (for now) |
|---|---|
| `git clone` instead of the tarball | Downloads full history (often several times bigger); slower. Kept only for the later opt-in history-secrets feature |
| Ask GitHub's REST API for the repo size first | Costs one of the 60 requests/hour; streaming caps give the same protection for free |
| Download file-by-file via the API | Thousands of requests; hits rate limits instantly |
| Keep everything, filter later | Wastes disk and time on `node_modules`-style junk; filtering while streaming is strictly better |
| Store snapshots in the database | Code is big and temporary; the database keeps results, the disk keeps code briefly |

---

## 10. Questions for you before I build

1. **Dev command only, or also a web endpoint now?** My suggestion: **dev command only** for Feature 1; the web API and UI come with the scan-runner feature, so this one stays small and fully tested.
2. **Cache time for public repos:** 24 hours OK? (Private code later: never cached beyond the scan.)
3. **Limits:** 200 MB download / 500 MB unpacked / 20,000 files / 2 MB per source file / 20 MB per lockfile / 2 min. Adjust any?
4. **Zip upload:** should it be part of Feature 1, or its own small feature right after? It's the main way in for people whose AI builder exports a zip.
5. **Anything in "skipped" you'd rather keep?** For example, I skip `.pdf` and images. Images could contain screenshots of keys, but reading them needs OCR, so I'd leave that for much later.

---

## 11. Build notes (what actually happened)

**Decisions taken with the defaults you approved:** dev command only · 24 h cache · limits as listed · zip upload included.

**Measured on real repos (this machine, home connection):**

| Repo | Download | Kept | Skipped | Time | Cache hit (in-process) |
|---|---|---|---|---|---|
| OWASP/NodeGoat | 0.9 MB | 104 files | 7 | 3.6–5 s | — |
| juice-shop/juice-shop | 19.7 MB | 1,205 files | 295 | 13.6 s | 0.01 s |
| koala73/worldmonitor (SIH target) | 74.6 MB | 10,183 files | 597 | 50–70 s | 0.08 s |

Cache-hit CLI wall time is ~2.8 s, of which ~1.6 s is Python/uv start-up (paid once by a server); resolving a
branch name adds one `git ls-remote` (~2 s). WorldMonitor uses ~half the 2-minute budget on a home connection.

**Problems found by running on real repos (all fixed, with regression tests):**
1. **Windows 260-character path limit** silently lost files (12 in Juice Shop, 2 in WorldMonitor): deep Angular
   paths + the cache folder. Fixed with the long-path form (`shared/fs.py::long_path`) everywhere snapshot files
   are opened. Later features must open files through it too.
2. **Private keys were labelled `other`** (`NodeGoat/artifacts/cert/server.key`) and binary key stores (`.p12`, `.jks`)
   would have been dropped as "binary". Now key files are always kept and labelled `secret_file`.
3. **Certificates and signatures were over-labelled as secrets** (`.pem` issuer certs, `.asc` signatures). Now they are
   kept as `config`; spotting a private key *inside* a `.pem` is the secrets feature's job (it reads content).
4. **Vendored packages counted as projects** (`vendor/braces/package.json`) and polluted framework hints. Manifests under
   vendor / test / fixture / docs folders are now ignored for projects and hints.
5. Common types were unlabelled (`.proto`, `.astro`, `.sol`, `.pug`, `CODEOWNERS`, `Vagrantfile`); now labelled.

**Small deviations from the design above:**
- One Python package (`scanner/`, src layout) instead of separate `packages/*`; the folders inside mirror the planned
  split (`shared` / `engine/inventory` / `ingest` / `cli`) and import-linter enforces it. It can be split later.
- Extra fields: `FileEntry.stored_as` (on-disk name when renamed), `encoding`, `link_escapes_repo`;
  `Snapshot.links`, `renamed`, `package_managers`; role `other` for files we keep but can't place.
- The downloaded tarball's embedded commit id is checked against the commit we asked for (tampering/mix-up guard).
- Local folders are inventoried **in place** (nothing copied); dependency folders are pruned without walking them.
- Private repos: the downloader accepts a token (`GITHUB_TOKEN`) via the API tarball endpoint, but the version lookup
  is still unauthenticated, so private repos really arrive with the GitHub App feature.

**Not yet done:** tests only ran on Windows. Linux CI (the server's OS) needs a GitHub repo, which we're holding off on.

**How to run:** see `scanner/README.md`. Offline tests: 186 pass · real-GitHub tests: 3 pass · ruff, mypy --strict,
import-linter: clean.
