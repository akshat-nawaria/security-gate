# Feature 10: A CVSS score for every finding, and a policy file the repo controls

*Approved by you 10 Dec 2026, morning: "Accept all" confirmed every decision taken on your behalf; output checked on your machine (one display fix, see 09-config.md §12).*

*Status: **BUILT 10 Dec 2026** (overnight run; design written the same night). Decided on the user's behalf (overnight run, 10 Dec):
the §11 recommendations were taken as the answers. Build notes in §12.*
*Related: BLUEPRINT §5 **F37** (CVSS 3.1 for code findings) and **F38** (policy as code) · Feature 3
(`03-dependencies.md`: CVSS from advisories, `engine/deps/cvss.py`, reused here) · `engine/policy.py` (what blocks
today: `--fail-on`, triage, public-by-design) · FIRST CVSS v3.1 specification (formula, section 7) and its examples
document · CWE-1035 / OWASP SAMM "Defect management".*

---

## 0. Why this is Feature 10

Features 2-9 produce findings with a severity chosen per rule. Two things are missing before the scanner can sit
in a team's pipeline:
1. **A common, explainable score.** Security teams sort and report by CVSS. Dependencies already have one (from the
   advisory); code findings don't.
2. **Team-owned rules.** Today the only knob is `--fail-on`. A real team needs to say "this rule doesn't apply to
   us", "ignore `scripts/`", "we accept this one until March, because ...", and have that reviewed in the repo like
   code.

---

## 1. What this feature does (plain words)

- Every finding gets a **CVSS 3.1 vector and base score**. The vector is chosen per rule, and per context where the
  context changes the risk: the route is open (`PR:N`), needs a login (`PR:L`), or is admin-only (`PR:H`). The
  score is **computed from the vector by code**, never typed by hand. Dependencies keep their advisory's vector.
- A **`.security-gate.yml`** file in the scanned repo can:
  - set `fail_on`;
  - change a rule's severity or turn a rule off;
  - ignore paths (`scripts/**`);
  - accept a specific risk with a **reason and an expiry date**; when the date passes, the finding blocks again.
  - Any unknown key, unknown rule, bad date or missing reason is an **error**: the scan stops (exit 2) instead of
    quietly running with half a policy (fail closed).
- The CLI says **which policy file was used** and, for each finding, **why it blocks or doesn't** (accepted until
  ..., rule off, path ignored, below fail-on, needs triage).

---

## 2. Scope

**In:** CVSS 3.1 base vectors for every rule of Features 2, 4-9 (secrets by severity class, since one rule family
covers many providers); the policy file (schema v1); precedence with `--fail-on`; JSON fields (`cvss_vector`,
`cvss_score`, `policy` per finding; `policy` on the report); CLI output.

**Out (said up front):**
- CVSS temporal / environmental metrics (exploit maturity, the team's own CIA requirements): later, through the
  policy file (`version: 2`).
- CVSS 4.0: the ecosystem (OSV, GitHub advisories, NVD) still publishes 3.1 for most entries; 4.0 can be added
  beside it later.
- Baselines ("only new findings block"): a separate feature (fingerprints already exist for it).
- Server-side policy storage / org-wide policies: Phase 2 (the web app).

---

## 3. Verified facts

1. **The existing CVSS code is correct and reusable.** `engine/deps/cvss.py` implements the 3.0 / 3.1 base formula
   with the spec's `Roundup` and is tested against NVD scores (Feature 3). Feature 10 reuses `base_score` and
   `severity_of`; no second formula.
2. **FIRST's published v3.1 examples** (checked in the tests): `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8
   (Shellshock); `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` = 6.1 (phpMyAdmin XSS); `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
   = 7.5 (Heartbleed); `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` = 9.9 (VMware guest escape);
   `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 (Cisco IOS); `AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` = 3.1 (POODLE);
   `AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N` = 6.8 (DNS cache poisoning); `AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 6.8
   (Sophos); `AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N` = 6.4 (MySQL); `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` = 7.8 (Apple
   iWork); `AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N` = 5.8 (Joomla); `AV:A/AC:L/PR:N/UI:N/S:C/C:N/I:H/A:H` = 9.3
   (Juniper).
3. **Today's gate** (`engine/policy.py`): blocks on severity ≥ `--fail-on` (default high), never on needs-triage or
   public-by-design findings; an incomplete check gives `incomplete` (exit 2). Feature 10 keeps all of that and adds
   the policy steps in front.
4. **`pyyaml` is already a dependency** (Feature 1 reads YAML configs); `yaml.safe_load` only, never `load`.
5. **Python 3.14's `PurePosixPath.full_match`** supports `**` globs, so path ignores need no extra library.

---

## 4. How it works, step by step

### Step 1: Vectors (data, `engine/cvss/vectors.py`)
One vector per rule (per level where the rule has levels: IDOR read vs change; JWT weak vs strong literal; CORS
with vs without credentials; Dockerfile root / latest / secret). Route findings take `PR` from the route's auth:
open `N`, login `L`, admin-only `H`, API key `L`. Examples:

| Rule (context) | Vector | Score |
|---|---|---|
| `injection.sql` (open) | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | 9.8 |
| `injection.sql` (admin-only) | ... PR:H ... | 7.2 |
| `injection.ssrf` (open) | AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N | 8.6 |
| `injection.redirect` | AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N | 6.1 |
| `access.idor` (read) | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N | 6.5 |
| `access.idor` (change / delete) | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N | 8.1 |
| `routes.middleware_bypass` | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N | 9.1 (as CVE-2025-29927) |
| `auth.jwt_weak_secret` (weak) | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N | 9.1 |
| `auth.weak_password_hash` | AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N | 5.9 (needs a database leak first) |
| `config.cors` (credentials) | AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N | 6.5 |
| `config.dockerfile` (root) | AV:L/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H | 6.4 |

The full table is in the code and printed by `scanner scan -v`.

### Step 2: Score
`score_findings(findings, model)`: look up the vector, set `PR` from the route when the finding names one, compute
the score with Feature 3's `base_score`, store `cvss_vector` / `cvss_score` on the finding. Dependencies: the
highest-scoring advisory's vector. Secrets: by severity class (critical / high / medium / low vectors).

**The rule severity stays the gate's severity** (question 1). CVSS is shown next to it and can gate too
(`fail_on_cvss` in the policy file). A test checks that every vector's CVSS band is within one level of the rule's
severity, so the two never disagree wildly; where they differ, the doc says why (e.g. a fast password hash is
"high" for us because it is certain and cheap to fix, but CVSS 5.9 because it needs a leak first).

### Step 3: The policy file
```yaml
# .security-gate.yml (repo root)
version: 1
fail_on: high                  # critical | high | medium | low | never
fail_on_cvss: 9.0              # optional: also block anything scoring >= 9.0
rules:
  config.security_headers: { disabled: true }        # our CDN sets them
  injection.redirect: { severity: high }             # we treat redirects as high
ignore_paths:
  - "scripts/**"
  - "**/*.stories.tsx"
accept:
  - rule: config.dockerfile
    path: Dockerfile
    reason: "Runs in gVisor with no network; tracked in SEC-142"
    expires: 2027-03-31
  - fingerprint: 3f9a1c0d2e4b5a6f7c8d
    reason: "Demo key, revoked"
    expires: 2026-12-31
```
- Rules may be named exactly or with a trailing `*` (`injection.*`). An unknown rule id is an error.
- Each acceptance needs `reason` (≥ 10 characters) and `expires` (a date). It matches by `fingerprint`, or by `rule`
  (+ optional `path` glob). Expired = the finding blocks as usual and says "acceptance expired on ...".
- `version` is required; unknown keys anywhere are errors.

### Step 4: Which `fail_on` wins (question 2)
`--fail-on` on the command line wins (the person running the scan asked for it explicitly); otherwise the file's
`fail_on`; otherwise `high`. The report says where the value came from.

### Step 5: Order of decisions per finding
1. Path ignored -> not blocking, "ignored by policy (path matches `scripts/**`)".
2. Rule disabled -> not blocking, "rule turned off by policy".
3. Severity override -> severity changed, "severity set to high by policy (rule said medium)".
4. Accepted and not expired -> not blocking, "accepted until 2027-03-31: <reason>"; expired -> continues, "acceptance
   expired on 2026-11-01".
5. The existing gate: needs triage / public by design -> not blocking; severity ≥ fail_on or CVSS ≥ fail_on_cvss ->
   blocks ("blocks: high ≥ fail-on high"), else "below fail-on".

---

## 5. Data shape changes (backwards-compatible)

- `Finding`: `cvss_vector: str | None`, `cvss_score: float | None`, `policy: str = ""` (why it does / doesn't
  block).
- `ScanReport`: `policy: dict | None` (`path`, `fail_on`, `fail_on_source`, `fail_on_cvss`, counts of overrides /
  ignores / accepted / expired).

---

## 6. Where the code goes

| File | What |
|---|---|
| `engine/cvss/vectors.py` | the vector table (data) |
| `engine/cvss/score.py` | `score_findings` (reuses `engine/deps/cvss.py`) |
| `engine/policyfile.py` | the schema (pydantic, `extra="forbid"`), `load_policy(text)`, matching |
| `engine/policy.py` | `apply_policy(..., policy=None, today=None)`: the decision order of step 5 |
| `runner/scan.py` | reads `.security-gate.yml` (or `--policy PATH`), scores, applies |
| `cli/main.py` | `--policy`, `--fail-on` (now optional), the policy line, CVSS in the table, per-finding notes |
| `tests/test_cvss_policy.py` | formula vs FIRST examples, every rule has a vector, policy parsing and decisions |

---

## 7. Security checklist

| Threat | Defence |
|---|---|
| A policy file that silently weakens the gate (typo `fial_on`, `diabled`) | Unknown keys and rule ids are errors; the scan stops with exit 2 |
| Accept-forever | `expires` is required; expired acceptances block again and say so |
| Accepting by rule hides new instances | Acceptances can be narrowed by `path` or `fingerprint`; the report lists every accepted finding |
| YAML attacks | `yaml.safe_load` only; the file is capped at 256 KB |
| Hand-typed scores drifting from vectors | Scores are only ever computed from vectors; tests compare with FIRST's examples |
| The scanned repo lowering its own gate in CI | The CLI `--fail-on` wins over the file, so a pipeline can pin it; the report shows the file's effect |

---

## 8. How we'll test it

- **Formula:** the 12 FIRST v3.1 examples (§3 fact 2) + Roundup edge cases.
- **Coverage:** every rule id the scanner can emit has a vector (collected from the rule modules) and its band is
  within one level of the rule's severity.
- **Policy:** each key; unknown keys / rule ids / bad dates / missing reason / too-short reason -> error; wildcard
  rules; path globs; acceptance by fingerprint / rule / rule + path; expiry today vs yesterday; CLI vs file
  `fail_on`; `fail_on_cvss`.
- **CLI end to end:** a fresh app (`verify-f10/`) with a policy file: expected verdict and notes written first, and
  the same app with an expired acceptance and with a typo in the file.
- **Gates** as before.

---

## 9. How you'll see it working

```
> scanner scan ../verify-f10/shop
Policy   .security-gate.yml: fail-on high (from the file) | 1 rule off | 1 path ignored | 2 accepted, 1 expired
  SEV        CVSS  CHECK   FINDING                                ...
! HIGH       9.8   routes  GET /search: anyone can run their own SQL
  MEDIUM     6.4   config  Container image: runs as root           ... [accepted until 2027-03-31]
! MEDIUM     6.1   routes  GET /go: anyone can send visitors ...  ... [acceptance expired 2026-11-30]
```
*(Illustrative.)*

---

## 10. Ideas considered and rejected

| Idea | Why not |
|---|---|
| Replace rule severities with CVSS bands | Our severity also encodes evidence strength and triage; CVSS ignores how sure we are |
| Let the file win over `--fail-on` | Then the scanned repo could weaken the gate a CI pipeline pins |
| Ignore unknown keys with a warning | A typo would silently disable part of the policy: fail closed |
| Accept without an expiry | Accepted risks are forgotten; an expiry forces a re-review |
| Write the score by hand per rule | Drifts from the vector; FIRST's calculator is the reference |

---

## 11. Questions (answered on your behalf for this run)

**Decided on the user's behalf (overnight run, 10 Dec):** each question took its recommendation.

0. **CVSS + policy as Feature 10?** Recommendation: **yes** (BLUEPRINT F37 + F38, as the run asked).
1. **Does CVSS replace the rule severity?** Recommendation: **no**: severity stays the gate; CVSS is shown and can
   gate through `fail_on_cvss`. Alternative: severity = CVSS band.
2. **`--fail-on` vs the file.** Recommendation: **the command line wins**, then the file, then `high`.
   Alternative: the file wins.
3. **Policy file name and place.** Recommendation: **`.security-gate.yml` at the repo root**, overridable with
   `--policy PATH`. Alternative: also read `pyproject.toml` / `package.json` sections.
4. **Minimum reason length for acceptances.** Recommendation: **10 characters** (stops "ok" / "wontfix").


## 12. Build notes (10 Dec, overnight run)

**What was built** (all §11 recommendations, decided on the user's behalf):
- `shared/findings.py`: `Finding.cvss_vector`, `Finding.cvss_score`, `Finding.policy` (why it does / doesn't
  block); `ScanReport.policy` (file, `fail_on` and where it came from, `fail_on_cvss`, counts).
- `engine/cvss/vectors.py`: a vector for each of the 36 rules of Features 4-9 (per level where it matters), with
  `PR:?` filled from the route's protection; secrets and supply-chain findings by severity class.
- `engine/cvss/score.py`: `score_findings` (Feature 3's formula, unchanged); dependencies use the highest-scoring
  advisory vector, else a vector for their severity.
- `engine/policyfile.py`: the `.security-gate.yml` schema v1 (pydantic, `extra="forbid"`, `yaml.safe_load`, 256 KB
  cap), wildcard rules (`injection.*`), path globs (`PurePosixPath.full_match`), acceptances by fingerprint / rule /
  rule + path with a reason (≥ 10 characters) and an expiry date.
- `engine/policy.py`: the decision order (path ignored -> rule off -> re-rated -> accepted / expired -> triage /
  public -> fail-on or `fail_on_cvss`), with a note on every finding. Called with no policy it behaves exactly as
  before.
- `runner/scan.py`: scores every finding, reads `<repo>/.security-gate.yml` or `--policy PATH`, `--fail-on` wins over
  the file, then the file, then `high`; a broken file raises `PolicyError` -> exit 2.
- CLI: `--fail-on` is now optional, new `--policy PATH` and `--no-policy`; a `Policy` line under the check lines; a
  CVSS column; a short `[accepted until ...]` / `[acceptance expired ...]` / `[severity set ...]` tag; `-v` shows the
  vector and the full policy note; policy-suppressed findings are hidden unless `-v` (still in `--json`).

**Changed from the plan:**
- The CVSS column sits after FINDING, not after SEV: an existing Feature 6 CLI test pins `SEV  CHECK  FINDING`.
- One small Feature 3 change: each advisory in a dependency finding's details now also carries its `cvss_vector`
  (it only had the score), so the finding can show the vector its score came from.

**Results**
- Formula: the 12 FIRST v3.1 examples all match (9.8, 6.1, 7.5, 9.9, 8.8, 3.1, 6.8, 6.8, 6.4, 7.8, 5.8, 9.3).
- Coverage: every rule has a vector; for every rule, level and privilege level, the CVSS band is within one level of
  the rule's severity (tested).
- Real scans: OopsSec (95 findings), NodeGoat (109), Juice Shop (142): every finding has a computed CVSS score,
  secrets and dependencies included.
- Fresh app (`../verify-f10/`, answers written first): 4 / 4 scenarios exactly as expected (policy file, CLI
  `--fail-on` wins, typo -> exit 2, `--no-policy`).
- Tests: 40 new in `tests/test_cvss_policy.py`. Full suite 1102 passed + 1 skipped; network 12; ruff, mypy --strict,
  lint-imports clean.

**Known limits (honest list)**
- Vectors are per rule and context, not per finding: two SQL injections on open routes both score 9.8 even if one
  table holds nothing sensitive. Environmental metrics (`version: 2` of the policy file) would fix that.
- `PR` comes from the route's proven protection; a route protected by something the code map can't see (an API
  gateway) is scored as open.
- Secrets use the rule's severity class, not a per-provider vector.
- The policy file is read from the scanned repo; a CI pipeline that must not let the repo lower its gate should pass
  `--fail-on` (it wins) or `--policy` pointing at its own file.
