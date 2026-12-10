# Feature 10: fresh-app verification (expected answers, written BEFORE the first run)

One small Express app the scanner has never seen (`shop/`), with a `.security-gate.yml`, scanned four ways.
`make_apps.py` writes it (and `shop-typo/`, the same app with a typo in its policy file). Run from `scanner/`:
`scanner scan ../verify-f10/shop --checks routes,config [...]`. The "Result" section at the bottom records what the
scanner said.

The policy file:
```yaml
version: 1
fail_on: high
rules:
  config.security_headers: { disabled: true }
  injection.redirect: { severity: high }
ignore_paths: ["scripts/**"]
accept:
  - rule: config.dockerfile
    path: Dockerfile
    reason: "Runs in a gVisor sandbox, tracked in SEC-142"
    expires: 2099-12-31
  - rule: config.cors
    reason: "Partner widget needs it until the January release"
    expires: 2026-12-01
```

## Scenario 1: `scanner scan ../verify-f10/shop --checks routes,config`

| Finding | Severity | CVSS | Blocks? | Policy note |
|---|---|---|---|---|
| `injection.sql` GET /products/search (open, `q` into `db.query`) | high | 9.8 | yes | blocks: high >= fail-on high |
| `injection.sql` GET /admin/report (admin-only) | high | 7.2 | yes | blocks (the text says only admins can reach it) |
| `injection.redirect` GET /go (login route) | high (re-rated from medium) | 6.1 | yes | severity set to high by policy |
| `config.cors` (`origin: true, credentials: true`) | high | 6.5 | yes | acceptance expired on 2026-12-01 |
| `config.dockerfile` root (no USER) | medium | 6.4 | no | accepted until 2099-12-31 |
| `config.security_headers` | low | 4.2 | no | rule turned off by policy |
| `injection.sql` + `routes.no_auth` in `scripts/seed.js` | high | 9.8 / 8.2 | no | ignored by policy (path matches 'scripts/**') |

The policy line reads `Policy   .security-gate.yml: fail-on high (from .security-gate.yml) | 1 turned off |
2 path-ignored | 1 re-rated | 1 accepted | 1 acceptance expired`. Verdict BLOCK, exit code 1, 4 blocking findings.
Every finding in `--json` has a `cvss_vector` and `cvss_score`.

## Scenario 2: `... --fail-on critical`

The command line wins over the file's `fail_on: high`: nothing is critical and no `fail_on_cvss` is set, so
**PASS, exit 0**; the report says `fail_on_source: command line`.

## Scenario 3: `scanner scan ../verify-f10/shop-typo --checks routes,config`

`shop-typo/.security-gate.yml` says `ignore_path:` (no `s`). The scan stops: **exit 2**, message names
`ignore_path: unknown key`.

## Scenario 4: `... --no-policy`

The default gate (fail-on high): blocking = the two `injection.sql` in the app, `config.cors`, and the two
`scripts/seed.js` findings (`injection.sql` high, `routes.no_auth` high) = **5 blocking**, BLOCK, exit 1. The
redirect is medium again (not blocking); the Dockerfile finding (medium) doesn't block; headers low.

## Result (10 Dec, overnight, first run)

| Scenario | Expected | Scanner |
|---|---|---|
| 1 policy file | BLOCK, exit 1, 4 blocking; notes as the table; policy line as written; CVSS on every finding | exactly that (9.8 / 7.2 / 6.1 / 6.5 blocking; 6.4 accepted; 4.2 off; 9.8 + 8.2 path-ignored) |
| 2 `--fail-on critical` | PASS, exit 0, source "command line" | PASS, exit 0, `fail-on critical (from command line)` |
| 3 typo in the file | exit 2, names `ignore_path: unknown key` | `Error: .security-gate.yml: ignore_path: unknown key (not allowed)`, exit 2 |
| 4 `--no-policy` | BLOCK, 5 blocking, redirect / Dockerfile not blocking | BLOCK, 5 blocking, exactly those |

No scanner change was needed.
