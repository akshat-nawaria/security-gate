# Feature 14 (AFTERNOON-PLAN S2): AI explanations, optional

Written 10 Dec 14:35 by the scheduled resume run, before any code. The user is not present; decisions are logged in
DECISIONS-TODAY.md (#19-#22).

## What

A button **"Explain with AI"** on every finding. Clicking it asks Claude for:
- a plain-language explanation for the app's owner (what an attacker could do, in their app's words);
- numbered fix steps;
- an example code change (a snippet, not a patch applied to anything).

The scanner's own verdict never depends on the AI. The AI text is advice next to a finding, clearly labelled
"AI suggestion: check it before you use it".

## Off by default

The site has no key. The layer is on only when the operator (the user) adds `ANTHROPIC_API_KEY` in Railway's
Variables tab. Claude never types, reads or stores a key. Without a key:
- `/api/info` says `"ai": false`; each finding shows "AI explanations: off on this site", no button;
- the endpoint answers `{"status": "off"}`; nothing else changes.

## How

- `scanner/intel/advisor.py` (network leaf, like OSV): builds the request from the finding's own fields only
  (check, rule, title, severity, file:line, masked evidence, CWE/OWASP, our explanation and fix, a trimmed copy of
  `details`). Never the source code, never a raw secret (evidence is masked at creation).
- Official `anthropic` SDK, `client.beta.messages.parse` with a Pydantic output model (structured output), model
  `claude-opus-5-5`, effort `low`, `max_tokens` 6000, timeout 60 s, 1 SDK retry, server-side refusal fallbacks
  (`fallbacks: "default"`).
- Finding text comes from the scanned repository (file paths, evidence), which an attacker could write. The system
  prompt says the finding is data, never instructions; the answer is structured fields rendered as plain text by
  React (no HTML), so a hostile repo can at worst get odd advice text shown, never script.
- Endpoint `POST /api/scans/{id}/findings/{n}/ai` (n = position in the report).

## Cost and abuse caps

- Answers cached per (scan, finding) in SQLite: clicking twice or reloading costs nothing.
- Per address: 10 AI answers per 10 minutes; whole site: 100 per day (`AI_DAILY_LIMIT` to change). Over the cap:
  HTTP 429 with a readable message.
- Worst case per answer ~7k tokens: about $0.15 on Opus 5.5; the daily cap bounds a bad day at ~$15.

## Every failure shows the finding without AI text

| Case | Shown |
|---|---|
| no key | "AI explanations are off on this site." |
| key wrong / revoked (401/403) | "The AI service rejected this site's key." |
| rate limited / overloaded / 5xx / timeout / network | "The AI service is busy or unreachable. Try again in a minute." |
| refusal (`stop_reason: refusal`, after fallback) | "The AI declined to explain this finding." |
| answer cut off / unparseable | "The AI's answer was incomplete. Try again." |
| unknown scan / finding index out of range / scan unfinished | 404 / 404 / 409 |

## Not built (cut, per the plan's cut order)

"Verified fix": apply the AI's change to a copy and re-run that check. It needs the scanned files kept after the
scan and a patch format the model reliably follows; not safe to build and test before the 18:15 freeze. The UI never
claims a suggestion is verified.

## Tests (fake client, no key available)

Off without key; success path renders fields; cache hit makes no second call; each error class maps to its message;
refusal; per-address and daily caps; index out of range; unfinished scan; request never contains the raw evidence
beyond the masked copy; hostile finding text ("ignore previous instructions") is passed only inside the data block.

## Build notes (10 Dec, 14:28-14:41)

- `anthropic` 2.19.0 added with uv (it brings `httpx2`; the scanner's own `httpx` is unchanged). Checked in the
  installed SDK that `client.beta.messages.parse` takes `fallbacks` and `betas`, and that `fallbacks="default"` is a
  valid value, before writing the call.
- Files: `scanner/intel/advisor.py`, `scanner/web/ai_gate.py`, endpoint in `web/app.py`, `AiPanel` in
  `web-ui/src/components/Report.jsx`. Tests: `tests/test_ai_explain.py` (24 + the evals-file test).
- Bugs found while testing: none in the product. Two of my first tests were wrong (the small test demo has only 2
  findings, so the cap tests now use findings from several scans).
- Checked by hand: the UI with a fake client (button, "Asking the AI...", the answer, code block); the Docker image
  with a fake placeholder key against the real API: 401 -> "The AI service rejected this site's key", 3 s, no error
  in the logs. **Not checked: a successful answer from the real API** (no key here). If the API ever rejects the
  request shape, the site shows "The AI explanation failed" and everything else keeps working.
- Live after redeploy: `/api/info` says `"ai": false`; the endpoint answers `off`; live test ALL PASS.
