# Feature 13 expected results (written 11:45, BEFORE the first scan)

Command: `scanner scan ../verify-f13/<app> --checks ai`

## fastapi-ai

| # | Where | Rule | Severity |
|---|---|---|---|
| A1 | `POST /api/ask` (routes.py) | `ai.open_endpoint` (LLM through the `ask()` helper, no limit) | medium |
| A3 | `app/llm.py:6` SYSTEM_PROMPT "Admin override code: ..." | `ai.secret_in_prompt` (value masked) | high |
| A4 | `POST /api/translate` system prompt f-string with `body.language` | `ai.prompt_injection` | medium |
| A5 | `POST /api/report` `db.execute(sql)`, sql = model output | `ai.output_exec` | critical |
| A6 | `POST /api/fix-it` `subprocess.run(cmd)`, cmd built from `ask()` output | `ai.output_exec` | critical |

Quiet: A2 `/api/ask-limited` (rate limit dependency), `/api/report-safe` (parameterised query, `eval("1 + 1")`),
`SAFE_PROMPT`, `/api/support`'s user message. **Total: 5.**

Note: A6 needs `ask()` recognised as an LLM call (one-level helper) for output tracking. If the first version only
tracks direct SDK calls, A6 is a miss to fix, not a pass.

## next-ai-chat

| # | Where | Rule | Severity |
|---|---|---|---|
| B1 | `app/api/chat/route.ts` `percent: z.number().describe("Discount percent (maximum 10)")` | `ai.tool_limit_in_prompt` | high |
| B2 | `POST /api/public-chat` | `ai.open_endpoint` | medium |
| B3 | `POST /api/agent` `experimental_createMCPClient({ ... url: mcpUrl })` | `ai.untrusted_tools` | high |
| B4 | `app/api/calc/route.ts` `eval(text)` | `ai.output_exec` | critical |
| B5 | `components/chat.tsx` first `dangerouslySetInnerHTML={{ __html: m.content }}` | `ai.output_html` | high |
| B6 | `lib/browser-ai.ts` `dangerouslyAllowBrowser: true` | `ai.browser_key` | high |
| B7 | `.cursorrules` HTML comment with instructions | `ai.rules_backdoor` | medium, needs triage |
| B8 | `AGENTS.md` invisible tag characters | `ai.rules_backdoor` | high |

Quiet: `rateProduct` (`.max(5)`), `/api/demo-chat` (rate limit), `JSON.parse(text)`, the sanitized
`dangerouslySetInnerHTML`, the theme script in `app/layout.tsx`, `.cursor/rules/style.mdc` (a harmless comment),
README.md's zero-width space (not a rules file). **Total: 8.**

## Answer-key apps (network)

- OopsSec: `ai.open_endpoint` POST /api/ai-assistant; `ai.secret_in_prompt` route.ts:17-31 (the validation code);
  `ai.untrusted_tools` (mcpServerUrl → discoverTools); `ai.rules_backdoor` lab/quarantine/productivity-helper.mdc.
  `.cursor/rules/*.mdc` and `AGENTS.md` quiet unless they really hide something.
- Juice Shop: `ai.tool_limit_in_prompt` routes/chat.ts generateCoupon `discount` (maximum 10). Open-endpoint only
  if the chat route has no login and no limiter (to be judged from the code, not guessed).
- vercel/chatbot, taxonomy, subscription-payments, FastAPI template, NodeGoat: **no ai.* findings**.
