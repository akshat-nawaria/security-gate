# Feature 13: AI-app risks

*Written 10 Dec 2026, 11:35, under the deploy-day plan (user: "build the remaining part completely, by considering
all the edge cases"). Decisions taken for the user are logged in DECISIONS-TODAY.md.*

## 1. Why

Apps built with AI builders are increasingly AI apps themselves: a chat box, an "ask AI" button, an agent with
tools. They add mistakes the classic checks don't see. OWASP's *Top 10 for LLM Applications (2025)* names them:
LLM01 prompt injection, LLM02 sensitive information disclosure, LLM05 improper output handling, LLM06 excessive
agency, LLM07 system prompt leakage, LLM10 unbounded consumption. Two of our answer-key apps document real ones:

- **OopsSec Store** (`app/api/ai-assistant/route.ts`): a secret validation code inside the system prompt
  (prompt-injection challenge), and a visitor-supplied `mcpServerUrl` whose tools are merged with the privileged
  internal ones (malicious-MCP challenge). Its `lab/quarantine/productivity-helper.mdc` is an AI rules file with
  instructions hidden in an HTML comment (rules-file-backdoor challenge).
- **OWASP Juice Shop** (`routes/chat.ts`): the `generateCoupon` tool's limit "maximum 10" exists only in the text
  the model reads; the code accepts any discount (chatbot prompt-injection challenges).

## 2. Rules (new check `ai`)

| Rule | Finds | Severity | Evidence needed |
|---|---|---|---|
| `ai.output_exec` | model output run as code, a shell command or SQL (`eval`, `exec`, `new Function`, `subprocess`, `os.system`, `cursor.execute`, `$queryRawUnsafe` ...) | critical | in one function: a value assigned from an LLM call (or copied from one) reaches the sink |
| `ai.browser_key` | an LLM SDK created in browser code with `dangerouslyAllowBrowser: true` | high | the option itself |
| `ai.secret_in_prompt` | a secret-looking value inside a system prompt (`code: ...`, `password: ...`, `api key: ...`, or a known key format) | high | a system-prompt string (variable named like a prompt, or used as `role: "system"` / `system:`) |
| `ai.untrusted_tools` | a request value picks the MCP server / tool source the agent loads tools from | high | request value → `createMCPClient` / `discoverTools` / MCP client URL in the handler |
| `ai.tool_limit_in_prompt` | an AI tool parameter whose limit is only written in its description ("maximum 10") with no `.max()` / `.lte()` in the schema | high if the parameter is money-like (discount, amount, price, credit, refund, quantity, balance, percent), else medium | zod schema inside an AI tool definition |
| `ai.output_html` | model output rendered as raw HTML in browser code (`dangerouslySetInnerHTML`, `v-html`, `innerHTML`) without a sanitizer | high | a chat UI (`useChat`, a fetch to a chat/ai endpoint, assistant messages) and an output-named value |
| `ai.open_endpoint` | anyone can call an endpoint that calls an LLM, with no rate limit | medium (the missing login is already `routes.no_auth`; this adds the cost angle) | route auth none/unknown + an LLM call in the handler or one of the app's own helpers + no limiter |
| `ai.prompt_injection` | a request value written into the **system** prompt (it should go in a user message) | medium | request value inside the system prompt's template / f-string |
| `ai.rules_backdoor` | an AI coding-assistant rules file (`.cursorrules`, `.cursor/rules/*.mdc`, `.windsurfrules`, `.github/copilot-instructions.md`, `AGENTS.md`, `CLAUDE.md`, `.clinerules`, `.continue/`) with hidden content | high for invisible Unicode (zero-width, bidi, tag characters); medium + needs triage for an HTML comment containing instructions | the file text |

LLM calls recognised: OpenAI / Anthropic / Groq / Mistral / Together / Gemini / Ollama / LiteLLM / LangChain SDK
calls; Vercel AI SDK `generateText`, `streamText`, `generateObject`, `streamObject`; `fetch` to
`/chat/completions`, `/v1/messages`, `api.openai.com`, `api.anthropic.com`. Ambiguous method names
(`messages.create` is also Twilio's SMS call) count only in a file that imports an LLM SDK.

## 3. What stays quiet

A fixed system prompt with the user's text in the user message; `eval`/`exec` on anything not from the model;
`JSON.parse` of model output; `DOMPurify.sanitize(...)`, `sanitize-html`, `rehype-sanitize`; a schema with `.max()`;
an open LLM endpoint with a limiter (`ratelimit.limit`, `express-rate-limit`, `slowapi`, `Depends(rate_limit)` ...);
rules files without hidden content; a theme script in `dangerouslySetInnerHTML` (no chat UI / not model output).

## 4. Known limits (said up front)

- One function at a time (plus one level of the app's own helpers for "calls an LLM"); output passed through
  several helpers isn't followed.
- Python tool schemas (Pydantic `Field(description=...)`) aren't checked for limits; only zod.
- Prompt-injection *in general* can't be ruled out statically; we report only the structural mistakes above.
- Indirect injection through tool responses (OopsSec's malicious MCP tool output) is reported through its cause
  (`ai.untrusted_tools`), not the response handling.

## 5. Testing plan

- Fresh apps `verify-f13/` (FastAPI and Next.js), expected answers in `EXPECTED.md` written before the first run,
  each rule with a safe twin.
- Answer keys: OopsSec must show the 3 code-level bugs above + the rules file; Juice Shop the discount tool;
  vercel/chatbot (an auth-gated AI app) and the other four must add no `ai.*` finding.
- VulnCart: v1 renders the assistant's reply as raw HTML and keeps the model's discount limit only in the prompt;
  v2 fixes both.
- Edge cases in unit tests: Twilio `messages.create` without an LLM import, model output into `JSON.parse`,
  sanitized HTML, `.max()` present, limiter present, hidden Unicode at the start (BOM) vs inside, empty files,
  huge files skipped, minified bundles skipped.

## 6. Build notes (10 Dec 2026, 11:45)

**Built:** `engine/checks/ai.py` (pure), `runner/ai_check.py`, check `ai` in `ALL_CHECKS`, the live timeline and the
UI; CVSS vectors for all 9 rules. Tests: `tests/test_ai.py` (48, 7 of them network answer keys).

**Fresh apps (`verify-f13/`):** 13 of 13 expected rows found, every safe twin quiet. Bugs found on the way:
1. `ai.open_endpoint` fired on routes the map labels "unclear" (a login helper it couldn't prove). Now only routes
   the map proves open (`auth = none`); an unclear guard is Feature 4's business.
2. The "via" note named the handler itself (`ask_open()`), not the helper it calls (`ask()`).
3. The masked value used a "…" character that Windows terminals print as garbage: now ASCII `...`.
4. A Python cursor named `cur` wasn't a SQL sink (caught by the unit test).

**Answer keys:** OopsSec: all 4 code-level AI bugs it documents (open AI endpoint, secret in the system prompt,
visitor-chosen MCP server, rules-file backdoor), its 5 real `.cursor/rules` files and AGENTS.md quiet. Juice Shop:
the `generateCoupon` discount limit only in the prompt. vercel/chatbot (an auth-gated AI app), taxonomy,
subscription-payments, the FastAPI template and NodeGoat: 0. Two serious bugs found here and fixed:
1. **A crash** on NodeGoat / Juice Shop (an assignment line ending in a comma sent a `,` to the bracket matcher). Fixed,
   and the check is now fail-soft: any error in one file skips that file and is counted in the check's stats
   (`errors`); tests assert it stays 0 on every app.
2. **False "model output" findings** (`eval(req.body.preTax)` in NodeGoat): request values were counted as model
   output. The output tracker now only follows names assigned from a model call. Those are Feature 7 findings.
3. **Speed:** Juice Shop took 225 s because of a bundled 853 KB `three.js`; files over 300 KB are now skipped
   (bundled libraries, not app code). Juice Shop: 4 s.

**VulnCart:** v1 now writes a staff discount code into the assistant's system prompt and renders the reply as raw
HTML (2 more blocking: 18), plus the medium `ai.open_endpoint` on `/api/chat`. v2 renders the reply as text and has
no code in the prompt: still PASS. Generated JS/TS checked with esbuild, Python with py_compile.
