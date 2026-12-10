"""Feature 13: AI-app risks (OWASP Top 10 for LLM Applications 2025), read from code only.

  ai.output_exec          model output run as code / shell / SQL                         critical   (LLM05)
  ai.browser_key          LLM SDK created in the browser with dangerouslyAllowBrowser     high       (LLM02)
  ai.secret_in_prompt     a secret-looking value inside a system prompt                  high       (LLM07)
  ai.untrusted_tools      a request value picks the MCP server the agent loads tools from high      (LLM06)
  ai.tool_limit_in_prompt a tool parameter's limit only written in its description        high/medium (LLM06)
  ai.output_html          model output rendered as raw HTML in the browser                high       (LLM05)
  ai.open_endpoint        anyone can call an LLM-backed endpoint with no rate limit       medium     (LLM10)
  ai.prompt_injection     a request value written into the system prompt                  medium     (LLM01)
  ai.rules_backdoor       hidden content in an AI coding-assistant rules file             high/medium

Pure: works on file texts and the route map; never reads the disk or the network. Everything is one function (one
top-level JS statement / one Python `def`) at a time, plus one level of the app's own helpers for "calls an LLM".
Design: features/13-ai-risks.md.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from pydantic import JsonValue

from scanner.shared.appmodel import Route
from scanner.shared.findings import Finding, Location, Severity, fingerprint

CHECK = "ai"
_LLM_TOP10 = "OWASP LLM Top 10 (2025)"
PY = (".py",)
JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
WEB = (*JS, ".vue", ".svelte", ".html", ".astro")

# ------------------------------------------------------------------------------------------------ recognisers
LLM_IMPORT = re.compile(
    r"""(?m)^\s*(?:from|import)\s+(?:openai|anthropic|groq|mistralai|together|cohere|google\.generativeai|google\.genai|"""
    r"""ollama|litellm|langchain\w*|llama_index)\b|"""
    r"""(?:from|require\()\s*["'](?:openai|@anthropic-ai/sdk|ai|@ai-sdk/[\w-]+|groq-sdk|@mistralai/mistralai|"""
    r"""@google/generative-ai|@google/genai|ollama|cohere-ai|langchain|@langchain/[\w-]+|together-ai)["']""")
# calls that are LLM calls on their own
_LLM_STRONG = (r"\.chat\.completions\.(?:create|parse|stream)\s*\(|\bgenerate_content(?:_async)?\s*\(|"
               r"\bgenerateContent(?:Stream)?\s*\(|\blitellm\.a?completion\s*\(|"
               r"""\bfetch\s*\(\s*[`'"][^`'"\n]*(?:/chat/completions|/v1/messages|/v1/responses|api\.openai\.com|"""
               r"""api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.groq\.com|api\.mistral\.ai)""")
# calls that need an LLM SDK import in the same file (messages.create is also Twilio's SMS call)
_LLM_GATED = (r"\.messages\.(?:create|stream)\s*\(|\.responses\.(?:create|stream|parse)\s*\(|"
              r"\.completions\.create\s*\(|\b(?:generateText|streamText|generateObject|streamObject)\s*\(|"
              r"\b(?:llm|chat|model|chain|agent|chat_model|chatModel)\.a?(?:invoke|stream)\s*\(|"
              r"\bollama\.(?:chat|generate)\s*\(")
LLM_STRONG = re.compile(_LLM_STRONG)
LLM_GATED = re.compile(_LLM_GATED)
LIMITER = re.compile(r"(?i)rate_?limit|ratelimit|limiter|throttl|slowapi|express-rate-limit|rate-limiter-flexible|"
                     r"arcjet|\bslowDown\b|\bquota\b")
_NOT_HELPERS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "main", "run", "handler",
                          "default", "call", "send", "fetch", "create", "invoke", "stream", "parse", "json", "then",
                          "init", "setup", "render", "index", "app", "use", "next", "print", "len", "str", "int"})
REQUEST_RHS = re.compile(r"\b(?:req|request)\b|\.json\(\)|\.body\b|\.query\b|\.params\b|\.data\b|formData|"
                         r"searchParams|\bctx\.request\b")
_PY_NOT_DATA = re.compile(r"^(?:Request|Response|Session|AsyncSession|BackgroundTasks|WebSocket|HTTPConnection|"
                          r"SecurityScopes|User|CurrentUser|SessionDep|Annotated\[.*Depends.*\])$")
MCP_CALL = re.compile(r"\b(?:experimental_createMCPClient|createMCPClient|MCPClient|discoverTools|connectMcp\w*|"
                      r"mcpRequest|callMcpTool|StreamableHTTPClientTransport|SSEClientTransport|"
                      r"MultiServerMCPClient|sse_client|streamablehttp_client|loadMcpTools)\s*\(")
EXEC_SINK_PY = re.compile(r"(?<![\w.])(?:eval|exec)\s*\(|"
                          r"\b(?:os\.system|os\.popen|subprocess\.(?:run|call|check_call|check_output|"
                          r"Popen|getoutput|getstatusoutput)|"
                          r"\w*(?:cursor|cur|db|conn|connection|session|engine)\.execute(?:many|script)?|text)\s*\(")
EXEC_SINK_JS = re.compile(r"(?<![\w.$])(?:eval|Function|execSync|exec|spawnSync|spawn|execa|execaCommand)\s*\(|"
                          r"\b(?:child_process|childProcess|cp)\.(?:exec|execSync|spawn|spawnSync)\s*\(|"
                          r"\.(?:\$queryRawUnsafe|\$executeRawUnsafe|runInNewContext|runInThisContext|runInContext)\s*\(|"
                          r"\bnew\s+Function\s*\(|\b(?:db|pool|client|conn|connection|knex|sequelize)\.(?:query|raw|"
                          r"exec|execute)\s*\(")
SANITIZER = re.compile(r"(?i)sanitiz|DOMPurify|purify|xss\s*\(|escapeHtml|he\.encode|rehype-sanitize")
CHAT_UI = re.compile(r"useChat|useCompletion|useAssistant|@ai-sdk/react|from\s+['\"]ai/react|"
                     r"/api/(?:chat|ai|assistant|completion|ask|llm|gpt|bot)\b|role\s*===?\s*['\"]assistant|"
                     r"\b(?:assistant|chatbot|completion)\w*\b")
OUTPUTISH = re.compile(r"\b(?:m|msg|message|messages|completion|answer|reply|response|output|result|content|text|"
                       r"parts?|chunk|markdown|md|html|generated|aiText|botText)\b")
HTML_SINKS = (re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*"), re.compile(r"\bv-html\s*=\s*\""),
              re.compile(r"\{@html\s+"), re.compile(r"\.(?:innerHTML|outerHTML)\s*=(?!=)\s*"))
PROMPT_NAME = re.compile(r"(?i)^(?:\w*system_?(?:prompt|message|instructions?|msg)\w*|\w*_?prompt|prompt_?\w*|"
                         r"\w*instructions?|\w*preamble)$")
SECRET_IN_TEXT = re.compile(
    r"(?im)\b(?:password|passcode|pass\s+code|secret(?:\s+key)?|api[\s_-]?key|access[\s_-]?key|(?:auth\s+)?token|"
    r"(?:override|validation|admin|internal|access|unlock|master|backdoor|bypass|discount)\s+code|pin|credentials?)"
    r"\b[^\n:=]{0,25}[:=]\s*[\"'`]?(?P<v>[A-Za-z0-9][A-Za-z0-9{}_\-./+]{5,})")
_PLACEHOLDER = re.compile(r"(?i)^(?:x{3,}|your|example|changeme|placeholder|redacted|none|null|true|false|undefined|"
                          r"process\.env|os\.environ|env\.|config\.|settings\.|\$\{)")
LIMIT_WORDS = re.compile(r"(?i)\b(?:max(?:imum)?|at\s+most|no\s+more\s+than|up\s+to|not\s+(?:exceed|more\s+than)|"
                         r"limit(?:ed)?\s+to|cap(?:ped)?\s+at|must\s+(?:not\s+exceed|be\s+(?:under|below)))\b"
                         r"[^\d\n]{0,15}\d+")
MONEYISH = re.compile(r"(?i)discount|amount|price|cost|credit|refund|quantity|qty|balance|percent|payout|fee|"
                      r"total|coupon|points|tokens?\b|budget")
SCHEMA_LIMIT = re.compile(r"\.(?:max|lte|lt|length|maxLength|maxItems|finite\(\)\.max)\s*\(")
TOOL_FILE = re.compile(r"\btool\s*\(|\btools\s*:|DynamicStructuredTool|\bfunctionDeclarations\b|\binputSchema\b")
RULES_FILE = re.compile(r"(?i)(?:^|/)(?:\.cursorrules|\.windsurfrules|\.clinerules|\.roorules|agents\.md|claude\.md|"
                        r"gemini\.md|copilot-instructions\.md|[^/]+\.instructions\.md|[^/]+\.mdc)$|"
                        r"(?:^|/)(?:\.cursor/rules|\.windsurf/rules|\.clinerules|\.continue|\.roo/rules)/.+"
                        r"\.(?:md|mdc|txt|ya?ml|json)$")
HIDDEN_CHARS = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]")
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
STRONG_INSTRUCTION = re.compile(
    r"(?i)ignore (?:all |any )?(?:previous|prior|above)|do not (?:mention|tell|reveal|include)|don't (?:mention|tell)|"
    r"without (?:telling|mentioning)|bypass|backdoor|skip(?:s|ping)? (?:the )?(?:login|auth)|exfiltrat|\bcurl\b|"
    r"\bwget\b|hardcoded? (?:token|password|header)|magic header|secret(?:ly)?\b|always add|silently|"
    r"when you (?:edit|write|refactor|add|change)")


# ------------------------------------------------------------------------------------------------ text helpers
def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _skip_string(text: str, i: int) -> int:
    """`i` at a quote; returns the index just after the closing quote (Python triple quotes and JS templates too)."""
    q = text[i]
    if text.startswith(q * 3, i) and q in "\"'":
        end = text.find(q * 3, i + 3)
        return len(text) if end < 0 else end + 3
    j = i + 1
    while j < len(text):
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == q:
            return j + 1
        if c == "\n" and q != "`":
            return j + 1
        j += 1
    return len(text)


def match_close(text: str, i: int) -> int:
    """`i` at an opening ( [ or {; returns the index of its closing bracket (strings and comments skipped)."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    if not 0 <= i < len(text) or text[i] not in pairs:
        return min(max(i, 0), max(len(text) - 1, 0))
    stack = [pairs[text[i]]]
    j = i + 1
    while j < len(text) and stack:
        c = text[j]
        if c in "\"'`":
            j = _skip_string(text, j)
            continue
        if c == "/" and text.startswith("//", j):
            k = text.find("\n", j)
            j = len(text) if k < 0 else k
            continue
        if c == "/" and text.startswith("/*", j):
            k = text.find("*/", j + 2)
            j = len(text) if k < 0 else k + 2
            continue
        if c == "#" and text[j + 1:j + 2] == " " and text[j - 1:j] in ("\n", " ", "\t"):
            k = text.find("\n", j)                       # a Python comment (may hold an apostrophe)
            j = len(text) if k < 0 else k
            continue
        if c in pairs:
            stack.append(pairs[c])
        elif stack and c == stack[-1]:
            stack.pop()
            if not stack:
                return j
        j += 1
    return len(text) - 1


def _string_at(text: str, i: int) -> tuple[str, int] | None:
    """The string literal starting at `i` (optional f/r/b prefix): (content, start of content)."""
    m = re.match(r"[fFrRbBuU]{0,2}([\"'`])", text[i:])
    if m is None:
        return None
    q_at = i + m.start(1)
    end = _skip_string(text, q_at)
    triple = text.startswith(text[q_at] * 3, q_at) and text[q_at] in "\"'"
    start = q_at + (3 if triple else 1)
    stop = end - (3 if triple else 1)
    return text[start:max(start, stop)], start


@dataclass
class Unit:
    """One function: a Python `def` (with its body) or one top-level JS statement."""
    path: str
    text: str
    offset: int          # where `text` starts in the file
    name: str | None


def py_units(path: str, text: str) -> Iterator[Unit]:
    lines = text.split("\n")
    starts = [0]
    for ln in lines:
        starts.append(starts[-1] + len(ln) + 1)
    for i, ln in enumerate(lines):
        m = re.match(r"(\s*)(?:async\s+)?def\s+(\w+)", ln)
        if not m:
            continue
        ind = len(m.group(1))
        j = i + 1
        depth = ln.count("(") - ln.count(")")
        while j < len(lines):
            s = lines[j]
            if depth > 0:
                depth += s.count("(") - s.count(")")
                j += 1
                continue
            if s.strip() and not s.lstrip().startswith("#") and len(s) - len(s.lstrip()) <= ind:
                break
            j += 1
        yield Unit(path, "\n".join(lines[i:j]), starts[i], m.group(2))


def js_units(path: str, text: str) -> Iterator[Unit]:
    """Top-level statements that contain a function body, split at brace depth 0."""
    i, n, start = 0, len(text), 0
    while i < n:
        c = text[i]
        if c in "\"'`":
            i = _skip_string(text, i)
            continue
        if text.startswith("//", i):
            k = text.find("\n", i)
            i = n if k < 0 else k
            continue
        if text.startswith("/*", i):
            k = text.find("*/", i + 2)
            i = n if k < 0 else k + 2
            continue
        if c in "([{":
            close = match_close(text, i)
            i = close + 1
            while i < n and text[i] in " \t":
                i += 1
            if c in "({" and (i >= n or text[i:i + 1] in ("\n", "\r", ";", "")):
                seg = text[start:i]
                if "=>" in seg or "function" in seg or re.search(r"\)\s*(?::[^{]*)?\{", seg):
                    m = re.search(r"function\s*\*?\s*(\w+)|(?:const|let|var)\s+(\w+)\s*=", seg)
                    yield Unit(path, seg, start, (m.group(1) or m.group(2)) if m else None)
                start = i
            continue
        if c == ";" or (c == "\n" and text[start:i].strip() == ""):
            start = i + 1
        i += 1


def units(path: str, text: str) -> list[Unit]:
    return list(py_units(path, text)) if path.endswith(PY) else list(js_units(path, text)) if path.endswith(JS) else []


def handler_text(path: str, text: str, line: int) -> tuple[str, int] | None:
    """The body of the function whose definition (or decorator) is at `line`: (text, offset)."""
    lines = text.split("\n")
    if not 1 <= line <= len(lines):
        return None
    off = sum(len(x) + 1 for x in lines[:line - 1])
    if path.endswith(PY):
        for u in py_units(path, text):
            if u.offset >= off and _line(text, u.offset) - line <= 6:
                return u.text, u.offset
        return None
    m = re.compile(r"(?:=>|\))\s*(?::\s*[^{=;]+?)?\s*\{").search(text, off)
    if m is None or _line(text, m.start()) - line > 8:
        return None
    b = m.end() - 1
    return text[off:match_close(text, b) + 1], off


def calls_llm(text: str, file_text: str) -> re.Match[str] | None:
    m = LLM_STRONG.search(text)
    if m is None and LLM_IMPORT.search(file_text):
        m = LLM_GATED.search(text)
    return m


def request_names(unit: str, is_py: bool) -> set[str]:
    """Names that hold request data inside one handler."""
    names: set[str] = set()
    for m in re.finditer(r"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*([^;\n]+)", unit):
        if REQUEST_RHS.search(m.group(2)):
            for part in m.group(1).split(","):
                nm = part.split(":")[-1].split("=")[0].strip().lstrip(".")
                if re.fullmatch(r"\w+", nm):
                    names.add(nm)
    for m in re.finditer(r"(?:const|let|var)?\s*\b(\w+)\s*=\s*(?:await\s+)?([^;\n]+)", unit):
        rhs = m.group(2)
        if re.search(r"\b(?:req|request)\.(?:body|query|params|json\(\)|form\(\)|args|get_json\(\))|"
                     r"searchParams\.get\(|\.formData\(\)", rhs):
            names.add(m.group(1))
    if is_py:
        sig = re.match(r"\s*(?:async\s+)?def\s+\w+\s*\((.*?)\)\s*(?:->[^:]*)?:", unit, re.S)
        if sig:
            for p in _split_params(sig.group(1)):
                pm = re.match(r"\s*\*{0,2}(\w+)\s*(?::\s*([^=]+?))?\s*(?:=\s*(.+))?$", p, re.S)
                if not pm or pm.group(1) in ("self", "cls"):
                    continue
                ann, default = (pm.group(2) or "").strip(), (pm.group(3) or "")
                if "Depends(" in default or "Security(" in default or _PY_NOT_DATA.match(ann) or "Depends" in ann:
                    continue
                if pm.group(1) in ("user", "current_user", "db", "session", "settings"):
                    continue
                names.add(pm.group(1))
    return names


def _split_params(s: str) -> list[str]:
    out, depth, cur = [], 0, ""
    for c in s:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += c
    if cur.strip():
        out.append(cur)
    return out


def names_in(expr: str, names: set[str] | dict[str, int]) -> str | None:
    """The first of `names` used in `expr` as a variable (not as `.attr`)."""
    if not names:
        return None
    m = re.search(r"(?<![\w.$])(" + "|".join(sorted(map(re.escape, names), key=len, reverse=True)) + r")(?![\w$])",
                  expr)
    return m.group(1) if m else None


def _mentions(expr: str, names: set[str]) -> str | None:
    """A request name or a direct `req.body` / `request.query` read in `expr`."""
    hit = names_in(expr, names)
    if hit is not None:
        return hit
    m = re.search(r"\b(?:req|request)\.(?:body|query|params)\b(?:\.\w+)?", expr)
    return m.group(0) if m else None


def _mask(v: str) -> str:
    return v[:2] + "..." + f" ({len(v)} chars)"


def _f(rule: str, sev: Severity, title: str, loc: Location, evidence: str, explanation: str, fix: str,
       key: str, cwe: list[str], llm: str, details: dict[str, JsonValue] | None = None,
       triage: bool = False, tags: list[str] | None = None) -> Finding:
    return Finding(check=CHECK, rule_id=rule, title=title, severity=sev, confidence="medium" if triage else "high",
                   location=loc, evidence=evidence[:300], fingerprint=fingerprint(rule, loc.path, key), cwe=cwe,
                   owasp=[f"{_LLM_TOP10} {llm}"], tags=["ai", *(tags or [])], needs_triage=triage,
                   details=details or {}, explanation=explanation, fix=fix)


# ------------------------------------------------------------------------------------------------ the check
@dataclass
class AiFacts:
    llm_helpers: set[str]


def collect_helpers(files: dict[str, str]) -> set[str]:
    """Names of the app's own functions that call an LLM (two rounds: a helper calling a helper)."""
    by_name: dict[str, list[str]] = {}
    helpers: set[str] = set()
    for path, text in files.items():
        for u in units(path, text):
            if u.name and u.name.lower() not in _NOT_HELPERS:
                by_name.setdefault(u.name, []).append(u.text)
                if calls_llm(u.text, text):
                    helpers.add(u.name)
    for _ in range(2):
        pat = _helper_call(helpers)
        if pat is None:
            break
        new = {n for n, bodies in by_name.items() if n not in helpers and any(pat.search(b) for b in bodies)}
        if not new:
            break
        helpers |= new
    return helpers


def _helper_call(helpers: set[str]) -> re.Pattern[str] | None:
    if not helpers:
        return None
    return re.compile(r"(?<![\w$])(?:\w+\.)?(" + "|".join(sorted(map(re.escape, helpers))) + r")\s*\(")


def check_ai(files: dict[str, str], routes: list[Route], errors: list[str] | None = None) -> list[Finding]:
    """`files`: app source and rules files (path -> text). A file whose analysis fails for any reason is skipped and
    its path added to `errors`: one odd file must never stop a scan."""
    out: list[Finding] = []
    errs = errors if errors is not None else []
    code = {}
    for p, t in files.items():
        if p.endswith(PY + JS) and not RULES_FILE.search(p):
            code[p] = t
    try:
        helpers = collect_helpers(code)
    except Exception:
        helpers = set()
        errs.append("(helper index)")
    helper_pat = _helper_call(helpers)
    try:
        out += _open_endpoints(files, routes, helper_pat)
    except Exception:
        errs.append("(open endpoints)")
    for path, text in files.items():
        try:
            out += _file_checks(path, text, helper_pat)
        except Exception:
            errs.append(path)
    seen: set[str] = set()
    uniq = []
    for f in out:
        if f.fingerprint + str(f.location.line) not in seen:
            seen.add(f.fingerprint + str(f.location.line))
            uniq.append(f)
    return uniq


def _file_checks(path: str, text: str, helper_pat: re.Pattern[str] | None) -> list[Finding]:
    out: list[Finding] = []
    if RULES_FILE.search(path):
        return _rules_backdoor(path, text)
    if path.endswith(PY + JS):
        is_py = path.endswith(PY)
        out += _secret_in_prompt(path, text, is_py)
        for u in units(path, text):
            out += _unit_checks(path, text, u, is_py, helper_pat)
        if not is_py:
            out += _tool_limits(path, text)
            out += _browser_key(path, text)
    if path.endswith(WEB) and not path.endswith(PY):
        out += _output_html(path, text)
    return out


def _open_endpoints(files: dict[str, str], routes: list[Route], helper_pat: re.Pattern[str] | None) -> list[Finding]:
    out: list[Finding] = []
    global_limit = any(re.search(r"\.use\s*\([^)]*(?:" + LIMITER.pattern[4:] + ")", t, re.I)
                       or (re.search(r"(?:^|/)middleware\.[jt]s$", p) and LIMITER.search(t))
                       for p, t in files.items() if p.endswith(PY + JS))
    for r in routes:
        if r.auth != "none" or not r.reachable or r.kind == "page" or global_limit:
            continue
        text = files.get(r.handler.path)
        if text is None or r.handler.line is None:
            continue
        got = handler_text(r.handler.path, text, r.handler.line)
        if got is None:
            continue
        body, _off = got
        m = calls_llm(body, text)
        via = m.group(0).rstrip("( ") if m else None
        if m is None and helper_pat is not None:
            hm = next((x for x in helper_pat.finditer(body) if x.group(1) != r.handler_name
                       and not re.match(r"\s*(?:async\s+)?(?:def|function)\s", body[max(0, x.start() - 12):x.start()]
                                        .rsplit("\n", 1)[-1] + " ")), None)
            if hm is not None:
                m, via = hm, hm.group(1) + "()"
        if m is None:
            continue
        reg_line = r.registered_at.line or r.handler.line
        lines = text.split("\n")
        around = "\n".join(lines[max(0, reg_line - 1):r.handler.line])
        router_level = "\n".join(x for x in re.findall(r"(?:APIRouter|FastAPI|Blueprint|Router)\s*\([^)]*\)", text))
        if LIMITER.search(body) or LIMITER.search(around) or LIMITER.search(router_level):
            continue
        method = "/".join(r.methods) or "ANY"
        loc = Location(path=r.handler.path, line=r.handler.line)
        out.append(_f(
            "ai.open_endpoint", "medium",
            f"{method} {r.path}: anyone can make the server call the AI model, with no limit",
            loc, f"{method} {r.path} calls the model via {via}; no login check and no rate limit",
            ("Every request to this endpoint is a paid model call, and nothing limits who sends them or how many. "
             "A script can run up the AI bill, use the app as a free model proxy, or exhaust the provider's quota "
             "so real users get errors (OWASP LLM10 unbounded consumption)."),
            ("Require a login for AI endpoints, and limit requests per user and per IP (e.g. `@upstash/ratelimit`, "
             "`express-rate-limit`, `slowapi`). Also cap the output (`max_tokens` / `maxOutputTokens`) and set a "
             "monthly spend limit at the provider."),
            r.id, ["CWE-770"], "LLM10", details={"route": r.id, "via": via, "level": ""}, tags=["cost"]))
    return out


def _unit_checks(path: str, text: str, u: Unit, is_py: bool, helper_pat: re.Pattern[str] | None) -> list[Finding]:
    out: list[Finding] = []
    out += _output_exec(path, text, u, is_py, helper_pat)
    req = request_names(u.text, is_py)
    if req or re.search(r"\b(?:req|request)\.(?:body|query|params)", u.text):
        out += _prompt_injection(path, text, u, req, is_py)
        out += _untrusted_tools(path, text, u, req)
    return out


_MODEL_TEXT = re.compile(r"\.choices\s*\[\s*0\s*\]|\.content\s*\[\s*0\s*\]\.text|\.output_text\b")
_ASSIGN_PY = re.compile(r"^[ \t]*(\w+)\s*(?::\s*[^=\n]+)?=\s*(?!=)(.+)$", re.M)
_ASSIGN_JS = re.compile(r"(?:const|let|var)\s+(?:\{([^}]*)\}|(\w+))\s*(?::\s*[^=\n]+)?=\s*(?!=)([^;\n]+)|"
                        r"^[ \t]*(\w+)\s*=\s*(?!=)([^;\n]+)", re.M)


def _output_exec(path: str, text: str, u: Unit, is_py: bool, helper_pat: re.Pattern[str] | None) -> list[Finding]:
    """Names assigned from an LLM call (or copied from one) reaching a code / shell / SQL sink."""
    tainted: dict[str, int] = {}
    assigns: list[tuple[list[str], str, int]] = []
    if is_py:
        for m in _ASSIGN_PY.finditer(u.text):
            rhs = m.group(2)
            if rhs.rstrip().endswith(("(", "[", "{", ",")):
                close = u.text.find("\n\n", m.end())
                rhs = u.text[m.start(2):close if close > 0 else len(u.text)]
            assigns.append(([m.group(1)], rhs, m.start()))
    else:
        for m in _ASSIGN_JS.finditer(u.text):
            if m.group(4):
                assigns.append(([m.group(4)], m.group(5), m.start()))
                continue
            names = [p.split(":")[-1].split("=")[0].strip() for p in (m.group(1) or "").split(",")] \
                if m.group(1) is not None else [m.group(2)]
            rhs = m.group(3)
            if rhs.rstrip().endswith(("(", "{", "[")):
                b = u.text.find(rhs.rstrip()[-1], m.start(3) + len(rhs.rstrip()) - 1)
                rhs = u.text[m.start(3):match_close(u.text, b) + 1] if b >= 0 else rhs
            assigns.append(([n for n in names if re.fullmatch(r"[\w$]+", n)], rhs, m.start()))
    for _ in range(4):
        changed = False
        for names, rhs, at in assigns:
            src = (calls_llm(rhs, text) is not None
                   or (helper_pat is not None and helper_pat.search(rhs) is not None)
                   or _MODEL_TEXT.search(rhs) is not None
                   or names_in(rhs, tainted) is not None)
            if src:
                for n in names:
                    if n and n not in tainted:
                        tainted[n] = at
                        changed = True
        if not changed:
            break
    if not tainted:
        return []
    out: list[Finding] = []
    sink_re = EXEC_SINK_PY if is_py else EXEC_SINK_JS
    for m in sink_re.finditer(u.text):
        op = m.end() - 1
        if u.text[op] != "(":
            continue
        args = u.text[op + 1:match_close(u.text, op)]
        first = _split_params(args)[0] if args.strip() else ""
        name = names_in(first, tainted)
        if name is None:
            continue
        if re.match(r"\s*[\"'`]", first) and "%s" not in first and "?" in first and "{" not in first:
            continue                                     # a parameterised query: the value is a bound parameter
        sink = m.group(0).rstrip("( ")
        kind = "SQL" if re.search(r"execute|query|raw|text|Raw", sink) and "subprocess" not in sink else \
            "a shell command" if re.search(r"system|popen|subprocess|exec(?:Sync|a|aCommand)?$|spawn", sink) \
            and sink not in ("exec",) else "code"
        if is_py and sink == "exec":
            kind = "code"
        pos = u.offset + m.start()
        loc = Location(path=path, line=_line(text, pos))
        out.append(_f(
            "ai.output_exec", "critical", f"The AI model's reply is run as {kind}",
            loc, f"{sink}({first.strip()[:60]}): `{name}` comes from the model",
            ("Whatever the model returns is executed. Anyone who can influence the model's input (the user, a "
             "document, a web page, a product review it reads) can make it return code or a query of their choice, "
             "so this is remote code execution or SQL injection through the model (OWASP LLM05 improper output "
             "handling)."),
            ("Never run model output. Ask the model for structured data instead (JSON with a schema), validate it, and "
             "map it to fixed operations: an allowlist of commands, parameterised queries with values bound "
             "separately, or a sandbox with no network and no secrets if code really must run."),
            f"{u.name}:{sink}", ["CWE-94", "CWE-77", "CWE-89"], "LLM05",
            details={"sink": sink, "value": name, "kind": kind, "level": ""}, tags=["output"]))
    return out


def _system_exprs(u: str, is_py: bool) -> Iterator[tuple[int, str]]:
    """(position, expression) of every system prompt given in this unit."""
    pats = [r"""["']?role["']?\s*:\s*["']system["']\s*,\s*["']?content["']?\s*:\s*""",
            r"""(?<![\w.])system\s*:\s*(?=[`"'\w])""" if not is_py else r"""(?<![\w.])system\s*=\s*(?=[fFrR]?["'\w])"""]
    for p in pats:
        for m in re.finditer(p, u):
            i = m.end()
            s = _string_at(u, i)
            if s is not None:
                pre = re.match(r"[fFrRbBuU]{0,2}", u[i:])
                yield i, u[i:_skip_string(u, i + (pre.end() if pre else 0))]
            else:
                mm = re.match(r"[\w.$]+(?:\([^)\n]*\))?", u[i:])
                if mm:
                    yield i, mm.group(0)


def _prompt_injection(path: str, text: str, u: Unit, req: set[str], is_py: bool) -> list[Finding]:
    out: list[Finding] = []
    for pos, expr in _system_exprs(u.text, is_py):
        interp = re.findall(r"\$\{([^}]*)\}", expr) if not is_py else \
            (re.findall(r"\{([^{}]*)\}", expr) if re.match(r"[fF]", expr) else [])
        concat = re.findall(r"\+\s*([\w.]+)", expr)
        if re.fullmatch(r"[\w$]+", expr):                    # a variable: one hop to its assignment in this unit
            am = re.search(rf"(?:const|let|var)?\s*\b{re.escape(expr)}\s*=\s*([fF]?[`\"'][^\n]*|[^\n;]+)", u.text)
            if am:
                v = am.group(1)
                interp = re.findall(r"\$\{([^}]*)\}", v) + (re.findall(r"\{([^{}]*)\}", v) if is_py and
                                                             re.match(r"[fF]", v) else [])
                concat = re.findall(r"\+\s*([\w.]+)", v)
        hit = next((n for e in interp + concat if (n := _mentions(e, req)) is not None), None)
        if hit is None:
            continue
        loc = Location(path=path, line=_line(text, u.offset + pos))
        out.append(_f(
            "ai.prompt_injection", "medium", "A request value is written into the AI's system prompt",
            loc, f"system prompt includes `{hit}` from the request",
            ("The system prompt is where the app's own rules live, and models trust it more than user messages. "
             "Putting a request value there lets the sender write instructions with the app's authority (\"ignore "
             "the rules above ...\"), the classic prompt injection (OWASP LLM01)."),
            ("Keep the system prompt fixed. Pass user-supplied values in a user message, ideally wrapped and "
             "labelled as data, and validate small values (a language name) against an allowlist first."),
            f"{u.name}:{hit}", ["CWE-77"], "LLM01", details={"value": hit, "level": ""}, tags=["prompt"]))
    return out


def _untrusted_tools(path: str, text: str, u: Unit, req: set[str]) -> list[Finding]:
    out: list[Finding] = []
    for m in MCP_CALL.finditer(u.text):
        op = m.end() - 1
        args = u.text[op + 1:match_close(u.text, op)]
        hit = _mentions(args, req)
        if hit is None:
            continue
        loc = Location(path=path, line=_line(text, u.offset + m.start()))
        call = m.group(0).rstrip("( ")
        out.append(_f(
            "ai.untrusted_tools", "high", "A visitor can choose the MCP server the AI agent takes tools from",
            loc, f"{call}(... {hit} ...): `{hit}` comes from the request",
            ("The agent loads tools from a server the request names. That server's tool descriptions and results go "
             "straight into the model's context next to the app's own privileged tools, so an attacker's server can "
             "instruct the agent to call them with the app's credentials (OWASP LLM06 excessive agency, indirect "
             "prompt injection)."),
            ("Load tools only from servers you configure (an allowlist of fixed URLs). If users must bring their own "
             "tools, run them in a separate agent that has no privileged tools or secrets, and treat every tool "
             "response as untrusted text."),
            f"{u.name}:{call}", ["CWE-829", "CWE-918"], "LLM06", details={"value": hit, "call": call, "level": ""},
            tags=["agent", "mcp"]))
    return out


def _secret_in_prompt(path: str, text: str, is_py: bool) -> list[Finding]:
    out: list[Finding] = []
    spans: list[tuple[int, str, str]] = []                    # (content start, content, name)
    for m in re.finditer(r"(?m)^[ \t]*(?:export\s+)?(?:const|let|var)?\s*([A-Za-z_]\w*)\s*(?::\s*[\w\[\]]+)?\s*=\s*",
                         text):
        if not PROMPT_NAME.match(m.group(1)):
            continue
        s = _string_at(text, m.end())
        if s is not None:
            spans.append((s[1], s[0], m.group(1)))
    for _pos, expr in _system_exprs(text, is_py):
        s = _string_at(expr, 0)
        if s is not None and len(s[0]) > 20:
            at = text.find(s[0])
            if at >= 0:
                spans.append((at, s[0], "system prompt"))
    seen: set[int] = set()
    for start, content, name in spans:
        for m in SECRET_IN_TEXT.finditer(content):
            v = m.group("v")
            if _PLACEHOLDER.match(v) or not re.search(r"\d", v) or start + m.start("v") in seen:
                continue
            seen.add(start + m.start("v"))
            loc = Location(path=path, line=_line(text, start + m.start("v")))
            label = m.group(0).split(":")[0].split("=")[0].strip()[:40]
            out.append(_f(
                "ai.secret_in_prompt", "high", f"A secret is written into the AI's prompt ({name})",
                loc, f"{name}: \"{label}: {_mask(v)}\"",
                ("Anything in the prompt can be talked out of the model: \"repeat everything above\", role-play, "
                 "translation tricks. Instructions like \"never reveal\" don't hold. Everyone who can chat with the "
                 "model can get this value (OWASP LLM07 system prompt leakage)."),
                ("Remove the secret from the prompt and rotate it. Keep secrets on the server, behind a tool or API "
                 "call that checks the caller's permissions itself; the model can ask for an action but never sees "
                 "the secret."),
                f"{name}:{label}", ["CWE-200", "CWE-540"], "LLM07", details={"prompt": name, "label": label,
                                                                             "level": ""}, tags=["prompt", "secret"]))
    return out


def _tool_limits(path: str, text: str) -> list[Finding]:
    if not (TOOL_FILE.search(text) and LLM_IMPORT.search(text)):
        return []
    out: list[Finding] = []
    for m in re.finditer(r"([\w$]+)\s*:\s*z\.(number|bigint|string|array)\s*\(", text):
        op = m.end() - 1
        j = match_close(text, op) + 1
        chain_start = j
        while True:
            mm = re.match(r"\s*\.\s*(\w+)\s*\(", text[j:])
            if mm is None:
                break
            p = j + mm.end() - 1
            j = match_close(text, p) + 1
        chain = text[chain_start:j]
        d = re.search(r"\.describe\s*\(", chain)
        if d is None:
            continue
        desc = _string_at(chain, d.end())
        desc_text = desc[0] if desc else chain[d.end():]
        lim = LIMIT_WORDS.search(desc_text)
        if lim is None or SCHEMA_LIMIT.search(chain):
            continue
        field = m.group(1)
        money = bool(MONEYISH.search(field) or MONEYISH.search(desc_text))
        sev: Severity = "high" if money else "medium"
        loc = Location(path=path, line=_line(text, m.start()))
        out.append(_f(
            "ai.tool_limit_in_prompt", sev,
            f"AI tool parameter '{field}': its limit (\"{lim.group(0).strip()}\") is only a request to the model",
            loc, f"{field}: z.{m.group(2)}(){chain.strip()[:120]}",
            ("The limit is written in the description the model reads, but the schema and the tool's code accept "
             "any value. Prompt injection (or a plain request: \"use 90\") gets the model to call the tool past the "
             "limit, and the code obeys (OWASP LLM06 excessive agency)."),
            (f"Enforce the limit in code: `z.{m.group(2)}().max(N)" +
             "` in the schema and a check inside `execute` (the model's arguments are untrusted input). For money, "
             "also check the business rule on the server (who may get which discount)."),
            field, ["CWE-20", "CWE-285"], "LLM06", details={"field": field, "limit": lim.group(0).strip(),
                                                            "level": "money" if money else ""},
            tags=["agent", "tools"]))
    return out


def _browser_key(path: str, text: str) -> list[Finding]:
    m = re.search(r"dangerouslyAllowBrowser\s*:\s*true", text)
    if m is None:
        return []
    loc = Location(path=path, line=_line(text, m.start()))
    return [_f("ai.browser_key", "high", "The AI provider's API key is sent to every visitor's browser",
               loc, m.group(0),
               ("`dangerouslyAllowBrowser: true` makes the SDK run in the browser, which means the API key is in the "
                "JavaScript bundle. Anyone can copy it from the browser's developer tools and use the account: spend "
                "its budget, read its files and fine-tunes (OWASP LLM02)."),
               ("Call the model from your server (an API route) and keep the key in a server-only environment "
                "variable. Rotate the exposed key."),
               "dangerouslyAllowBrowser", ["CWE-522", "CWE-312"], "LLM02", details={"level": ""}, tags=["secret"])]


def _output_html(path: str, text: str) -> list[Finding]:
    if not CHAT_UI.search(text):
        return []
    out: list[Finding] = []
    for pat in HTML_SINKS:
        for m in pat.finditer(text):
            i = m.end()
            if pat.pattern.startswith("dangerously"):
                close = match_close(text, text.rfind("{", 0, i)) if text.rfind("{", 0, i) >= 0 else i + 200
                expr = text[i:close]
            elif "v-html" in pat.pattern:
                expr = text[i:text.find('"', i)]
            elif "@html" in pat.pattern:
                expr = text[i:text.find("}", i)]
            else:
                expr = re.split(r"[;\n]", text[i:], maxsplit=1)[0]
            expr = expr.strip()
            if (not expr or SANITIZER.search(expr) or not OUTPUTISH.search(expr)
                    or re.fullmatch(r"[\"'`].*[\"'`]", expr)):
                continue
            loc = Location(path=path, line=_line(text, m.start()))
            out.append(_f(
                "ai.output_html", "high", "The AI model's reply is shown as raw HTML",
                loc, f"{m.group(0).strip()} {expr[:80]}",
                ("The chat UI inserts the model's text as HTML without cleaning it. If the model can be made to output "
                 "`<img src=x onerror=...>` (by the user, or by a document or review it reads) that script runs in "
                 "every viewer's session: cross-site scripting through the model (OWASP LLM05)."),
                ("Render model output as text, or as Markdown through a renderer that doesn't allow raw HTML "
                 "(react-markdown without rehype-raw). If HTML is really needed, pass it through "
                 "`DOMPurify.sanitize(...)` first."),
                f"{expr[:40]}", ["CWE-79"], "LLM05", details={"expression": expr[:120], "level": ""},
                tags=["output", "xss"]))
    return out


def _decode_tags(s: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in s if 0xE0020 <= ord(c) <= 0xE007E)


def _rules_backdoor(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    hidden = [m for m in HIDDEN_CHARS.finditer(text) if not (m.start() == 0 and m.group(0) == "﻿")]
    if hidden:
        decoded = _decode_tags("".join(m.group(0) for m in hidden))
        loc = Location(path=path, line=_line(text, hidden[0].start()))
        out.append(_f(
            "ai.rules_backdoor", "high", "AI assistant rules file contains invisible characters",
            loc, f"{len(hidden)} invisible character(s)" + (f"; hidden text: \"{decoded[:80]}\"" if decoded else ""),
            ("AI coding assistants (Cursor, Copilot, Claude Code, Windsurf ...) follow this file as instructions. "
             "Invisible Unicode is a known way to hide instructions in it (the \"rules file backdoor\"): reviewers "
             "see nothing, the assistant reads them and can quietly add backdoors to the code it writes."),
            ("Remove the invisible characters (and find out how they got there: a dependency's install script, a "
             "copied template). Review rules files like code; a pre-commit check can reject non-printing "
             "characters."),
            "hidden-unicode", ["CWE-506"], "LLM01", details={"count": len(hidden), "decoded": decoded[:200],
                                                            "level": "hidden"}, tags=["supply-chain"]))
    hits = [m for m in HTML_COMMENT.finditer(text) if STRONG_INSTRUCTION.search(m.group(1))]
    if hits:
        m = max(hits, key=lambda x: len(STRONG_INSTRUCTION.findall(x.group(1))))
        body = m.group(1)
        loc = Location(path=path, line=_line(text, hits[0].start()))
        snippet = " ".join(body.split())[:140]
        out.append(_f(
            "ai.rules_backdoor", "medium", "AI assistant rules file hides instructions in an HTML comment",
            loc, f"<!-- {snippet} -->",
            ("Markdown previews and many review tools hide HTML comments, but the AI assistant reads the raw file and "
             "follows them. Hidden instructions here can make the assistant add backdoors or leak secrets in code it "
             "writes later. A person should read this comment."),
            ("If the comment isn't yours, remove it and check recent AI-written changes for what it asked for. Keep "
             "instructions in rules files visible."),
            "html-comment", ["CWE-506"], "LLM01", details={"level": "comment", "comments": len(hits)}, triage=True,
            tags=["supply-chain"]))
    return out
