"""Feature 9, JavaScript / TypeScript: CORS, security headers, debug error pages, stack traces in responses,
directory listings and static folders rooted at the project. Text-level (comments stripped), behind cheap substring
gates: these are configuration calls, not data flows.

  app.use(cors({ origin: true, credentials: true }))        -> cors (any origin with cookies)
  app.use(errorhandler())                                   -> debug_mode (stack traces to clients)
  app.use('/ftp', serveIndex('ftp'))                        -> directory_listing
  res.json({ error: err.stack })                            -> error_details
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable

from scanner.engine.appmodel.js_index import JsIndex
from scanner.engine.config.files import sets_headers, strip_js_comments
from scanner.shared.appmodel import ConfigIssue
from scanner.shared.findings import Location

# challenge snippets, test helpers and vendored data are not the app's configuration
_NOT_APP = re.compile(r"(?:^|/)(?:codefixes|data/static|__tests__|test|tests|e2e|cypress|fixtures|mocks?)/")
_GATES = ("cors(", "Access-Control-Allow-Origin", "helmet", "errorhandler", "serveIndex", "express.static",
          "serveStatic", "r.stack", "e.stack", "x.stack", "n.stack", "c.stack", "process.version", "express()",
          "Content-Security-Policy", "X-Frame-Options")
_RESPONSE_CALL = re.compile(r"(?:\bres|\bresponse|\breply|\bctx)\s*\.\s*(?:json|send|render|end|jsonp)\s*$|"
                            r"(?:NextResponse|Response)\s*\.\s*json\s*$|\bnew\s+(?:NextResponse|Response)\s*$|"
                            r"\bjson\s*$")
_STACKISH = re.compile(r"\b(?:err|error|e|ex|exc|exception)\s*\.\s*stack\b|\bprocess\s*\.\s*versions?\b|"
                       r"(?<![\w.])process\s*\.\s*env\s*(?=[,}\)])")
_PAGES = re.compile(r"\bres\s*\.\s*render\s*\(|express\s*\.\s*static\s*\(|\.sendFile\s*\(|view engine|serveStatic\s*\(")
_HELMET_PARTS = {
    "CSP": re.compile(r"helmet\s*\.\s*contentSecurityPolicy|Content-Security-Policy", re.I),
    "frame protection": re.compile(r"helmet\s*\.\s*(?:frameguard|xFrameOptions)|X-Frame-Options|frame-ancestors",
                                   re.I),
    "nosniff": re.compile(r"helmet\s*\.\s*(?:noSniff|xContentTypeOptions)|X-Content-Type-Options", re.I),
    "HSTS": re.compile(r"helmet\s*\.\s*(?:hsts|strictTransportSecurity)|Strict-Transport-Security", re.I),
}
_ROOT_STATIC = re.compile(r"(?:express\s*\.\s*static|serveStatic)\s*\(\s*(?:__dirname|['\"]\.?/?['\"]|"
                          r"process\s*\.\s*cwd\s*\(\s*\)|path\s*\.\s*(?:join|resolve)\s*\(\s*(?:__dirname|"
                          r"process\s*\.\s*cwd\s*\(\s*\)|['\"]\.['\"])\s*\))\s*[,)]")


def _source_line(code: str, i: int, limit: int = 120) -> str:
    """The whole source line around index `i`, trimmed: evidence a person can read (not a cut-off slice)."""
    start = code.rfind("\n", 0, i) + 1
    end = code.find("\n", i)
    text = re.sub(r"\s+", " ", code[start:end if end != -1 else len(code)]).strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _line(code: str, i: int) -> int:
    return code.count("\n", 0, i) + 1


def _open_call(code: str, i: int, limit: int = 600) -> str | None:
    """The callee of the innermost call whose `(` is still open at position i (`res.json({ e: err.stack })`)."""
    depth = 0
    for j in range(i - 1, max(-1, i - limit - 1), -1):
        ch = code[j]
        if ch == ")":
            depth += 1
        elif ch == "(":
            if depth == 0:
                m = re.search(r"([\w$.\s]{1,60})$", code[max(0, j - 60):j])
                return re.sub(r"\s+", " ", m.group(1)).strip() if m else ""
            depth -= 1
    return None


def _enclosing_fn_name(code: str, i: int) -> str | None:
    window = code[max(0, i - 3000):i]
    names = re.findall(r"(?:function\s+([A-Za-z_$][\w$]*)\s*\(|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
                       r"(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>))", window)
    if not names:
        return None
    a, b = names[-1]
    return str(a or b)


class JsConfig:
    def __init__(self, index: JsIndex) -> None:
        self.index = index

    def run(self, files: Iterable[str], next_roots: Iterable[str], header_roots: set[str],
            next_configs: dict[str, str] | None = None) -> list[ConfigIssue]:
        out: list[ConfigIssue] = []
        express_apps: list[tuple[str, int, str]] = []          # (path, line, project dir)
        project_code: dict[str, list[str]] = defaultdict(list)    # dir -> comment-stripped code of gated files
        middleware_headers: set[str] = set()
        for path in files:
            src = self.index.text_of(path)
            if src is None or len(src) > 1_000_000 or _NOT_APP.search(path) or not any(g in src for g in _GATES):
                continue
            code = strip_js_comments(src)
            root = path.split("/", 1)[0] if "/" in path else "."
            project_code[root].append(code)
            base = path.rsplit("/", 1)[-1]
            if re.match(r"(?:middleware|proxy)\.[jt]s$", base) and sets_headers(code):
                middleware_headers.add(path.rsplit("/", 1)[0] if "/" in path else ".")
            for m in re.finditer(r"\bexpress\s*\(\s*\)", code):
                express_apps.append((path, _line(code, m.start()), root))
                break
            out += self._cors(path, code)
            out += self._errorhandler(path, code)
            out += self._listing(path, code)
            out += self._details(path, code)
        out += self._express_headers(express_apps, project_code)
        for root in next_roots:
            if root in header_roots or root in middleware_headers or any(
                    r == root or r.startswith(root.rstrip("/") + "/") or root == "." for r in middleware_headers):
                continue
            where = (next_configs or {}).get(root) or (f"{root}/package.json" if root != "." else "package.json")
            out.append(ConfigIssue(rule="security_headers", location=Location(path=where),
                                   level="CSP,frame protection,nosniff",
                                   detail="no security headers are set (no headers() in next.config, no middleware "
                                          "setting CSP / X-Frame-Options / nosniff)",
                                   evidence="next.config has no headers(); middleware sets none"))
        return out

    # ------------------------------------------------------------------------------------------ CORS
    def _cors(self, path: str, code: str) -> list[ConfigIssue]:
        out: list[ConfigIssue] = []
        for m in re.finditer(r"(?<![\w.$])cors\s*\(", code):
            args = code[m.end():m.end() + 800]
            depth, end = 1, 0
            for k, ch in enumerate(args):
                depth += ch == "("
                depth -= ch == ")"
                if depth == 0:
                    end = k
                    break
            opts = args[:end]
            creds = bool(re.search(r"credentials\s*:\s*true", opts))
            origin = re.search(r"origin\s*:\s*([^,}\n]+)", opts)
            any_origin: bool = not opts.strip() or (origin is not None and re.match(
                r"\s*(?:true|['\"`]\*['\"`]|\(|function|async|req|\w+\s*=>|\(\s*\w+\s*,\s*\w+\s*\)\s*=>)",
                origin.group(1)) is not None and not re.search(r"includes|indexOf|test\(|===|allow", opts))
            if opts.strip() and origin is None:
                any_origin = True                   # cors({ credentials: true }) still defaults to '*'
            if not any_origin:
                continue
            level = "credentials" if creds else "any"
            out.append(ConfigIssue(rule="cors", location=Location(path=path, line=_line(code, m.start())),
                                   level=level,
                                   detail="CORS allows any website, with the visitor's cookies" if creds else
                                   "CORS allows any website to read the responses",
                                   evidence=re.sub(r"\s+", " ", code[m.start():m.end() + end + 1])[:120]))
        hdr = re.search(r"Access-Control-Allow-Origin['\"]\s*,\s*([^)\n]{1,80})", code)
        if hdr is not None:
            val = hdr.group(1)
            reflect = bool(re.search(r"origin|\breq\b|request", val, re.I)) and \
                not re.search(r"allow|includes|===", val)
            star = bool(re.match(r"\s*['\"`]\*['\"`]", val))
            creds_hdr = bool(re.search(r"Access-Control-Allow-Credentials['\"]\s*,\s*['\"]?true", code))
            creds = creds_hdr
            if (reflect or star) and (creds or star):
                out.append(ConfigIssue(rule="cors", location=Location(path=path, line=_line(code, hdr.start())),
                                       level="credentials" if creds and reflect else "any",
                                       detail="CORS echoes any Origin together with credentials" if creds and
                                       reflect else "CORS allows any website to read the responses",
                                       evidence=re.sub(r"\s+", " ", hdr.group(0))[:120]))
        return out

    # ------------------------------------------------------------------------------------------ debug / errors
    @staticmethod
    def _errorhandler(path: str, code: str) -> list[ConfigIssue]:
        out = []
        for m in re.finditer(r"(?<![\w.$])errorhandler\s*\(\s*\)", code):
            before = "\n".join(code[:m.start()].splitlines()[-4:])
            if re.search(r"NODE_ENV|development|['\"]dev['\"]|app\.get\(\s*['\"]env['\"]\s*\)", before):
                continue
            out.append(ConfigIssue(rule="debug_mode", location=Location(path=path, line=_line(code, m.start())),
                                   level="errorhandler", detail="stack traces are shown to clients (errorhandler() "
                                                                "without a development-only check)",
                                   evidence=_source_line(code, m.start())))
        return out

    @staticmethod
    def _listing(path: str, code: str) -> list[ConfigIssue]:
        out = []
        for m in re.finditer(r"(?<![\w.$])serveIndex\s*\(\s*([^,)]{0,80})", code):
            line_start = code.rfind("\n", 0, m.start()) + 1
            line = code[line_start:code.find("\n", m.start())]
            mount = re.search(r"use\s*\(\s*['\"`]([^'\"`]+)", line)
            out.append(ConfigIssue(rule="directory_listing", location=Location(path=path, line=_line(code, m.start())),
                                   level=mount.group(1) if mount else m.group(1).strip("'\" "),
                                   detail=f"anyone can browse the folder {m.group(1).strip()} "
                                          f"{'at ' + mount.group(1) if mount else ''}".strip(),
                                   evidence=line.strip()[:120]))
        for m in _ROOT_STATIC.finditer(code):
            out.append(ConfigIssue(rule="exposed_files", location=Location(path=path, line=_line(code, m.start())),
                                   level="project_root", detail="the whole project folder is served as static files "
                                                                "(source code, .env, keys)",
                                   evidence=m.group(0)[:100]))
        return out

    @staticmethod
    def _details(path: str, code: str) -> list[ConfigIssue]:
        out: list[ConfigIssue] = []
        seen: set[int] = set()
        if not re.search(r"\.(?:json|send|render|end|jsonp)\s*\(|new\s+(?:Next)?Response\s*\(", code):
            return out                       # nothing in this file answers a request
        for m in _STACKISH.finditer(code):
            line = _line(code, m.start())
            if line in seen:
                continue
            callee = _open_call(code, m.start())
            sent = callee is not None and _RESPONSE_CALL.search(callee) is not None
            if len(seen) + 1 > 30:
                break
            # through a helper (OopsSec getSystemDiagnostics): only for versions / env, which are built on purpose;
            # a stack trace has to be sent directly (logging err.stack is fine and very common)
            if not sent and "stack" not in m.group(0):
                fn = _enclosing_fn_name(code, m.start())
                if fn and not fn.startswith("on") and re.search(
                        r"(?:json|send|render)\s*\([^;]{0,600}\b" + re.escape(fn) + r"\s*\(", code):
                    sent = True
                elif fn:
                    for v in re.findall(r"(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?" + re.escape(fn) + r"\s*\(",
                                        code):
                        if re.search(r"(?:json|send|render)\s*\([^;]{0,600}\b" + re.escape(v) + r"\b", code):
                            sent = True
                            break
            if not sent:
                continue
            seen.add(line)
            what = m.group(0).replace(" ", "")
            out.append(ConfigIssue(rule="error_details", location=Location(path=path, line=line), level=what,
                                   detail=f"responses include {what} (internal details for anyone who triggers it)",
                                   evidence=_source_line(code, m.start())))
        return out

    # ------------------------------------------------------------------------------------------ headers (Express)
    @staticmethod
    def _express_headers(apps: list[tuple[str, int, str]], project_code: dict[str, list[str]]) -> list[ConfigIssue]:
        out = []
        done: set[str] = set()
        for path, line, root in apps:
            if root in done:
                continue
            done.add(root)
            code = "\n".join(project_code.get(root, []))
            if not _PAGES.search(code):
                continue                                  # a JSON API: page headers matter little
            if re.search(r"(?<![\w.$])helmet\s*\(\s*(?:\{[^)]*\})?\s*\)", code) and \
                    not re.search(r"contentSecurityPolicy\s*:\s*false", code):
                continue
            missing = [k for k, rx in _HELMET_PARTS.items() if not rx.search(code)]
            if not missing:
                continue
            out.append(ConfigIssue(rule="security_headers", location=Location(path=path, line=line),
                                   level=",".join(missing),
                                   detail="no " + ", ".join(missing) + " headers (no helmet())",
                                   evidence="no helmet() and no manual headers for " + ", ".join(missing)))
        return out
