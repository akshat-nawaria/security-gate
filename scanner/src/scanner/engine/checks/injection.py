"""Feature 7: request values reaching dangerous calls (injection).

  injection.sql / nosql / command / code / path / ssrf / xxe / redirect

One finding per (rule, route, sink line); several request values reaching the same sink are listed together.
Severity (design doc Q2): command and code critical; SQL, NoSQL, path, SSRF and XXE high; redirect medium. Admin-only
routes keep the same severity and say so (Q3). A flow that passed a check we can't fully trust (an allowlist matched
with includes(), a helper we couldn't read) is medium and needs triage. Open redirects are reported only where a link
can trigger them: GET routes and pages, never Server Actions or POST endpoints.
"""

from __future__ import annotations

from collections import defaultdict

from pydantic import JsonValue

from scanner.engine.injection import sinks as S
from scanner.shared.appmodel import AppModel, Flow, Route
from scanner.shared.findings import Confidence, Finding, Severity, fingerprint

CHECK = "routes"
_WHO = {"none": "anyone", "unknown": "possibly anyone", "login": "any signed-in user", "role": "an admin",
        "api_key": "an API-key holder", "deny_all": "nobody"}
_SOURCE = {"path": "URL path", "query": "query string", "body": "request body", "header": "request header",
           "cookie": "cookie", "upload": "uploaded file", "action_arg": "Server Action argument",
           "raw_body": "raw request body"}
_TITLE = {
    "sql": "can run their own SQL", "nosql": "can change the database query", "command": "can run shell commands",
    "code": "can run their own code on the server", "path": "can read or write any file the server can reach",
    "ssrf": "can make the server call any address (including internal ones)",
    "redirect": "can send visitors to any website", "xxe": "can make the XML parser read server files"}


def check_injection(model: AppModel) -> list[Finding]:
    out: list[Finding] = []
    for r in model.routes:
        if r.auth == "deny_all" or not r.reachable or not r.flows:
            continue
        groups: dict[tuple[str, str, int | None], list[Flow]] = defaultdict(list)
        for f in r.flows:
            if f.kind == "redirect" and not _link_can_trigger(r):
                continue
            groups[(f.kind, f.location.path, f.location.line)].append(f)
        # the same request values reaching several sinks of one kind (`db.exec(q)` then `db.prepare(q)`): one finding,
        # the other sink lines listed in also_in
        merged: dict[tuple[str, frozenset[tuple[str, str | None]]], list[list[Flow]]] = defaultdict(list)
        for flows in groups.values():
            merged[(flows[0].kind, frozenset((f.source, f.source_name) for f in flows))].append(flows)
        for same in merged.values():
            main = _finding(r, same[0])
            if len(same) > 1:
                main = main.model_copy(update={"also_in": [fl[0].location for fl in same[1:]][:10],
                                               "occurrences": len(same)})
            out.append(main)
    for f in model.client_flows:
        out.append(_client_finding(f))
    return out


def _link_can_trigger(r: Route) -> bool:
    return r.kind == "page" or (r.kind == "endpoint" and r.methods[0] in ("GET", "ALL", "HEAD"))


def _finding(r: Route, flows: list[Flow]) -> Finding:
    kind = flows[0].kind
    strong = [f for f in flows if f.verdict == "unsafe"]
    main = strong[0] if strong else flows[0]
    triage = not strong
    severity: Severity = S.SEVERITY[kind] if not triage else "medium"   # type: ignore[assignment]
    if kind == "path" and all(f.source == "upload" for f in strong) and strong:
        severity, triage = "medium", True        # an uploaded file's contents choosing a path is rare: look first
    confidence: Confidence = "high" if strong and r.auth in ("none", "login", "role", "api_key") else "medium"
    names = sorted({f"{_SOURCE[f.source]} '{f.source_name}'" if f.source_name and not f.source_name.startswith("@")
                    else _SOURCE[f.source] for f in flows})
    who = _WHO.get(r.auth, "anyone")
    admin = r.auth == "role"
    title = f"{r.methods[0]} {r.path}: {who} {_TITLE[kind]}" + (" (admin-only route)" if admin else "")
    chain = " -> ".join(f"{loc.path}:{loc.line}" for loc in main.path)
    via = f" through {main.via}()" if main.via else ""
    evidence = f"{', '.join(names)} reaches {main.sink}{via} at {main.location.path}:{main.location.line}"
    why = (f"The {', '.join(names)} goes into {main.sink}{via} without a protection that works for "
           f"{_KIND_WORDS[kind]} ({chain})")
    if triage:
        why += f". It passes a check first, but the check can be bypassed or couldn't be read: {main.note}"
    elif main.note:
        why += f". {main.note[0].upper()}{main.note[1:]}"
    if admin:
        why += (". Only admins can reach this route, but anyone who steals or phishes an admin session (or an admin "
                "who pastes a crafted link) gets the same power")
    details: dict[str, JsonValue] = {
        "route_id": r.id, "method": r.methods[0], "path": r.path, "framework": r.framework, "kind": kind,
        "sink": main.sink, "via": main.via, "verdict": main.verdict, "admin_only": admin,
        "sources": [{"source": f.source, "name": f.source_name, "line": f.source_location.line
                     if f.source_location else None} for f in flows],
        "flow_path": [f"{loc.path}:{loc.line}" for loc in main.path],
        "proof_plan": _proof(r, kind, main)}
    return Finding(
        check=CHECK, rule_id=f"injection.{kind}", title=title, severity=severity, confidence=confidence,
        needs_triage=triage, location=main.location, evidence=evidence,
        fingerprint=fingerprint(f"injection.{kind}", r.id, main.sink, main.source_name or main.source),
        cwe=S.CWE[kind], owasp=S.OWASP.get(kind, S.OWASP_DEFAULT), tags=["injection", kind],
        explanation=f"{why}. {_proof(r, kind, main)}", fix=_fix(kind, r.framework), details=details)


def _client_finding(f: Flow) -> Finding:
    name = f.source_name or "a query parameter"
    return Finding(
        check=CHECK, rule_id="injection.redirect",
        title=f"{f.location.path}: browser code sends visitors to the URL in ?{name}=",
        severity="medium", confidence="high", needs_triage=False, location=f.location,
        evidence=f"query parameter '{name}' ({f.source_location.path if f.source_location else ''}:"
                 f"{f.source_location.line if f.source_location else ''}) -> {f.sink} at "
                 f"{f.location.path}:{f.location.line}",
        fingerprint=fingerprint("injection.redirect", "client", f.location.path, name),
        cwe=S.CWE["redirect"], owasp=S.OWASP["redirect"], tags=["injection", "redirect", "client-side"],
        explanation=(f"The page reads '{name}' from its own address and navigates there. A link such as "
                     f"https://<your-site>/...?{name}=https://evil.example lands the visitor on another site right "
                     "after a trusted page (phishing). Proof plan: open the page with "
                     f"?{name}=https://example.org and finish the flow; vulnerable if the browser leaves the site."),
        fix=("Only follow relative paths: `const to = v && v.startsWith('/') && !v.startsWith('//') && "
             "!v.startsWith('/\\\\') ? v : '/'`, or compare `new URL(v, location.origin).origin` with "
             "`location.origin` before navigating."),
        details={"kind": "redirect", "client_side": True, "sink": f.sink, "source": f.source, "name": f.source_name,
                 "flow_path": [f"{loc.path}:{loc.line}" for loc in f.path]})


_KIND_WORDS = {"sql": "SQL", "nosql": "database queries", "command": "shell commands", "code": "code execution",
               "path": "file paths", "ssrf": "outbound requests", "redirect": "redirects", "xxe": "XML parsing"}


def _proof(r: Route, kind: str, f: Flow) -> str:
    where = {"query": "in the query string", "body": "in the JSON body", "path": "in the URL path",
             "header": "as the request header", "cookie": "as the cookie", "upload": "in the uploaded file",
             "action_arg": "as the action's argument", "raw_body": "as the request body"}.get(f.source, "")
    name = f"'{f.source_name}' " if f.source_name and not f.source_name.startswith("@") else ""
    payload = {
        "sql": "' OR '1'='1' -- (and a UNION SELECT); vulnerable if extra rows or a SQL error come back",
        "nosql": '{"$ne": null} (or a $where expression such as \'1==1\'); vulnerable if other records match',
        "command": "`; id` or `$(id)`; vulnerable if the command output or a delay appears",
        "code": "an expression such as 7*7 or process.version; vulnerable if it is evaluated",
        "path": "../../../../etc/passwd (or ..\\..\\windows\\win.ini); vulnerable if the file comes back",
        "ssrf": "http://169.254.169.254/latest/meta-data/ or http://127.0.0.1:<port>/; vulnerable if the server "
                "fetches it",
        "redirect": "https://example.org; vulnerable if the response is a redirect to it",
        "xxe": "an XML document with <!ENTITY x SYSTEM \"file:///etc/passwd\">; vulnerable if the file's text "
               "comes back"}[kind]
    return f"Proof plan (not run): send {r.methods[0]} {r.path} with {name}{where}: {payload}."


def _fix(kind: str, framework: str) -> str:
    py = framework == "fastapi"
    return {
        "sql": ("Pass values separately instead of pasting them into the SQL text: "
                + ("`session.execute(text('... WHERE name LIKE :q'), {'q': f'%{q}%'})` or SQLModel "
                   "`select(Item).where(Item.title.contains(q))`." if py else
                   "Prisma `$queryRaw` as a tagged template (`prisma.$queryRaw`... ${q}``), Sequelize "
                   "`replacements: { q }`, better-sqlite3 `db.prepare('... = ?').all(q)`.")),
        "nosql": ("Make sure the value is a plain string before it reaches the query (`String(id)` or "
                  "`typeof id !== 'string' -> 400`), or wrap it in `{ $eq: id }`; never build $where strings from "
                  "input (use normal query operators)."),
        "command": ("Don't go through a shell: pass an argument list (`execFile('convert', [name])`, "
                    "`subprocess.run(['convert', name])`) and check the value against an allowlist."),
        "code": ("Never evaluate request data. Parse the value instead (`Number(x)`, `JSON.parse`, "
                 "`ast.literal_eval`), or use a lookup table of allowed operations."),
        "path": ("Keep the name inside one folder: take only the base name (`path.basename(name)` / "
                 "`os.path.basename`), or resolve the full path and refuse it unless it starts with the folder plus "
                 "a separator. Better: look the file up by an id in a table."),
        "ssrf": ("Don't let the caller choose the host: keep a list of allowed hosts and compare "
                 "`new URL(u).hostname` (`urlparse(u).hostname`) exactly, refuse private / link-local addresses, "
                 "and don't follow redirects."),
        "redirect": ("Only redirect to your own pages: accept a path that starts with '/' but not '//' or '/\\', "
                     "or compare the parsed URL's origin with your own exactly (not with includes())."),
        "xxe": ("Turn entity expansion off (`noent: false`, no XML_PARSE_NOENT / DTDLOAD; lxml "
                "`resolve_entities=False, no_network=True`), or use a parser without DTD support (defusedxml)."),
    }[kind]
