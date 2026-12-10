"""Commands: `scanner inventory <source>` (what's in the code), `scanner map <source>` (routes and their guards) and
`scanner scan <source>` (security checks).

<source> is a GitHub repo (URL or owner/repo), a .zip file, or a folder.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import sys
from collections import Counter
from pathlib import Path

import typer

from scanner.engine.checks.config import PLAIN as CONFIG_PLAIN
from scanner.engine.checks.routes import check_app
from scanner.engine.checks.session import PLAIN as SESSION_PLAIN
from scanner.engine.injection import sinks as INJ
from scanner.engine.policy import EXIT_CODES, FAIL_ON_VALUES
from scanner.engine.policyfile import PolicyError
from scanner.ingest.cache import Cache, default_cache_root
from scanner.ingest.errors import IngestError
from scanner.ingest.pipeline import ingest
from scanner.report.sarif import to_sarif
from scanner.runner.keys import FingerprintKeyError
from scanner.runner.routes_check import build_model
from scanner.runner.scan import ALL_CHECKS, ScanOptions, parse_checks, run_scan
from scanner.shared.appmodel import AppModel, Route
from scanner.shared.findings import Finding, ScanReport
from scanner.shared.models import Snapshot

app = typer.Typer(add_completion=False, no_args_is_help=True, help="Security scanner (name TBD): developer tools.")


@app.callback()
def _root() -> None:
    """Keeps commands named (`inventory`, `scan`)."""
    # Windows consoles and pipes often use cp1252: one unusual character in a file name or evidence line would
    # crash the whole report. Replace what can't be encoded instead.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="replace")


def print_json(text: str) -> None:
    """JSON is always UTF-8, whatever the console's code page (a cp1252 pipe would corrupt non-ASCII paths)."""
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is None:
        typer.echo(text)
        return
    sys.stdout.flush()
    buffer.write(text.encode("utf-8") + b"\n")
    buffer.flush()


def _size(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.1f} MB"


def _counts(c: Counter[str]) -> str:
    return " | ".join(f"{k} {v}" for k, v in c.most_common())


def render(snap: Snapshot) -> str:
    s, st = snap.source, snap.stats
    lines: list[str] = []
    if s.kind == "github":
        how = "default branch" if s.requested_ref is None else f"from {s.requested_ref!r}"
        ref = f"  ({how}{', ' + s.resolved_ref if s.resolved_ref else ''})"
        lines.append(f"Source     {s.owner}/{s.repo} @ {s.commit_sha}{ref}")
    else:
        lines.append(f"Source     {s.kind}: {s.display}")
    if st.cache_hit:
        lines.append("Download   none (cache hit)")
    elif s.kind != "local":
        lines.append(f"Download   {_size(st.bytes_downloaded)} in {st.seconds:.1f} s")
    lines.append(f"Kept       {st.files_kept} files ({_size(st.bytes_kept)})    Skipped  {st.files_skipped} entries")
    if snap.skipped.by_reason:
        top = Counter(snap.skipped.by_reason)
        lines.append(f"  skipped: {_counts(top)}")
    lines.append(f"Roles      {_counts(Counter(f.role for f in snap.files))}")
    langs = Counter(f.language for f in snap.files if f.language != "other")
    lines.append(f"Languages  {_counts(langs)}")
    lines.append(f"Projects   {', '.join(snap.project_roots) or '(none found)'}")
    lines.append(f"Hints      {', '.join(snap.framework_hints) or '(none)'}")
    if snap.package_managers:
        lines.append(f"Packages   {', '.join(snap.package_managers)}")
    secrets = [f.path for f in snap.files if f.role == "secret_file"]
    if secrets:
        lines.append(f"Secret files  {', '.join(secrets[:8])}{' ...' if len(secrets) > 8 else ''}")
    if snap.links:
        escaping = sum(1 for lk in snap.links if lk.link_escapes_repo)
        outside = f", {escaping} point outside the repo" if escaping else ""
        lines.append(f"Links      {len(snap.links)} recorded (not created){outside}")
    if snap.renamed:
        lines.append(f"Renamed    {len(snap.renamed)} (unsafe or colliding names on disk)")
    if s.kind == "local":
        lines.append("Cache      not used for local folders")
    else:
        lines.append(f"Cache      {'HIT (0 bytes downloaded)' if st.cache_hit else 'saved'}")
    lines.append(f"Folder     {snap.root}")
    return "\n".join(lines)


@app.command()
def inventory(
    source: str = typer.Argument(..., help="GitHub repo (URL or owner/repo), a .zip file, or a folder"),
    ref: str | None = typer.Option(None, "--ref", help="Branch, tag, or full 40-character commit"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Don't read or write the cache"),
    as_json: bool = typer.Option(False, "--json", help="Print the whole Snapshot as JSON"),
    cache_dir: Path | None = typer.Option(None, "--cache-dir", help="Override the cache folder"),
) -> None:
    """Fetch code safely and print what's in it."""
    token = os.environ.get("GITHUB_TOKEN") or None
    try:
        snap = ingest(source, ref, use_cache=not no_cache, cache=Cache(cache_dir), token=token)
    except IngestError as e:
        typer.secho(f"Error: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from e
    if as_json:
        print_json(snap.model_dump_json(indent=2))
    else:
        typer.echo(render(snap))
    if no_cache and snap.source.kind != "local":
        shutil.rmtree(snap.root, ignore_errors=True)  # temp download; nothing else uses it


# ---------------------------------------------------------------- scan

SEV_COLOURS = {"critical": typer.colors.BRIGHT_RED, "high": typer.colors.RED, "medium": typer.colors.YELLOW,
               "low": typer.colors.CYAN, "info": typer.colors.WHITE}


_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")


def one_line(s: str) -> str:
    """Text from scanned files on one terminal line: `\r` (Windows line endings), tabs, newlines and escape
    characters would move the cursor and overwrite the table."""
    return re.sub(r" {2,}", " ", _CONTROL.sub(" ", s)).strip() if _CONTROL.search(s) else s


def _cut(s: str, n: int) -> str:
    s = one_line(s)
    return s if len(s) <= n else s[: n - 3] + "..."


def _where(f: Finding) -> str:
    loc = f.location.path + (f":{f.location.line}" if f.location.line else "")
    return loc + (f" (+{f.occurrences - 1} more)" if f.occurrences > 1 else "")


def render_report(rep: ScanReport, verbose: bool = False) -> list[tuple[str, str | None]]:
    """Lines of text, each with an optional colour (None = plain). Kept separate from printing for tests."""
    out: list[tuple[str, str | None]] = []
    src = rep.source
    name = f"{src.owner}/{src.repo} @ {(src.commit_sha or '')[:7]}" if src.kind == "github" else src.display
    timings = "  |  ".join(f"{c.name} {c.seconds:.1f} s" for c in rep.checks)
    out.append((f"Source   {name}  |  {rep.files_scanned} files  |  {timings}", None))
    for c in rep.checks:
        stats = ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in c.stats.items())
        status = "" if c.status == "ok" else f"[{c.status.upper()}] "
        out.append((f"  {c.name:<9}{status}{c.message or stats}", typer.colors.YELLOW if c.status != "ok" else None))
        for w in c.warnings:
            out.append((f"           ! {w}", typer.colors.YELLOW))
    pol = rep.policy or {}
    if pol.get("path"):
        bits = [f"fail-on {pol.get('fail_on')} (from {pol.get('fail_on_source')})"]
        if pol.get("fail_on_cvss") is not None:
            bits.append(f"also CVSS >= {pol.get('fail_on_cvss')}")
        for key, word in (("disabled", "turned off"), ("ignored", "path-ignored"), ("overridden", "re-rated"),
                          ("accepted", "accepted"), ("expired", "acceptance expired")):
            n = pol.get(key)
            if isinstance(n, int) and n:
                bits.append(f"{n} {word}")
        out.append((f"Policy   {pol['path']}: " + " | ".join(bits), None))
    else:
        out.append((f"Policy   none (no .security-gate.yml); fail-on {rep.fail_on} "
                    f"(from {pol.get('fail_on_source', 'default')})", None))
    out.append(("", None))
    # By default hide what nobody should act on first: public-by-design keys (info) and low findings in
    # test/docs/vendored code. They stay in the JSON report and appear with --verbose.
    suppressed = [f for f in rep.findings if f.policy.startswith(("ignored by policy", "rule turned off"))]
    shown = [f for f in rep.findings if f not in suppressed or verbose]
    shown = [f for f in shown
             if verbose or not (f.severity == "info" or (f.severity == "low" and f.needs_triage))]
    hidden = len(rep.findings) - len(shown)
    hidden_note = f"{hidden} info / low-in-test-code / policy-suppressed finding(s) hidden (--verbose shows them)"
    if not shown:
        out.append(("No findings." + (f" ({hidden_note})" if hidden else ""), typer.colors.GREEN))
    else:
        out.append((f"{'':2}{'SEV':<9}{'CHECK':<9}{'FINDING':<44}{'CVSS':<6}{'WHERE':<48}EVIDENCE", None))
        for f in shown:
            mark = "! " if f.blocking else "  "
            sev = f.severity.upper() + ("?" if f.needs_triage else "")
            cvss = f"{f.cvss_score:.1f}" if f.cvss_score is not None else "-"
            tag = ""
            if f.policy.startswith(("accepted", "ignored", "rule turned off", "severity set")) or \
                    "acceptance expired" in f.policy:
                tag = f"  [{_cut(f.policy, 60)}]"
            line = (f"{mark}{sev:<9}{f.check:<9}{_cut(f.title, 42):<44}{cvss:<6}{_cut(_where(f), 46):<48}"
                    f"{_cut(f.evidence, 90)}{tag}")
            out.append((line, SEV_COLOURS[f.severity]))
            if verbose:
                out.append((f"{'':19}{f.rule_id} | confidence {f.confidence} | {', '.join(f.tags) or 'no tags'}", None))
                out.append((f"{'':19}cvss: {f.cvss_vector or '-'} | policy: {f.policy}", None))
                out.append((f"{'':19}why: {f.explanation}", None))
                out.append((f"{'':19}fix: {f.fix}", None))
        out.append(("", None))
        legend = "! = blocks the deploy | ? = needs triage (a person should confirm; never blocks)"
        if hidden:
            legend += f" | {hidden_note}"
        out.append((legend, None))
    counts = {s: sum(1 for f in rep.findings if f.severity == s) for s in ("critical", "high", "medium", "low", "info")}
    out.append(("Totals   " + " | ".join(f"{k} {v}" for k, v in counts.items()), None))
    blocking = sum(1 for f in rep.findings if f.blocking)
    code = EXIT_CODES[rep.verdict]
    if rep.verdict == "block":
        out.append((f"Verdict  BLOCK: {blocking} blocking finding(s) (fail-on: {rep.fail_on}). Exit code {code}.",
                    typer.colors.RED))
    elif rep.verdict == "incomplete":
        out.append((f"Verdict  INCOMPLETE: a check could not finish, so this is not a PASS. Exit code {code}.",
                    typer.colors.YELLOW))
    else:
        out.append((f"Verdict  PASS (fail-on: {rep.fail_on}). Exit code {code}.", typer.colors.GREEN))
    return out


@app.command()
def scan(
    source: str = typer.Argument(..., help="GitHub repo (URL or owner/repo), a .zip file, or a folder"),
    ref: str | None = typer.Option(None, "--ref", help="Branch, tag, or full 40-character commit"),
    checks: str = typer.Option(",".join(ALL_CHECKS), "--checks", help="Comma-separated: " + ",".join(ALL_CHECKS)),
    fail_on: str | None = typer.Option(None, "--fail-on", help="Block at this severity or above: "
                                       + "|".join(FAIL_ON_VALUES) + " (wins over the policy file; default high)"),
    policy: Path | None = typer.Option(None, "--policy", help="Policy file (default: .security-gate.yml in the repo)"),
    no_policy: bool = typer.Option(False, "--no-policy", help="Ignore the repo's policy file"),
    offline: bool = typer.Option(False, "--offline", help="deps: parse lockfiles only, no OSV/registry lookups"),
    as_json: bool = typer.Option(False, "--json", help="Print the full report as JSON"),
    as_sarif: bool = typer.Option(False, "--sarif", help="Print the report as SARIF 2.1.0 (GitHub code scanning)"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show explanations, fixes and info findings"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Don't read or write the snapshot cache"),
    cache_dir: Path | None = typer.Option(None, "--cache-dir", help="Override the cache folder"),
) -> None:
    """Run security checks. Exit code: 0 = PASS, 1 = BLOCK (blocking findings), 2 = error or incomplete scan."""
    try:
        options = ScanOptions(checks=parse_checks(checks), fail_on=fail_on.lower() if fail_on else None,
                              offline=offline, cache_root=cache_dir or default_cache_root(), policy_path=policy,
                              use_policy=not no_policy)
        if options.fail_on is not None and options.fail_on not in FAIL_ON_VALUES:
            raise ValueError(f"--fail-on must be one of: {', '.join(FAIL_ON_VALUES)}")
    except ValueError as e:
        typer.secho(f"Error: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from e
    token = os.environ.get("GITHUB_TOKEN") or None
    try:
        snap = ingest(source, ref, use_cache=not no_cache, cache=Cache(cache_dir), token=token)
    except IngestError as e:
        typer.secho(f"Error: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from e
    try:
        report = run_scan(snap, options)
    except (FingerprintKeyError, PolicyError) as e:
        typer.secho(f"Error: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from e
    finally:
        if no_cache and snap.source.kind != "local":
            shutil.rmtree(snap.root, ignore_errors=True)
    if as_sarif:
        print_json(json.dumps(to_sarif(report), indent=2))
    elif as_json:
        print_json(report.model_dump_json(indent=2))
    else:
        for text, colour in render_report(report, verbose):
            typer.secho(one_line(text), fg=colour)
    raise typer.Exit(EXIT_CODES[report.verdict])



# ---------------------------------------------------------------- map

def _count(n: int, noun: str) -> str:
    """`1 page`, `2 pages`."""
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


# The admin rule fires on API routes and pages alike, so "route", not "page".
FLAG_TEXT = {"routes.no_auth": "NO LOGIN CHECK", "routes.admin_without_role": "admin route, no role check",
             "routes.unverified_token": "token NOT verified", "routes.webhook_unverified": "no signature check",
             "routes.middleware_bypass": "middleware can be SKIPPED (old Next.js)",
             "access.idor": "OTHER USERS' records reachable by id", "access.idor_list": "lists every user's rows",
             "access.owner_from_request": "client sets its own role/owner",
             **{f"injection.{k}": v for k, v in INJ.PLAIN.items()}}
# Feature 6: whose records can this route reach by an id from the request? Worst first.
ACCESS_ORDER = ["ANY USER", "?", "RLS", "admin-all", "public", "own-only"]
ACCESS_OF = {"checked": "own-only", "scoped": "own-only", "self": "own-only", "role_gated": "admin-all",
             "public_table": "public", "relies_on_rls": "RLS", "unknown": "?", "unchecked": "?"}
FW_TITLE = {"fastapi": "FastAPI", "express": "Express", "nextjs": "Next.js"}
FACT_TEXT = {"middleware_not_counted": "middleware not counted", "middleware_coverage_unknown": "coverage unknown",
             "supabase_service_role": "service-role client"}


def _access_cell(r: Route, idor: set[str]) -> str:
    """`ANY USER` when an access rule flagged the route; otherwise the weakest verdict of the lookups keyed by a
    value from the request (`-` when the route looks nothing up by such a value)."""
    if r.id in idor:
        return "ANY USER"
    if r.auth == "none":
        return "-"                       # open routes: the AUTH column already says everything
    cells = {ACCESS_OF[a.verdict] for a in r.data_access
             if a.key_source in ("path", "query", "body", "action_arg") and a.op != "create" and a.verdict != "self"}
    if r.auth == "role" and cells:
        return "admin-all"               # the whole route is admin-only: whatever it loads, only admins reach it
    return next((c for c in ACCESS_ORDER if c in cells), "-")


def _input_cell(kinds: list[tuple[str, bool]]) -> str:
    """Feature 7: the worst injection kind found on the route; `?` = only behind a bypassable check."""
    for k in INJ.ORDER:
        hits = [t for kk, t in kinds if kk == k]
        if hits:
            return INJ.SHORT[k] + ("?" if all(hits) else "")
    return "-"


def _auth_cell(r: Route) -> str:
    if r.auth == "none":
        if not r.public_reason and "verifies_signature" in r.handler_facts:
            return "signed"
        return "public" if r.public_reason else "OPEN"
    return {"unknown": "unclear", "deny_all": "deny-all", "api_key": "api-key"}.get(r.auth, r.auth)


def _why_cell(r: Route) -> str:
    names = list(dict.fromkeys(g.name for g in r.guards if g.kind != "unknown" or r.auth == "unknown"))
    facts = [FACT_TEXT[f] for f in r.handler_facts if f in FACT_TEXT
             and (f != "middleware_not_counted" or r.auth in ("none", "unknown")) and not r.public_reason]
    if r.auth == "none":
        reason = r.public_reason or ("signature verified (webhook)" if "verifies_signature" in r.handler_facts else "-")
        return "; ".join([reason, *facts])
    return "; ".join([", ".join(names) or "-", *facts])


def render_map(model: AppModel, title: str) -> list[tuple[str, str | None]]:
    out: list[tuple[str, str | None]] = []
    flags: dict[str, list[str]] = {}
    idor: set[str] = set()
    inputs: dict[str, list[tuple[str, bool]]] = {}
    client: list[Finding] = []
    auth_findings: list[Finding] = []
    config_findings: list[Finding] = []
    for f in check_app(model):
        if f.rule_id == "access.idor" and isinstance(f.details.get("route_id"), str):
            idor.add(str(f.details["route_id"]))
        if f.rule_id.startswith("injection."):
            rid = f.details.get("route_id")
            if isinstance(rid, str):
                inputs.setdefault(rid, []).append((f.rule_id.split(".", 1)[1], f.needs_triage))
            elif f.details.get("client_side"):
                client.append(f)
                continue
        if f.rule_id.startswith("auth."):
            auth_findings.append(f)
            continue
        if f.rule_id.startswith("config."):
            config_findings.append(f)
            continue
        for rid in [f.details.get("route_id")]:
            if isinstance(rid, str):
                flags.setdefault(rid, []).append(FLAG_TEXT.get(f.rule_id, f.rule_id))
        if f.rule_id == "routes.middleware_bypass":
            listed = f.details.get("routes")
            wanted = set(listed) if isinstance(listed, list) else set()
            for r in model.routes:
                if r.middleware_only and r.kind != "action" and f"{r.methods[0]} {r.path}" in wanted:
                    flags.setdefault(r.id, []).append(FLAG_TEXT[f.rule_id])
        if f.rule_id == "routes.unverified_token":
            for r in model.routes:
                if any(g.verifies_token is False for g in r.guards):
                    flags.setdefault(r.id, []).append(FLAG_TEXT[f.rule_id])
    secs = model.stats.get("milliseconds", 0) / 1000
    out.append((f"Source   {title}  |  {len(model.routes)} routes  |  {secs:.2f} s", None))
    if not model.routes:
        out.append(("No FastAPI, Express or Next.js routes found (other frameworks come in later features).",
                    typer.colors.YELLOW))
    apps: dict[tuple[str, str], list[Route]] = {}
    for r in model.routes:
        apps.setdefault((r.project_root, r.framework), []).append(r)
    for (root, fw), routes in apps.items():
        c = Counter(_auth_cell(r) for r in routes)
        where = "" if root == "." else f" in {root}/"
        out.append(("", None))
        version = model.framework_versions.get(root) if fw == "nextjs" else None
        kinds = Counter(r.kind for r in routes)
        kind_note = (" (" + ", ".join(_count(v, k) for k, v in kinds.most_common()) + ")") if fw == "nextjs" else ""
        out.append((f"{FW_TITLE.get(fw, fw)} app{where}{f' (next {version})' if version else ''} | "
                    f"{_count(len(routes), 'route')}{kind_note} | "
                    + " | ".join(f"{k} {v}" for k, v in c.most_common()), None))
        out.append((f"  {'KIND':<9}{'METHOD':<8}{'PATH':<44}{'AUTH':<10}{'ACCESS':<10}{'INPUT':<7}"
                    f"{'WHY / GUARDS':<40}HANDLER", None))
        for r in routes:
            flag = flags.get(r.id)
            note = ("  !! " + "; ".join(dict.fromkeys(flag))) if flag else ""
            extra = (" [only if a condition holds]" if r.conditional else "") + \
                ("" if r.reachable else " [never mounted]")
            handler = f"{_cut(r.handler_name or '(inline)', 34)}  {r.handler.path}:{r.handler.line}"
            line = (f"  {r.kind:<9}{r.methods[0]:<8}{_cut(r.path, 42):<44}{_auth_cell(r):<10}"
                    f"{_access_cell(r, idor):<10}{_input_cell(inputs.get(r.id, [])):<7}"
                    f"{_cut(_why_cell(r), 38):<40}{handler}")
            colour = typer.colors.RED if flag else (typer.colors.BRIGHT_BLACK if r.public_reason else None)
            out.append((line + extra + note, colour))
    if client:
        out.append(("", None))
        out.append((f"Browser code ({_count(len(client), 'client-side redirect')}):", typer.colors.YELLOW))
        for f in client:
            out.append((f"  {f.location.path}:{f.location.line}  !! {f.title.split(': ', 1)[-1]}",
                        typer.colors.YELLOW))
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for heading, group, plain in (("Login & session", auth_findings, SESSION_PLAIN),
                                  ("Configuration", config_findings, CONFIG_PLAIN)):
        if not group:
            continue
        out.append(("", None))
        out.append((f"{heading} ({len(group)}):", typer.colors.YELLOW))
        for f in sorted(group, key=lambda x: (sev_order[x.severity], x.location.path)):
            where = f"{f.location.path}:{f.location.line}" if f.location.line else f.location.path
            more = f" (+{len(f.also_in)} more)" if f.also_in else ""
            text = plain.get(f.rule_id.split(".", 1)[1], f.rule_id)
            out.append((f"  {f.severity.upper():<9}{_cut(where, 52):<54}!! {text}{more}",
                        typer.colors.RED if f.severity in ("critical", "high") else typer.colors.YELLOW))
    gaps = model.unresolved + model.parse_issues
    if gaps:
        out.append(("", None))
        out.append((f"Couldn't follow ({len(gaps)}):", typer.colors.YELLOW))
        for g in gaps[:15]:
            out.append((f"  {g.path}{':' + str(g.line) if g.line else ''}  {g.reason}", typer.colors.YELLOW))
    out.append(("", None))
    out.append(("AUTH: login = must be logged in | role = admin/role check | public = open on purpose (reason shown) | "
                "OPEN = open, no reason found | unclear = named like a check, no proof | "
                "signed = webhook that verifies its signature", None))
    out.append(("ACCESS (records picked by an id from the request): own-only = tied to the caller | admin-all = "
                "admins only | public = the schema says nobody owns them | RLS = Supabase row rules decide | "
                "? = couldn't tell whose they are | ANY USER = another user's records are reachable | - = none",
                None))
    out.append(("INPUT (a request value reaches a dangerous call, worst shown): CMD = shell | CODE = eval | SQL | "
                "NOSQL | XXE = XML entities | PATH = file path | SSRF = outbound request | REDIR = redirect | "
                "? after it = passes a check that can be bypassed (needs triage) | - = none found", None))
    if any(r.framework == "nextjs" for r in model.routes):
        out.append(("KIND: endpoint = API route | action = Server Action (a public POST endpoint; middleware never "
                    "counts for it) | page = server-rendered page (only admin-looking pages are checked)", None))
    return out


@app.command(name="map")
def map_routes(
    source: str = typer.Argument(..., help="GitHub repo (URL or owner/repo), a .zip file, or a folder"),
    ref: str | None = typer.Option(None, "--ref", help="Branch, tag, or full 40-character commit"),
    as_json: bool = typer.Option(False, "--json", help="Print the App Model (routes, guards, evidence) as JSON"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Don't read or write the snapshot cache"),
    cache_dir: Path | None = typer.Option(None, "--cache-dir", help="Override the cache folder"),
) -> None:
    """List every route with the login/role checks that protect it (FastAPI, Express and Next.js)."""
    token = os.environ.get("GITHUB_TOKEN") or None
    try:
        snap = ingest(source, ref, use_cache=not no_cache, cache=Cache(cache_dir), token=token)
    except IngestError as e:
        typer.secho(f"Error: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(2) from e
    try:
        model = build_model(snap)
    finally:
        if no_cache and snap.source.kind != "local":
            shutil.rmtree(snap.root, ignore_errors=True)
    if as_json:
        print_json(model.model_dump_json(indent=2))
        return
    s = snap.source
    title = f"{s.owner}/{s.repo} @ {(s.commit_sha or '')[:7]}" if s.kind == "github" else s.display
    for text, colour in render_map(model, title):
        typer.secho(one_line(text), fg=colour)


if __name__ == "__main__":
    app()
