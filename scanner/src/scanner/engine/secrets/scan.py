"""Find secrets in one file's text and turn them into masked Findings.

The raw value of a secret exists only inside `scan_file` (a local `_Hit`). Everything that leaves this module is
a `Finding`, whose evidence is masked and whose identity is a keyed hash.
"""

from __future__ import annotations

import bisect
import hashlib
import hmac
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from pydantic import JsonValue

from scanner.engine.inventory.classify import in_app_code
from scanner.engine.secrets import context, generic
from scanner.engine.secrets.model import MatchContext, SecretRule, Verdict
from scanner.engine.secrets.rules import RULES
from scanner.engine.secrets.validators import is_placeholder
from scanner.shared.findings import (
    Confidence,
    Finding,
    Location,
    Severity,
    fingerprint,
    severity_rank,
    shift_severity,
)
from scanner.shared.models import FileEntry
from scanner.shared.redact import ELLIPSIS, mask, redact_text

CHECK = "secrets"
OWASP_SECRETS = ["A07:2021-Identification and Authentication Failures", "A02:2021-Cryptographic Failures"]
LOW_TRUST_ROLES = frozenset({"test", "fixture", "docs"})
THIRD_PARTY_ROLES = frozenset({"vendored", "generated"})
NO_GENERIC_ROLES = THIRD_PARTY_ROLES | {"lockfile"}
MAX_ALSO_IN = 20
CONTEXT_CHARS = 300

_ENV_USE_KEYWORDS = ("import.meta.env", "process.env")
_KEYWORD_RULES: dict[str, list[SecretRule]] = defaultdict(list)
for _rule in RULES:
    for _kw in _rule.keywords:
        _KEYWORD_RULES[_kw].append(_rule)
_GENERIC_SET = frozenset(generic.KEYWORDS)
_ALL_KEYWORDS = tuple(sorted(set(_KEYWORD_RULES) | _GENERIC_SET | set(_ENV_USE_KEYWORDS)))
# Prefilter: lower-case the file once, then plain substring checks. Measured on NodeGoat this is ~20x faster
# than one big case-insensitive regex alternation (Python's re has no multi-pattern search).
_GENERIC_RE = re.compile("|".join(re.escape(k) for k in sorted(_GENERIC_SET, key=len, reverse=True)), re.I)

_ENV_LINE = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.\-]*)[ \t]*=[ \t]*(.*?)[ \t]*$", re.M)
_ENV_USE = re.compile(r"(?:import\.meta\.env|process\.env)(?:\.|\[\s*[\"'])([A-Z][A-Z0-9_]{2,80})")
_TOKEN_CHAR = re.compile(r"[A-Za-z0-9_\-]")
_URL_PW = re.compile(r"^([a-z0-9+.\-]+://[^:@/]*:)([^@/]*)(@.*)$", re.I)
_KEYSTORE_EXT = (".p12", ".pfx", ".jks", ".keystore")
_KEY_EXT = (".key", ".p8", ".ppk")
_KEY_NAMES = frozenset({"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"})


@dataclass
class _Hit:
    """One detected secret, raw value included. Never leaves this module."""

    rule_id: str
    provider: str
    title: str
    severity: Severity
    confidence: Confidence
    start: int
    end: int
    value: str
    explanation: str
    fix: str
    cwe: tuple[str, ...]
    public: bool = False
    generic: bool = False
    tags: list[str] = field(default_factory=list)
    label: str | None = None
    env_name: str | None = None
    show_prefix: int = 0


@dataclass(frozen=True)
class FileContext:
    entry: FileEntry
    browser: bool          # the file is bundled and shipped to visitors' browsers


# ---------------------------------------------------------------- masking


def display(hit: _Hit) -> str:
    """What a report may show for this secret."""
    v = hit.value
    if v.startswith("-----BEGIN"):
        return f"{hit.label or v.split('-----')[1]} {ELLIPSIS} ({len(v)} chars)"
    if hit.label:
        return f"{v[:3]}{ELLIPSIS} ({hit.label}, {len(v)} chars)"
    m = _URL_PW.match(v)
    if m:
        return f"{m.group(1)}****{m.group(3)}"
    if hit.generic:
        return mask(v, prefix="")
    if hit.show_prefix:
        return mask(v, prefix=v[: hit.show_prefix])
    return mask(v)


def secret_hash(key: bytes, value: str) -> str:
    """Keyed, so a short secret can't be brute-forced back out of a shared report."""
    return hmac.new(key, value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:16]



# ---------------------------------------------------------------- detection


def _keywords(text: str, lower: str) -> tuple[set[str], list[tuple[int, int]]]:
    """Which keywords occur, and where the generic rule's keywords are (offsets into `text`)."""
    found = {k for k in _ALL_KEYWORDS if k in lower}
    generic_found = found & _GENERIC_SET
    spans: list[tuple[int, int]] = []
    if not generic_found:
        return found, spans
    if len(lower) != len(text):  # rare Unicode case where lower() changes length: offsets would drift
        return found, [(m.start(), m.end()) for m in _GENERIC_RE.finditer(text)]
    for kw in generic_found:
        i = lower.find(kw)
        while i != -1:
            spans.append((i, i + len(kw)))
            i = lower.find(kw, i + 1)
    spans.sort()
    return found, spans


def _apply(rule: SecretRule, verdict: Verdict, value: str, start: int, end: int) -> _Hit:
    return _Hit(
        rule_id=rule.id, provider=rule.provider, title=verdict.title or rule.title,
        severity=verdict.severity or rule.severity, confidence=verdict.confidence or rule.confidence,
        start=start, end=end, value=value,
        explanation=rule.explanation + (" " + verdict.note if verdict.note else ""), fix=rule.fix, cwe=rule.cwe,
        public=rule.public_by_design if verdict.public is None else verdict.public,
        tags=list(verdict.tags), label=verdict.label, show_prefix=rule.show_prefix,
    )


def _provider_hits(text: str, lower_text: str, path: str, found: set[str]) -> list[_Hit]:
    rules: dict[str, SecretRule] = {}
    for kw in found:
        for rule in _KEYWORD_RULES.get(kw, ()):
            rules[rule.id] = rule
    frozen = frozenset(found)
    hits: list[_Hit] = []
    for rule in rules.values():
        if rule.only_files is not None and not rule.only_files(path):
            continue
        for m in rule.pattern.finditer(text):
            value = m.group(rule.group)
            start, end = m.start(rule.group), m.end(rule.group)
            if start > 0 and _TOKEN_CHAR.match(text, start - 1):
                continue  # inside a longer token (e.g. "re_" inside "store_"): not this provider's key
            ctx = MatchContext(value, lower_text[max(0, start - CONTEXT_CHARS): end + CONTEXT_CHARS], frozen, path)
            verdict = rule.validate(ctx) if rule.validate else Verdict()
            if verdict.keep:
                hits.append(_apply(rule, verdict, value, start, end))
    return hits


def _generic_hits(text: str, entry: FileEntry, spans: list[tuple[int, int]]) -> list[_Hit]:
    in_env_file = entry.role == "secret_file"  # a real .env (an .env.example is config: medium)
    hits = []
    for g in generic.find(text, spans, entry.language):
        sev: Severity = "high" if in_env_file else "medium"
        conf: Confidence = "medium" if (g.strong or in_env_file) else "low"
        hits.append(_Hit(
            rule_id="secrets.generic.password" if g.password_like else "secrets.generic.secret",
            provider="(generic)", title="Hard-coded password" if g.password_like else "Hard-coded secret",
            severity=sev, confidence=conf, start=g.start, end=g.end, value=g.value, generic=True,
            explanation=f"`{g.name}` is assigned a literal value that looks like a real credential.",
            fix="Move the value to an environment variable or secret manager, and rotate it if it was ever real.",
            cwe=("CWE-798", "CWE-259") if g.password_like else ("CWE-798",),
        ))
    return hits


def _env_lines(text: str) -> list[tuple[str, str, int, int]]:
    """(name, value, value_start, value_end) for each NAME=value line of a .env file."""
    out = []
    for m in _ENV_LINE.finditer(text):
        raw = m.group(2)
        vs = m.start(2)
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
            raw, vs = raw[1:-1], vs + 1
        out.append((m.group(1), raw, vs, vs + len(raw)))
    return out


def _env_findings(text: str, hits: list[_Hit]) -> list[_Hit]:
    """B8 for env files: client-prefixed variables (copied into the browser bundle by the build tool).

    Returns the new hit list: provider hits on such lines are tagged; a generic hit there is replaced by the
    more precise "server secret in a browser-exposed variable".
    """
    extra: list[_Hit] = []
    replaced: set[int] = set()
    for name, value, vs, ve in _env_lines(text):
        if not context.is_client_env_name(name):
            continue
        on_line = [h for h in hits if vs <= h.start < max(ve, vs + 1)]
        for h in on_line:
            if not h.public:
                h.tags.append("client-env-var")
                h.env_name = name
        why = context.sensitive_client_env(name)
        if why is None or any(not h.public and not h.generic for h in on_line):
            continue
        replaced.update(id(h) for h in on_line if h.generic)
        real = bool(value) and not is_placeholder(value) and not value.startswith("$")
        sev: Severity = ("critical" if why == "service_role" else "high") if real else "medium"
        extra.append(_Hit(
            rule_id="secrets.browser.client_env_secret", provider="(build tool)",
            title=_client_title(why), severity=sev, confidence="high" if real else "medium",
            start=vs, end=max(ve, vs), value=value if real else "", env_name=name, tags=["client-env-var"],
            explanation=f"`{name}` has a prefix that makes the build tool copy its value into the JavaScript every "
                        "visitor downloads, but its name says it is a server secret."
                        + ("" if real else " The value here is a placeholder, so the app is set up to leak the real "
                                           "one when it is deployed."),
            fix="Rename the variable without the public prefix and use it only in server code (an API route or "
                "backend). If a real value was ever deployed, rotate it.",
            cwe=("CWE-200", "CWE-798"),
        ))
    return [h for h in hits if id(h) not in replaced] + extra


def _client_title(why: str) -> str:
    titles = {"service_role": "Database service-role key in a browser-exposed variable",
              "ai": "AI provider key in a browser-exposed variable"}
    return titles.get(why, "Server secret in a browser-exposed variable")


def _env_use_findings(text: str, browser: bool) -> list[_Hit]:
    """B8 in code: reading `VITE_…SECRET` / `NEXT_PUBLIC_…SECRET` means the value is inlined into the bundle."""
    hits: list[_Hit] = []
    seen: set[str] = set()
    for m in _ENV_USE.finditer(text):
        name = m.group(1)
        why = context.sensitive_client_env(name)
        if why is None or name in seen:
            continue
        seen.add(name)
        hits.append(_Hit(
            rule_id="secrets.browser.client_env_use", provider="(build tool)", title=_client_title(why),
            severity="critical" if why == "service_role" else "high", confidence="high" if browser else "medium",
            start=m.start(1), end=m.end(1), value="", env_name=name, tags=["client-env-var"],
            explanation=f"This code reads `{name}`. Build tools replace public-prefixed variables with their literal "
                        "values, so the secret ends up in the JavaScript sent to every visitor.",
            fix="Call the provider from server code (an API route or backend) and keep the key there, without a "
                "public prefix. Rotate the key if it was deployed.",
            cwe=("CWE-200", "CWE-522"),
        ))
    return hits


def _resolve_overlaps(hits: list[_Hit]) -> list[_Hit]:
    """Provider rules beat the generic rule; among equals the longer match wins."""
    ordered = sorted(hits, key=lambda h: (h.generic, -(h.end - h.start), h.start))
    kept: list[_Hit] = []
    for h in ordered:
        if h.end > h.start and any(h.start < k.end and k.start < h.end for k in kept if k.end > k.start):
            continue
        kept.append(h)
    # An AWS key ID next to its secret is one credential: report the pair once (as the secret).
    if any(h.rule_id == "secrets.aws.secret_access_key" for h in kept):
        kept = [h for h in kept if h.rule_id != "secrets.aws.access_key_id"]
    return sorted(kept, key=lambda h: h.start)


# ---------------------------------------------------------------- severity in context


def _contextualize(hit: _Hit, fc: FileContext) -> tuple[Severity, bool]:
    """Returns (severity, needs_triage) adjusted for where the secret sits."""
    sev = hit.severity
    if hit.public:
        hit.tags.append("public-by-design")
        return sev, False
    role = fc.entry.role
    triage = False
    outside_app = role not in THIRD_PARTY_ROLES and role != "secret_file" and (
        not in_app_code(fc.entry.path) or is_sample_file(fc.entry.path))
    if role in LOW_TRUST_ROLES or outside_app:
        sev = shift_severity(sev, -2, floor="low")
        triage = True
        hit.tags.append("in-test-or-docs")
    elif (role in THIRD_PARTY_ROLES or fc.entry.minified) and not (fc.browser and fc.entry.path.endswith(".map")):
        # (a published source map is the app's own code, so it keeps full severity)
        sev = shift_severity(sev, -1, floor="low")
        triage = True
        hit.tags.append("third-party-or-generated")
    browser = fc.browser or "client-env-var" in hit.tags
    if browser and role not in LOW_TRUST_ROLES and hit.rule_id not in ("secrets.browser.client_env_secret",
                                                                        "secrets.browser.client_env_use"):
        sev = shift_severity(sev, +1)
        hit.tags.append("browser-exposed")
    elif browser:
        hit.tags.append("browser-exposed")
    return sev, triage


# ---------------------------------------------------------------- evidence


class _Lines:
    def __init__(self, text: str) -> None:
        self.text = text
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def locate(self, offset: int) -> tuple[int, int]:
        i = bisect.bisect_right(self.starts, offset) - 1
        return i + 1, offset - self.starts[i] + 1

    def bounds(self, offset: int) -> tuple[int, int]:
        i = bisect.bisect_right(self.starts, offset) - 1
        end = self.starts[i + 1] - 1 if i + 1 < len(self.starts) else len(self.text)
        return self.starts[i], end


def _evidence(hit: _Hit, lines: _Lines, all_hits: list[_Hit]) -> str:
    if "\n" in hit.value or "\\n" in hit.value[:80]:
        return display(hit)
    ls, le = lines.bounds(hit.start)
    on_line = sorted((h for h in all_hits if ls <= h.start < le and h.value), key=lambda h: h.start, reverse=True)
    line = lines.text[ls:le]
    target_col = hit.start - ls
    for h in on_line:  # mask every secret on the line, not just this one
        s, e = h.start - ls, min(h.end, le) - ls
        shown = display(h)
        line = line[:s] + shown + line[e:]
        if h.start < hit.start:
            target_col += len(shown) - (e - s)
    # The same value can appear again on the line under a name no rule flagged (e.g. `repeatPassword: '...'`).
    for h in on_line:
        if len(h.value) >= 4 and h.value in line:
            shown = display(h)
            before = line[:target_col].count(h.value)
            line = line.replace(h.value, shown)
            target_col += before * (len(shown) - len(h.value))
    lo = max(0, target_col - 60)
    hi = target_col + 60 + (len(display(hit)) if hit.value else len(hit.env_name or ""))
    window = line[lo:hi]
    # Cut at spaces, so the snippet never starts or ends in the middle of a mask.
    if lo > 0 and " " in window[: target_col - lo]:
        window = window[window.index(" ") + 1:]
    if hi < len(line) and " " in window[-40:]:
        window = window[: window.rindex(" ")]
    snippet = ("..." if lo > 0 else "") + window.strip() + ("..." if hi < len(line) else "")
    return redact_text(snippet)


# ---------------------------------------------------------------- public API


def scan_file(fc: FileContext, text: str, key: bytes) -> list[Finding]:
    entry = fc.entry
    lower_text = text.lower()
    found, generic_spans = _keywords(text, lower_text)
    if not found:
        return []
    hits = _provider_hits(text, lower_text, entry.path, found)
    in_i18n = any(d in generic.I18N_DIRS for d in entry.path.lower().split("/")[:-1])
    if entry.role not in NO_GENERIC_ROLES and not entry.minified and generic_spans and not in_i18n:
        hits += _generic_hits(text, entry, generic_spans)
    hits = _resolve_overlaps(hits)
    if entry.language == "env":
        hits = _env_findings(text, hits)
    if entry.language in context.JS_LANGS and found & set(_ENV_USE_KEYWORDS):
        hits += _env_use_findings(text, fc.browser)
    if not hits:
        return []
    lines = _Lines(text)
    findings = []
    for h in hits:
        sev, triage = _contextualize(h, fc)
        line, col = lines.locate(h.start)
        shash = secret_hash(key, h.value) if h.value else ""
        details: dict[str, JsonValue] = {"provider": h.provider}
        if shash:
            details["secret_hash"] = shash
        if h.env_name:
            details["variable"] = h.env_name
        findings.append(Finding(
            check=CHECK, rule_id=h.rule_id, title=h.title, severity=sev, confidence=h.confidence,
            location=Location(path=entry.path, line=line, column=col),
            evidence=_evidence(h, lines, hits),
            fingerprint=fingerprint(h.rule_id, entry.path, shash or h.env_name or str(line)),
            cwe=list(h.cwe), owasp=OWASP_SECRETS, tags=sorted(set(h.tags)), needs_triage=triage,
            explanation=h.explanation, fix=h.fix, details=details,
        ))
    return findings


def is_sample_file(path: str) -> bool:
    """`webhook-sample.json`, `config.example.js`, `mock-data.ts`: values in them are illustrations."""
    stem = path.rsplit("/", 1)[-1].lower()
    if stem.startswith(".env"):
        return False  # .env.example is where AI builders most often paste a REAL key: keep full severity
    return any(w in stem for w in ("sample", "example", "mock", "dummy", "fake", "demo"))


def file_findings(entry: FileEntry, text: str | None, content_findings: list[Finding]) -> list[Finding]:
    """Findings about a file's existence (B9) rather than a value inside it."""
    base = entry.path.rsplit("/", 1)[-1].lower()
    out: list[Finding] = []
    app = in_app_code(entry.path)
    if entry.role == "secret_file" and entry.language == "env":
        names = [n for n, v, _, _ in _env_lines(text or "") if v and not is_placeholder(v) and not v.startswith("$")]
        # Only secret-looking values make it serious; a file of URLs and publishable keys is a bad habit, not a leak.
        flagged_lines = {f.location.line for f in content_findings if "public-by-design" not in f.tags}
        secretish = [n for n in names if context.secretish_env_name(n)] or (
            names if flagged_lines else [])
        relaxed = any(w in base for w in ("test", "ci", "dev", "local", "sample", "docker"))
        sev: Severity = "high" if secretish else ("medium" if names else "low")
        if relaxed and sev == "high":
            sev = "medium"
        if not app:
            sev = shift_severity(sev, -1, floor="low")
        listed = secretish + [n for n in names if n not in secretish]
        shown = ", ".join(listed[:8]) + (" ..." if len(listed) > 8 else "")
        out.append(Finding(
            check=CHECK, rule_id="secrets.file.env_committed", title="Committed .env file", severity=sev,
            confidence="high", location=Location(path=entry.path, line=1),
            evidence=(f"{len(names)} variable(s) with values ({len(secretish)} secret-looking): {shown}" if names
                      else "only empty or placeholder values"),
            fingerprint=fingerprint("secrets.file.env_committed", entry.path), cwe=["CWE-538", "CWE-798"],
            owasp=OWASP_SECRETS, needs_triage=not app,
            explanation=".env files hold the real configuration of an environment, usually including credentials. "
                        "Committed, they are readable by everyone with access to the repository, forever.",
            fix="Remove it from the repository (`git rm --cached`), add `.env*` (except `.env.example`) to "
                ".gitignore, commit an `.env.example` with placeholders, and rotate every real value it held.",
            details={"variables": list[JsonValue](names[:50])},  # names only, never values
        ))
    elif entry.role == "secret_file":
        has_key_content = any(f.rule_id in ("secrets.private_key", "secrets.gcp.service_account")
                              for f in content_findings)
        title: str
        ksev: Severity
        conf: Confidence
        if base.endswith(_KEYSTORE_EXT):
            title, ksev, conf = "Committed key store", "medium", "high"
        elif (base.endswith(_KEY_EXT) or base in _KEY_NAMES) and not has_key_content and (text or "").strip():
            title, ksev, conf = "Committed private-key file", "high", "medium"
        elif base == ".htpasswd":
            title, ksev, conf = "Committed password-hash file", "medium", "high"
        else:
            return out
        out.append(Finding(
            check=CHECK, rule_id="secrets.file.key_file", title=title,
            severity=ksev if app else shift_severity(ksev, -1, floor="low"), confidence=conf,
            location=Location(path=entry.path), evidence=f"{base} ({entry.size} bytes)",
            fingerprint=fingerprint("secrets.file.key_file", entry.path), cwe=["CWE-321", "CWE-538"],
            owasp=OWASP_SECRETS, needs_triage=not app,
            explanation="Key material committed to the repository can be used by anyone who can read it.",
            fix="Remove the file from the repository, replace the key/certificate, and load keys at deploy time.",
        ))
    if base.endswith(".map") and any(d in context.STATIC_DIRS for d in entry.path.lower().split("/")[:-1]):
        has_src = text is not None and '"sourcesContent"' in text
        out.append(Finding(
            check=CHECK, rule_id="secrets.browser.source_map", title="Source map published with the app",
            severity="low", confidence="high", location=Location(path=entry.path),
            evidence="includes original source code (sourcesContent)" if has_src else "maps to original source files",
            fingerprint=fingerprint("secrets.browser.source_map", entry.path), cwe=["CWE-540"],
            owasp=["A05:2021-Security Misconfiguration"], tags=["browser-exposed"],
            explanation="Anyone can download this file and read the original, un-minified source code, including "
                        "comments and any values that were in it.",
            fix="Don't deploy source maps publicly (e.g. Vite `build.sourcemap: false` or 'hidden'), or upload "
                "them only to your error tracker.",
        ))
    return out


def group(findings: Iterable[Finding]) -> list[Finding]:
    """The same secret in many places is ONE finding with a list of locations."""
    by_key: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    singles: list[Finding] = []
    for f in findings:
        sh = f.details.get("secret_hash")
        if isinstance(sh, str) and sh:
            by_key[(f.rule_id, sh)].append(f)
        else:
            singles.append(f)
    merged: list[Finding] = []
    for items in by_key.values():
        items.sort(key=lambda f: (-severity_rank(f.severity), f.needs_triage, f.location.path))
        primary = items[0]
        if len(items) > 1:
            primary = primary.model_copy(update={
                "also_in": [f.location for f in items[1:MAX_ALSO_IN + 1]],
                "occurrences": len(items),
                "tags": sorted({*primary.tags, "repeated"}),
            })
        merged.append(primary)
    return merged + singles


def browser_roots(package_jsons: Mapping[str, str]) -> dict[str, context.FrontKind | None]:
    return context.frontend_roots(package_jsons)
