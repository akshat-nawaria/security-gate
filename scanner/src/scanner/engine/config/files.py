"""Feature 9: Dockerfiles, `next.config.*`, `vercel.json` and the file list (what sits in public folders).

Text-level recognisers: these files are small, and none of it is code we follow.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

from scanner.engine.secrets.context import secretish_env_name
from scanner.engine.secrets.validators import is_placeholder
from scanner.shared.appmodel import ConfigIssue
from scanner.shared.findings import Location
from scanner.shared.redact import mask

PUBLIC_DIRS = frozenset({"public", "static", "www", "wwwroot", "dist", "build", "out"})
_TEST_IMAGE = re.compile(r"(?i)(?:^|[./_-])(?:test|tests|playwright|cypress|e2e|dev|devcontainer|ci)(?:$|[./_-])")
_SECRET_FILE = re.compile(r"(?i)(?:^|/)(?:\.env(?!\.(?:example|sample|template|dist|defaults))[\w.]*|[\w.-]*\.pem|"
                          r"[\w.-]*\.key|id_rsa\w*|id_ed25519\w*|[\w.-]*\.p12|[\w.-]*\.pfx|credentials\.json|\.npmrc|"
                          r"\.pypirc|service-account[\w.-]*\.json)$")
_SENSITIVE_PUBLIC = re.compile(r"(?i)(?:^|/)(?:\.env[\w.]*|[\w.-]*\.(?:sql|sqlite|db|bak|old|backup|dump|pem|key|p12|"
                               r"pfx)|id_rsa\w*|\.git/[\w./-]+|\.htpasswd|wp-config\.php\.\w+)$")
_DOT_ROUTE = re.compile(r"""source\s*:\s*['"`](/(?:\.(?:git|env|mcp\.json|aws|ssh|npmrc|docker|vscode|idea|svn|hg|"""
                        r"""DS_Store|htpasswd|kube|config)|[^'"`]*\.(?:sql|bak|env|pem|key)\b)[^'"`]*)['"`]""")


def _loc(path: str, line: int | None) -> Location:
    return Location(path=path, line=line)


# ------------------------------------------------------------------------------------------------ Dockerfiles
def is_dockerfile(path: str) -> bool:
    base = path.rsplit("/", 1)[-1]
    return base == "Dockerfile" or base.startswith("Dockerfile.") or base.endswith(".Dockerfile") or \
        base.lower() == "containerfile"


def is_test_image(path: str) -> bool:
    base = path.rsplit("/", 1)[-1]
    dirs = path.lower().split("/")[:-1]
    return bool(_TEST_IMAGE.search(base.replace("Dockerfile", ""))) or any(
        d in ("test", "tests", "e2e", "cypress", ".devcontainer", "testing") for d in dirs)


def _instructions(text: str) -> list[tuple[int, str, str]]:
    """(line, INSTRUCTION, arguments) with line continuations joined and comments dropped."""
    out: list[tuple[int, str, str]] = []
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not buf and (not line or line.startswith("#")):
            continue
        if not buf:
            start = i
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        m = re.match(r"([A-Za-z]+)\s*(.*)", buf)
        if m:
            out.append((start, m.group(1).upper(), m.group(2).strip()))
        buf = ""
    return out


def dockerfile_issues(path: str, text: str) -> list[ConfigIssue]:
    if is_test_image(path):
        return []
    ins = _instructions(text)
    froms = [(ln, args) for ln, op, args in ins if op == "FROM"]
    if not froms:
        return []
    out: list[ConfigIssue] = []
    stages = {m.group(1).lower() for _, a in froms if (m := re.search(r"\s+AS\s+(\S+)", a, re.I))}
    args = {m.group(1): m.group(2) for ln, op, a in ins if op == "ARG" and (m := re.match(r"(\w+)=(\S+)", a))}
    # `latest` / untagged base images
    for ln, a in froms:
        image = re.sub(r"--\S+\s+", "", a).split()[0]
        if image.lower() in stages or image.lower() == "scratch":
            continue
        resolved = re.sub(r"\$\{?(\w+)\}?", lambda m: args.get(m.group(1), m.group(0)), image)
        if "$" in resolved or "@sha256:" in resolved:
            continue
        name_tag = resolved.rsplit("/", 1)[-1]
        if ":" not in name_tag or name_tag.endswith(":latest"):
            out.append(ConfigIssue(rule="dockerfile", location=_loc(path, ln), level="latest",
                                   detail=f"the base image {image} has no fixed version (latest)",
                                   evidence=f"FROM {a}"[:120]))
    # the final stage runs as root
    last_from = froms[-1][0]
    base = re.sub(r"--\S+\s+", "", froms[-1][1]).split()[0]
    users = [(ln, a) for ln, op, a in ins if op == "USER" and ln > last_from]
    nonroot_base = bool(re.search(r"nonroot|distroless/.*:nonroot|chainguard|-rootless|:rootless", base, re.I))
    if users:
        ln, who = users[-1]
        if who.split(":")[0].strip() in ("root", "0"):
            out.append(ConfigIssue(rule="dockerfile", location=_loc(path, ln), level="root",
                                   detail="the container runs as root (USER root)", evidence=f"USER {who}"))
    elif not nonroot_base:
        out.append(ConfigIssue(rule="dockerfile", location=_loc(path, froms[-1][0]), level="root",
                               detail=f"the container runs as root (no USER in the final stage, FROM {base})",
                               evidence=f"FROM {froms[-1][1]}"[:120]))
    # secrets baked into the image
    for ln, op, a in ins:
        if op in ("COPY", "ADD"):
            parts = [x for x in a.split() if not x.startswith("--")]
            for src in parts[:-1]:
                if _SECRET_FILE.search(src.strip("\"'")):
                    out.append(ConfigIssue(rule="dockerfile", location=_loc(path, ln), level="secret",
                                           detail=f"a secret file ({src}) is copied into the image",
                                           evidence=f"{op} {a}"[:120]))
        elif op in ("ENV", "ARG"):
            for m in re.finditer(r"(\w+)(?:=|\s+)(\"[^\"]*\"|'[^']*'|\S+)", a):
                name, value = m.group(1), m.group(2).strip("\"'")
                url_without_password = re.match(r"^[a-z][\w+.-]*:(?://)?[^@\s]*$", value, re.I)
                if secretish_env_name(name) and value and "$" not in value and not is_placeholder(value) and \
                        not url_without_password and \
                        not re.search(r"(?i)^(?:true|false|none|null|[0-9]+|/[\w/.-]*|https?://[\w.:/-]*)$", value) \
                        and len(value) >= 6:
                    out.append(ConfigIssue(rule="dockerfile", location=_loc(path, ln), level="secret",
                                           detail=f"{op} {name} puts a secret into the image (anyone who can pull "
                                                  "it can read it)", evidence=f"{op} {name}={mask(value)}"))
    return out


# ------------------------------------------------------------------------------------------------ next.config / vercel
def next_config_issues(path: str, text: str) -> tuple[list[ConfigIssue], bool]:
    """(issues, sets security headers)."""
    out: list[ConfigIssue] = []
    code = strip_js_comments(text)
    for m in _DOT_ROUTE.finditer(code):
        line = code.count("\n", 0, m.start()) + 1
        out.append(ConfigIssue(rule="exposed_files", location=_loc(path, line), level="dot_path",
                               detail=f"the app serves {m.group(1)} on purpose (a rewrite / redirect / header rule "
                                      "for a file that should never be public)", evidence=m.group(0)[:120]))
    sm = re.search(r"productionBrowserSourceMaps\s*:\s*true", code)
    if sm:
        out.append(ConfigIssue(rule="debug_mode", location=_loc(path, code.count("\n", 0, sm.start()) + 1),
                               level="source_maps", detail="production source maps are published "
                                                           "(productionBrowserSourceMaps: true)",
                               evidence=sm.group(0)))
    cors = re.search(r"Access-Control-Allow-Origin['\"]\s*,\s*value\s*:\s*['\"]\*['\"]", code)
    if cors and re.search(r"Access-Control-Allow-Credentials['\"]\s*,\s*value\s*:\s*['\"]true['\"]", code):
        out.append(ConfigIssue(rule="cors", location=_loc(path, code.count("\n", 0, cors.start()) + 1),
                               level="credentials", detail="CORS allows any origin together with credentials",
                               evidence=cors.group(0)[:100]))
    return out, sets_headers(code)


def sets_headers(code: str) -> bool:
    return bool(re.search(r"Content-Security-Policy|X-Frame-Options|frame-ancestors", code, re.I))


# ------------------------------------------------------------------------------------------------ the file list
def public_file_issues(paths: Iterable[str]) -> list[ConfigIssue]:
    out: list[ConfigIssue] = []
    maps: list[str] = []
    for p in paths:
        parts = p.split("/")
        low = [x.lower() for x in parts[:-1]]
        if not any(d in PUBLIC_DIRS for d in low) or any(d in ("node_modules", "test", "tests", "fixtures")
                                                         for d in low):
            continue
        if not ({"public", "static", "www", "wwwroot"} & set(low)):
            continue                     # dist / build / out only count when they are a public folder's children
        if p.endswith(".map"):
            maps.append(p)
        elif _SENSITIVE_PUBLIC.search(p):
            out.append(ConfigIssue(rule="exposed_files", location=_loc(p, None), level="public_file",
                                   detail=f"{p.rsplit('/', 1)[-1]} sits in a public folder: anyone can download it",
                                   evidence=p))
    if maps:
        out.append(ConfigIssue(rule="source_maps", location=_loc(maps[0], None), level=str(len(maps)),
                               detail=f"{len(maps)} source map file(s) in a public folder: the original source can "
                                      "be downloaded", evidence=", ".join(maps[:3]),
                               related=[_loc(x, None) for x in maps[1:10]]))
    return out


def strip_js_comments(text: str) -> str:
    """Drop /* */ and // comments, keeping line numbers (newlines stay). Good enough for evidence; strings that
    contain `//` (URLs) are kept because a `//` right after `:` is not treated as a comment."""
    text = re.sub(r"/\*[\s\S]*?\*/", lambda m: "\n" * m.group(0).count("\n"), text)
    return re.sub(r"(?<![:\\\"'`])//[^\n]*", "", text)


def config_file_issues(texts: Mapping[str, str]) -> tuple[list[ConfigIssue], set[str], dict[str, str]]:
    """Issues from Dockerfiles / next.config / vercel.json, the project folders whose config sets headers, and each
    folder's next.config path."""
    out: list[ConfigIssue] = []
    header_roots: set[str] = set()
    next_configs: dict[str, str] = {}
    for path, text in texts.items():
        base = path.rsplit("/", 1)[-1]
        root = path.rsplit("/", 1)[0] if "/" in path else "."
        if is_dockerfile(path):
            out += dockerfile_issues(path, text)
        elif re.match(r"next\.config\.(?:js|mjs|cjs|ts)$", base):
            issues, headers = next_config_issues(path, text)
            out += issues
            next_configs[root] = path
            if headers:
                header_roots.add(root)
        elif base == "vercel.json" and sets_headers(text):
            header_roots.add(root)
    return out, header_roots, next_configs
