"""Label each kept file with a language and a role.

Roles drive later severity decisions: a key in `tests/fixtures/` is probably fake, a key in
`src/config.py` is serious, and a vendored minified library isn't the user's code at all.
Rules are checked in order; the first match wins.
"""

from __future__ import annotations

from scanner.engine.inventory.gitattributes import AttrRules
from scanner.engine.inventory.rules import CERT_EXT, ext_of, is_env_file, is_key_file, is_lockfile
from scanner.shared.models import Role

LANGUAGE_BY_EXT = {
    ".py": "python", ".pyi": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "jsx", ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx",
    ".vue": "vue", ".svelte": "svelte",
    ".json": "json", ".jsonc": "json", ".json5": "json",
    ".yaml": "yaml", ".yml": "yaml", ".toml": "toml", ".ini": "ini", ".cfg": "ini", ".conf": "ini",
    ".sql": "sql", ".prisma": "prisma", ".graphql": "graphql", ".gql": "graphql",
    ".html": "html", ".htm": "html", ".css": "css", ".scss": "css", ".sass": "css", ".less": "css",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "powershell", ".bat": "batch", ".cmd": "batch",
    ".md": "markdown", ".mdx": "markdown", ".rst": "text", ".txt": "text",
    ".xml": "xml", ".svg": "xml", ".rules": "rules", ".map": "sourcemap",
    ".go": "go", ".rb": "ruby", ".php": "php", ".java": "java", ".kt": "kotlin", ".rs": "rust",
    ".cs": "csharp", ".swift": "swift", ".dart": "dart", ".c": "c", ".h": "c", ".cpp": "cpp",
    ".proto": "protobuf", ".astro": "astro", ".sol": "solidity", ".pug": "html", ".njk": "html",
    ".lock": "lockfile", ".tf": "terraform", ".hcl": "terraform", ".ejs": "html", ".hbs": "html",
}
LANGUAGE_BY_NAME = {
    "dockerfile": "dockerfile", "containerfile": "dockerfile", "makefile": "makefile",
    "procfile": "text", "vagrantfile": "ruby", "codeowners": "text", "gemfile": "ruby", "rakefile": "ruby",
    "jenkinsfile": "groovy",
    "yarn.lock": "lockfile", "pipfile": "toml",
}

MANIFESTS = frozenset(
    {"package.json", "pyproject.toml", "setup.py", "setup.cfg", "pipfile", "composer.json", "gemfile",
     "go.mod", "cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts", "deno.json", "bunfig.toml"}
)
DOC_NAMES = ("readme", "license", "licence", "copying", "changelog", "changes", "contributing",
             "code_of_conduct", "security", "authors", "notice", "history")
CONFIG_EXTS = frozenset({".json", ".jsonc", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".rules",
                         ".properties", ".xml", ".env", ".tf", ".hcl", ".prisma"})
SOURCE_LANGS = frozenset({"python", "javascript", "jsx", "typescript", "tsx", "vue", "svelte", "sql",
                          "html", "css", "shell", "powershell", "batch", "go", "ruby", "php", "java",
                          "kotlin", "rust", "protobuf", "astro", "solidity", "csharp", "swift", "dart", "c",
                          "cpp", "graphql", "groovy"})
TEST_DIRS = frozenset({"test", "tests", "__tests__", "spec", "specs", "e2e", "cypress", "playwright",
                       "integration-tests", "testing"})
FIXTURE_DIRS = frozenset({"fixtures", "fixture", "__fixtures__", "__mocks__", "mocks", "mock", "testdata",
                          "test-data", "test_data", "samples", "sample-data", "seed-data", "__snapshots__"})
VENDOR_DIRS = frozenset({"vendor", "vendors", "third_party", "third-party", "thirdparty", "external",
                         "extern", "lib-vendor"})
GENERATED_DIRS = frozenset({"generated", "__generated__", "gen", "autogen"})
EXAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".tmpl", ".defaults")

MINIFIED_AVG_LINE = 500
NOT_APP_DIRS = VENDOR_DIRS | FIXTURE_DIRS | TEST_DIRS | {"docs", "doc", "documentation"}


_DOC_DIRS = frozenset({"docs", "doc", "documentation"})
_ROUTING_DIRS = frozenset({"app", "pages", "api", "routes"})


def in_app_code(path: str) -> bool:
    """False for files under vendored, test, fixture or docs folders (their manifests aren't our projects).
    A `docs` folder inside a routing folder is a URL segment, not documentation: `app/api/docs/[id]/route.ts`
    is the /api/docs/{id} endpoint (found by Feature 6's fresh-app check, 10 Dec)."""
    dirs = path.lower().split("/")[:-1]
    for i, d in enumerate(dirs):
        if d in _DOC_DIRS and any(x in _ROUTING_DIRS for x in dirs[:i]):
            continue
        if d in NOT_APP_DIRS:
            return False
    return True


def language_of(path: str) -> str:
    base = path.rsplit("/", 1)[-1].lower()
    if base in LANGUAGE_BY_NAME:
        return LANGUAGE_BY_NAME[base]
    if base.startswith("dockerfile") or base.endswith(".dockerfile"):
        return "dockerfile"
    if is_env_file(base):
        return "env"
    return LANGUAGE_BY_EXT.get(ext_of(base), "other")


def is_minified(path: str, size: int, newlines: int) -> bool:
    base = path.rsplit("/", 1)[-1].lower()
    if ".min." in base or base.endswith(("-min.js", ".bundle.js")):
        return True
    if ext_of(base) not in {".js", ".mjs", ".cjs", ".css"} or size < 2048:
        return False
    return size / (newlines + 1) > MINIFIED_AVG_LINE


def is_example_env(base_lower: str) -> bool:
    return is_env_file(base_lower.removesuffix(".txt")) and base_lower.endswith(EXAMPLE_SUFFIXES)


def role_of(path: str, minified: bool = False, attrs: AttrRules | None = None) -> Role:
    lower = path.lower()
    parts = lower.split("/")
    dirs, base = parts[:-1], parts[-1]
    ext = ext_of(base)

    # 1. The repo's own .gitattributes overrides our guesses (same convention GitHub uses).
    if attrs is not None:
        mark = attrs.linguist(path)
        if mark is not None:
            return mark

    # 2. Secret-bearing files first: a .env anywhere (outside example templates) is a secret file.
    if is_env_file(base) or (base.startswith(".env") and not ext):
        return "config" if is_example_env(base) else "secret_file"
    if is_key_file(base):
        return "secret_file"
    if ext in CERT_EXT:
        return "config"
    if is_lockfile(base):
        return "lockfile"
    if base in MANIFESTS:
        return "manifest"

    # 3. CI pipelines.
    if lower.startswith((".github/workflows/", ".gitlab-ci", ".circleci/")) or base in {
        "jenkinsfile", ".travis.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml", "cloudbuild.yaml"
    }:
        return "ci"

    # 4. Code we didn't write. (`.min.js` is enough on its own; content-based minified comes from the caller.)
    minified = minified or is_minified(path, 0, 0)
    if any(d in VENDOR_DIRS for d in dirs) or (minified and ext in {".js", ".mjs", ".cjs", ".css"}):
        return "vendored"
    if (
        ext == ".map"
        or any(d in GENERATED_DIRS for d in dirs)
        or base.endswith(("_pb2.py", "_pb2_grpc.py", ".pb.go", ".g.dart", ".generated.ts", ".gen.ts"))
        or base.endswith((".d.ts",))
    ):
        return "generated"

    # 5. Tests and their data.
    if any(d in FIXTURE_DIRS for d in dirs):
        return "fixture"
    if (
        any(d in TEST_DIRS for d in dirs)
        or base.startswith("test_")
        or base.endswith(("_test.py", "_test.go", "conftest.py"))
        or ".test." in base
        or ".spec." in base
    ):
        return "test"

    # 6. Docs.
    # A doc name only marks a doc when the file isn't code: SECURITY.md / LICENSE are docs, but app/security.py
    # and lib/history.ts are source (found by Feature 8's fresh-app check, 10 Dec: security.py was never read).
    doc_name = base.split(".", 1)[0] in DOC_NAMES and language_of(path) not in SOURCE_LANGS
    if ext in {".md", ".mdx", ".rst", ".adoc"} or doc_name or (
        dirs and dirs[0] in {"docs", "doc", "documentation"} and ext in {".txt", ".md", ".html", ""}
    ):
        return "docs"

    # 7. Config: data formats, dotfiles, container/database/infra files.
    lang = language_of(path)
    if (
        ext in CONFIG_EXTS
        or base.startswith(".")
        or lang in {"dockerfile", "makefile", "terraform", "prisma"}
        or base in {"procfile", "docker-compose.yml", "docker-compose.yaml", "vercel.json", "netlify.toml",
                    "codeowners", "vagrantfile", "wrangler.toml", "fly.toml", "render.yaml", "railway.json"}
        or base.endswith(EXAMPLE_SUFFIXES)
        or (any(d in {"migrations", "supabase"} for d in dirs) and ext == ".sql")
        or ".config." in base
        or base.endswith(("rc", "rc.js", "rc.cjs", "rc.json"))
    ):
        return "config"

    # 8. Everything else that's code is source.
    if lang in SOURCE_LANGS:
        return "source"
    return "other"
