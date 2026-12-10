"""Pure rules: what we keep, what we skip, and how each kept file is labelled."""

import pytest

from scanner.engine.inventory.classify import is_minified, language_of, role_of
from scanner.engine.inventory.gitattributes import AttrRules
from scanner.engine.inventory.rules import decide_by_path, looks_binary
from scanner.shared.models import Limits

L = Limits()
MB = 1024 * 1024


# ---------------------------------------------------------------- keep / skip

@pytest.mark.parametrize(
    ("path", "size", "keep", "reason"),
    [
        ("src/app.py", 100, True, None),
        ("node_modules/lodash/index.js", 10, False, "node_modules"),
        ("web/node_modules/x/.env", 10, False, "node_modules"),       # someone else's package
        ("backend/.venv/lib/site.py", 10, False, ".venv"),
        ("frontend/dist/assets/index.js", 10, False, "dist"),
        ("frontend/.next/server/page.js", 10, False, ".next"),
        ("pkg/__pycache__/a.cpython-313.pyc", 10, False, "__pycache__"),
        ("vendor/bundle/ruby/gem.rb", 10, False, "vendor/bundle"),
        ("vendor/lib.js", 10, True, None),                            # plain vendor/ is kept, labelled vendored
        ("public/logo.PNG", 10, False, "media"),
        ("fonts/Inter.woff2", 10, False, "media"),
        ("docs/spec.pdf", 10, False, "media"),
        ("release/app.zip", 10, False, "archive_or_binary"),
        ("lib/native.so", 10, False, "archive_or_binary"),
        ("data/app.sqlite", 10, False, "archive_or_binary"),
        ("src/huge.js", 3 * MB, False, "too_large"),
        ("package-lock.json", 15 * MB, True, None),                   # lockfiles up to 20 MB
        ("package-lock.json", 25 * MB, False, "too_large"),
        ("static/app.js.map", 4 * MB, True, None),                    # source maps up to 5 MB
        ("static/app.js.map", 6 * MB, False, "too_large"),
        (".env", 10, True, None),
        ("frontend/.env.production", 10, True, None),
        ("requirements-dev.txt", 10, True, None),
        ("certs/server.p12", 10, True, None),                         # key store: never skipped as binary
        ("certs/root.der", 10, True, None),
        ("supabase/migrations/001_init.sql", 10, True, None),
        (".github/workflows/deploy.yml", 10, True, None),
    ],
)
def test_decide_by_path(path: str, size: int, keep: bool, reason: str | None) -> None:
    d = decide_by_path(path, size, L)
    assert d.keep is keep
    assert d.reason == reason


def test_binary_sniff() -> None:
    assert looks_binary(b"abc\x00def")
    assert not looks_binary(b"const a = 1;\n")
    assert not looks_binary(b"x" * 9000 + b"\x00")  # only the first 8 KB count (git's rule)


# ---------------------------------------------------------------- roles

@pytest.mark.parametrize(
    ("path", "role"),
    [
        ("src/config.py", "source"),
        ("app/main.py", "source"),
        ("backend/routes/orders.ts", "source"),
        ("src/App.jsx", "source"),
        ("server.js", "source"),
        ("tests/fixtures/keys.py", "fixture"),
        ("test/e2e/fixtures/users/admin.json", "fixture"),
        ("src/__mocks__/api.ts", "fixture"),
        ("tests/test_orders.py", "test"),
        ("test_api.py", "test"),
        ("src/orders_test.go", "test"),
        ("src/App.test.jsx", "test"),
        ("src/app.spec.ts", "test"),
        ("conftest.py", "test"),
        (".env", "secret_file"),
        ("frontend/.env.production", "secret_file"),
        ("prod.env", "secret_file"),
        (".env.example", "config"),
        (".env.local.sample", "config"),
        ("artifacts/cert/server.key", "secret_file"),
        ("deploy/id_rsa", "secret_file"),
        ("certs/keystore.jks", "secret_file"),
        ("serviceAccountKey.json", "secret_file"),
        ("certs/issuer.pem", "config"),             # usually a public cert; content check is the secrets feature's job
        ("release.tar.gz.asc", "config"),           # a signature, not a secret
        ("api/user.proto", "source"),
        ("src/pages/index.astro", "source"),
        ("CODEOWNERS", "config"),
        ("package-lock.json", "lockfile"),
        ("frontend/yarn.lock", "lockfile"),
        ("requirements.txt", "lockfile"),
        ("poetry.lock", "lockfile"),
        ("package.json", "manifest"),
        ("backend/pyproject.toml", "manifest"),
        (".github/workflows/ci.yml", "ci"),
        (".gitlab-ci.yml", "ci"),
        (".travis.yml", "ci"),
        ("static/app.min.js", "vendored"),
        ("vendor/jquery.js", "vendored"),
        ("third_party/lib/x.py", "vendored"),
        ("static/app.js.map", "generated"),
        ("proto/user_pb2.py", "generated"),
        ("types/global.d.ts", "generated"),
        ("src/__generated__/graphql.ts", "generated"),
        ("README.md", "docs"),
        ("LICENSE", "docs"),
        ("docs/setup.txt", "docs"),
        ("CHANGELOG", "docs"),
        ("firebase.json", "config"),
        ("firestore.rules", "config"),
        ("supabase/migrations/001_init.sql", "config"),
        ("db/migrations/002.sql", "config"),
        ("Dockerfile", "config"),
        ("docker-compose.yml", "config"),
        (".npmrc", "config"),
        ("vite.config.js", "config"),
        ("next.config.mjs", "config"),
        (".eslintrc", "config"),
        ("tsconfig.json", "config"),
        ("Makefile", "config"),
        ("schema.prisma", "config"),
        ("src/queries.sql", "source"),
        ("templates/index.html", "source"),
        ("notes.weird", "other"),
    ],
)
def test_role_of(path: str, role: str) -> None:
    assert role_of(path) == role


@pytest.mark.parametrize(
    ("path", "lang"),
    [
        ("a.py", "python"), ("a.tsx", "tsx"), ("a.jsx", "jsx"), ("a.mjs", "javascript"), ("a.ts", "typescript"),
        ("Dockerfile", "dockerfile"), ("api.Dockerfile", "dockerfile"), ("Dockerfile.prod", "dockerfile"),
        (".env.local", "env"), ("x.yml", "yaml"), ("Makefile", "makefile"), ("q.sql", "sql"), ("x.unknown", "other"),
    ],
)
def test_language_of(path: str, lang: str) -> None:
    assert language_of(path) == lang


def test_minified_by_line_length() -> None:
    assert is_minified("static/app.min.js", 10, 0)
    assert is_minified("static/bundle.js", 100_000, 3)        # ~33 KB per line
    assert not is_minified("src/app.js", 100_000, 3000)       # ~33 chars per line
    assert not is_minified("data/big.json", 100_000, 0)       # only JS/CSS can be "minified"


# ---------------------------------------------------------------- .gitattributes

def test_gitattributes_marks_and_overrides() -> None:
    attrs = AttrRules.parse(
        """
        # comment
        *.generated.ts linguist-generated
        api/client/** linguist-generated=true
        third/ linguist-vendored
        static/*.js linguist-vendored
        static/own.js -linguist-vendored
        """
    )
    assert role_of("src/x.generated.ts", attrs=attrs) == "generated"
    assert role_of("api/client/deep/models.py", attrs=attrs) == "generated"
    assert role_of("third/lib/a.py", attrs=attrs) == "vendored"
    assert role_of("static/lib.js", attrs=attrs) == "vendored"
    assert role_of("static/own.js", attrs=attrs) == "source"       # a later line un-sets it
    assert role_of("static/sub/x.js", attrs=attrs) == "source"     # '*' doesn't cross folders
    assert role_of("other/api/client/x.py", attrs=attrs) == "source"  # pattern with '/' is anchored
