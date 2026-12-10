"""Path safety and project hints (pure)."""

import pytest

from scanner.engine.inventory.hints import framework_hints, package_managers, project_roots
from scanner.engine.inventory.paths import CollisionMap, UnsafePath, link_escapes, normalize_member, storage_name
from scanner.shared.models import FileEntry


@pytest.mark.parametrize(
    ("name", "strip", "expected"),
    [
        ("owner-repo-abc/src/app.py", True, "src/app.py"),
        ("owner-repo-abc/", True, ""),
        ("src\\win\\path.py", False, "src/win/path.py"),
        ("./a/./b.py", False, "a/b.py"),
        ("a//b.py", False, "a/b.py"),
    ],
)
def test_normalize_ok(name: str, strip: bool, expected: str) -> None:
    assert normalize_member(name, strip_top=strip) == expected


@pytest.mark.parametrize(
    "name", ["../../evil.txt", "top/../../evil", "/etc/passwd", "C:/Windows/x", "c:evil", "a/\x00b", "..\\x"]
)
def test_normalize_refuses(name: str) -> None:
    with pytest.raises(UnsafePath):
        normalize_member(name, strip_top=True)


@pytest.mark.parametrize(
    ("path", "stored"),
    [
        ("src/app.py", "src/app.py"),
        ("CON.txt", "_CON.txt"),
        ("lib/nul", "lib/_nul"),
        ("aux/x.py", "_aux/x.py"),
        ("com1.js", "_com1.js"),
        ("what?.md", "what_.md"),
        ("trailing.", "trailing_"),
        ("console.log", "console.log"),  # only exact reserved names
    ],
)
def test_storage_name(path: str, stored: str) -> None:
    assert storage_name(path) == stored


def test_collision_map_case_insensitive() -> None:
    m = CollisionMap()
    assert m.claim("src/Config.py") == "src/Config.py"
    assert m.claim("src/config.py") == "src/config~2.py"
    assert m.claim("SRC/other.py") == "src/other.py"        # folder reuses the first spelling
    assert m.claim("README") == "README"
    assert m.claim("readme/x.md") == "readme~dir/x.md"      # folder can't share a file's name


@pytest.mark.parametrize(
    ("link", "target", "escapes"),
    [
        ("a/link", "../b.txt", False),
        ("a/link", "../../etc/passwd", True),
        ("link", "/etc/passwd", True),
        ("link", "C:/Windows", True),
        ("a/b/link", "./c", False),
    ],
)
def test_link_escapes(link: str, target: str, escapes: bool) -> None:
    assert link_escapes(link, target) is escapes


def _f(path: str, role: str) -> FileEntry:
    return FileEntry(path=path, size=1, sha256="x", language="json", role=role)  # type: ignore[arg-type]


def test_project_roots_and_package_managers() -> None:
    files = [
        _f("package.json", "manifest"),
        _f("frontend/package.json", "manifest"),
        _f("frontend/pnpm-lock.yaml", "lockfile"),
        _f("backend/requirements.txt", "lockfile"),
        _f("tests/fixtures/package.json", "manifest"),  # test/fixture manifests are not projects
        _f("vendor/braces/package.json", "manifest"),   # nor are vendored packages
    ]
    assert project_roots(files) == [".", "backend", "frontend"]
    assert package_managers(files) == ["pip", "pnpm"]


def test_framework_hints() -> None:
    hints = framework_hints(
        {
            "frontend/package.json": '{"dependencies": {"react": "^19", "@supabase/supabase-js": "2"},'
            ' "devDependencies": {"vite": "6"}}',
            "backend/requirements.txt": "FastAPI==0.115\n# comment\n-r base.txt\nsqlalchemy>=2\n",
            "svc/pyproject.toml": '[project]\ndependencies = ["flask>=3", "psycopg[binary]"]\n',
            "broken/package.json": "{not json",
            "vendor/og/package.json": '{"dependencies": {"next": "15"}}',  # vendored: no "nextjs" hint
        }
    )
    assert hints == ["fastapi", "flask", "postgres", "react", "sqlalchemy", "supabase", "vite"]
