"""Generic rule, edge cases, roles, browser exposure (B8), committed files (B9), grouping."""

from __future__ import annotations

import time

import pytest
from secrets_helpers import GITHUB, OPENAI, PASSWORD, STRIPE, entry, ids, scan

from scanner.engine.secrets import context
from scanner.engine.secrets.model import fake
from scanner.engine.secrets.scan import file_findings, group

# ---------------------------------------------------------------- generic rule


@pytest.mark.parametrize(("text", "path", "language"), [
    (f'DB_PASSWORD = "{PASSWORD}"', "app/settings.py", "python"),
    (f"const apiKey = '{fake('', 32)}';", "src/api.js", "javascript"),
    (f"client_secret: {fake('', 30)}", "config/app.yaml", "yaml"),
    (f"SESSION_SECRET={fake('', 40)}", "config/prod.env", "env"),
    (f'{{"api_key": "{fake("", 32)}"}}', "config/keys.json", "json"),
    (f'auth_token := "{fake("", 32)}"', "main.go", "go"),
    (f'password="{PASSWORD}"', "conn.py", "python"),
])
def test_generic_rule_finds_hard_coded_secrets(text: str, path: str, language: str) -> None:
    found = scan(text, path, role="config" if language in ("yaml", "json", "env") else "source", language=language)
    assert any(i.startswith("secrets.generic.") for i in ids(found)), text


@pytest.mark.parametrize("text", [
    'password = "changeme"',
    'password = "your_password_here"',
    'API_KEY = "<your-api-key>"',
    'api_key = "${API_KEY}"',
    'secret = "{{ .Values.secret }}"',
    "token = process.env.TOKEN",
    'token = os.environ["TOKEN"]',
    'SECRET_KEY = os.getenv("SECRET_KEY", "")',
    'password: string;',
    "def login(password: str) -> None:",
    'if password == "Sup3rSecret!":',
    'if (token !== "abc123def456ghi") {',
    '"password": "Password"',
    '"password_placeholder": "Enter your password"',
    'password_reset_url = "https://example.com/reset/abc123XYZ"',
    'token_type = "Bearer"',
    'secret_name = "prod/db/credentials"',
    'api_key = "11111111-2222-3333-4444-555555555555"',
    'access_token = "AKIAIOSFODNN7EXAMPLE"',
    '"integrity": "sha512-' + fake("", 60) + '"',
    'secret = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="',
    'password = "DB_PASSWORD"',
    'token = "1.2.3"',
    "password = getPassword()",
    'PASSWORD_MIN_LENGTH = "12345678"',
    'secret_key_file = "server.key"',
    '"secret": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",',              # a CVSS vector (our own cvss/vectors.py)
    'credentials_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"',
])
def test_generic_rule_ignores_placeholders_and_non_secrets(text: str) -> None:
    assert not [i for i in ids(scan(text)) if i.startswith("secrets.generic.")], text


def test_unquoted_values_only_count_in_config_formats() -> None:
    assert not scan(f"api_key = {fake('', 30)}", "src/a.py")  # in code it's an identifier, not a literal
    assert scan(f"api_key = {fake('', 30)}", "settings.ini", role="config", language="ini")


def test_provider_rule_beats_generic_on_the_same_value() -> None:
    found = scan(f"STRIPE_SECRET_KEY = '{STRIPE}'")
    assert ids(found) == ["secrets.stripe.secret_key"]


# ---------------------------------------------------------------- edge cases


def test_crlf_and_line_numbers() -> None:
    text = "a = 1\r\nb = 2\r\nkey = '" + GITHUB + "'\r\n"
    (f,) = scan(text)
    assert f.location.line == 3 and f.location.column == 8
    assert "\r" not in f.evidence


def test_multiple_secrets_on_one_line_are_each_masked_in_every_evidence() -> None:
    line = f"a = '{STRIPE}'; b = '{GITHUB}'; c = '{OPENAI}'"
    found = scan(line)
    assert sorted(ids(found)) == ["secrets.github.token", "secrets.openai.api_key", "secrets.stripe.secret_key"]
    for f in found:
        for raw in (STRIPE, GITHUB, OPENAI):
            assert raw not in f.evidence and raw[10:-6] not in f.evidence


def test_huge_minified_line_is_fast_and_only_provider_rules_run() -> None:
    noise = "".join(f"var a{i}=function(t,e){{return t+e}};" for i in range(25_000))  # ~1 MB, one line
    text = noise + f'var k="{STRIPE}";' + 'var password="' + PASSWORD + '";' + noise
    started = time.perf_counter()
    found = scan(text, "public/js/app.min.js", role="vendored", language="javascript", minified=True)
    assert time.perf_counter() - started < 3.0
    assert ids(found) == ["secrets.stripe.secret_key"]  # no generic rule in minified code
    assert found[0].needs_triage  # third-party code: lowered and flagged


def test_secret_split_across_string_concatenation_is_a_documented_miss() -> None:
    assert not scan(f"k = 'sk_live_' + '{STRIPE[8:]}'")  # known limit: no data-flow analysis here


def test_latin1_and_replacement_characters_do_not_break_matching() -> None:
    text = "caf� = 1\nkey = '" + GITHUB + "'  # ��\n"
    assert ids(scan(text)) == ["secrets.github.token"]


def test_empty_and_keywordless_files() -> None:
    assert scan("") == []
    assert scan("print('hello world')\n" * 1000) == []


# ---------------------------------------------------------------- roles


@pytest.mark.parametrize(("path", "role", "severity", "triage"), [
    ("src/payments.py", "source", "critical", False),
    ("tests/fixtures/keys.py", "fixture", "medium", True),  # the VulnCart decoy: must NOT be high
    ("tests/test_pay.py", "test", "medium", True),
    ("docs/setup.md", "docs", "medium", True),
    ("vendor/lib/x.py", "vendored", "high", True),
    ("package-lock.json", "lockfile", "critical", False),
])
def test_role_aware_severity(path: str, role: str, severity: str, triage: bool) -> None:
    (f,) = scan(f"k = '{STRIPE}'", path, role=role)  # type: ignore[arg-type]
    assert (f.severity, f.needs_triage) == (severity, triage)


def test_generic_rule_skips_lockfiles_and_generated_code() -> None:
    assert not scan(f'"password": "{PASSWORD}"', "package-lock.json", role="lockfile", language="json")
    assert not scan(f'password = "{PASSWORD}"', "gen/api_pb2.py", role="generated")


# ---------------------------------------------------------------- browser exposure (B8)

VITE_PKG = '{"dependencies": {"react": "19", "vite": "6"}}'
NEXT_PKG = '{"dependencies": {"next": "15", "react": "19"}}'
MIXED_PKG = '{"dependencies": {"express": "4", "react": "19"}}'
API_PKG = '{"dependencies": {"express": "4"}}'


def roots() -> dict[str, context.FrontKind | None]:
    return context.frontend_roots({"web": VITE_PKG, "next": NEXT_PKG, ".": MIXED_PKG, "web/server": API_PKG})


@pytest.mark.parametrize(("path", "head", "expected"), [
    ("web/src/App.tsx", "", True),
    ("web/vite.config.ts", "", False),
    ("web/server/index.ts", "", False),             # nested non-front-end package wins
    ("web/scripts/seed.ts", "", False),
    ("next/app/page.tsx", "", False),                 # server component by default
    ("next/app/page.tsx", "'use client';\n", True),
    ("next/app/api/chat/route.ts", "'use client'", False),
    ("next/pages/index.tsx", "", True),
    ("next/pages/api/pay.ts", "", False),
    ("next/lib/db.server.ts", "", False),
    ("next/components/Pay.tsx", "", True),
    ("next/actions.ts", "'use server'\n", False),
    ("client/src/main.jsx", "", True),               # mixed root: client-ish folder
    ("routes/api.js", "", False),                    # mixed root: server code
    ("app/assets/js/app.js", "", False),
    ("legacy/public/js/app.js", "", True),           # static folder: served as-is
    ("web/src/App.py", "", False),                   # not a JS-family file
])
def test_reaches_browser(path: str, head: str, expected: bool) -> None:
    language = "python" if path.endswith(".py") else "typescript"
    assert context.reaches_browser(path, language, roots(), head) is expected


def test_secret_in_front_end_code_is_escalated() -> None:
    (f,) = scan(f"const k = '{fake('sk_test_', 24)}'", "web/src/pay.ts", language="typescript", browser=True)
    assert f.severity == "medium" and "browser-exposed" in f.tags  # low (test key) + 1


def test_client_env_definitions() -> None:
    text = (f"VITE_STRIPE_SECRET={STRIPE}\n"
            "VITE_SUPABASE_SERVICE_ROLE_KEY=your-service-role-key\n"
            f"VITE_OPENAI_API_KEY={fake('', 40)}\n"
            "VITE_SUPABASE_ANON_KEY=whatever\n"
            "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk\n"
            f"SERVER_ONLY_SECRET={fake('', 40)}\n")
    found = scan(text, "web/.env.example", role="config", language="env")
    by_var = {f.details.get("variable"): f for f in found if f.details.get("variable")}
    assert by_var["VITE_STRIPE_SECRET"].rule_id == "secrets.stripe.secret_key"
    assert "browser-exposed" in by_var["VITE_STRIPE_SECRET"].tags
    assert by_var["VITE_SUPABASE_SERVICE_ROLE_KEY"].severity == "medium"  # placeholder: designed to leak
    assert by_var["VITE_OPENAI_API_KEY"].severity == "high"
    assert by_var["VITE_OPENAI_API_KEY"].title.startswith("AI provider key")
    assert "VITE_SUPABASE_ANON_KEY" not in by_var and "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY" not in by_var
    server = [f for f in found if "SERVER_ONLY_SECRET" in f.evidence]
    assert server and "browser-exposed" not in server[0].tags


def test_client_env_usage_in_code() -> None:
    code = ("const a = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;\n"
            "const b = process.env.NEXT_PUBLIC_OPENAI_API_KEY;\n"
            "const c = process.env['REACT_APP_DB_PASSWORD'];\n"
            "const d = import.meta.env.VITE_SUPABASE_URL;\n"
            "const e = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;\n")
    found = scan(code, "web/src/db.ts", language="typescript", browser=True)
    assert [f.details["variable"] for f in found] == [
        "VITE_SUPABASE_SERVICE_ROLE_KEY", "NEXT_PUBLIC_OPENAI_API_KEY", "REACT_APP_DB_PASSWORD"]
    assert found[0].severity == "critical"


@pytest.mark.parametrize(("name", "why"), [
    ("VITE_SUPABASE_SERVICE_ROLE_KEY", "service_role"), ("NEXT_PUBLIC_ANTHROPIC_API_KEY", "ai"),
    ("REACT_APP_JWT_SECRET", "secret"), ("VITE_RECAPTCHA_SITE_KEY", None), ("STRIPE_SECRET_KEY", None),
    ("PUBLIC_SUPABASE_ANON_KEY", None), ("VITE_API_URL", None), ("EXPO_PUBLIC_GEMINI_API_KEY", None),
])
def test_sensitive_client_env_names(name: str, why: str | None) -> None:
    assert context.sensitive_client_env(name) == why


# ---------------------------------------------------------------- committed files (B9)


def test_committed_env_file() -> None:
    e = entry("backend/.env.production", role="secret_file", language="env")
    (f,) = file_findings(e, f"DATABASE_URL=postgres://a:{fake('', 16)}@x.com/db\nDEBUG=\nAPI_KEY=xxx\n", [])
    assert f.rule_id == "secrets.file.env_committed" and f.severity == "high"
    assert f.details["variables"] == ["DATABASE_URL"]
    assert fake("", 16) not in f.model_dump_json()


def test_committed_env_with_only_placeholders_is_low_and_dev_env_is_medium() -> None:
    (low,) = file_findings(entry(".env", role="secret_file", language="env"), "A=\nB=changeme\n", [])
    assert low.severity == "low"
    (dev,) = file_findings(entry(".env.development", role="secret_file", language="env"), "A=b3kj4h5k3j4h\n", [])
    assert dev.severity == "medium"


def test_env_example_is_not_a_committed_env() -> None:
    assert not file_findings(entry(".env.example", role="config", language="env"), "A=1\n", [])


def test_key_files() -> None:
    (store,) = file_findings(entry("android/release.jks", role="secret_file", language="other"), None, [])
    assert store.severity == "medium"
    (key,) = file_findings(entry("certs/server.key", role="secret_file", language="other"), "opaque", [])
    assert key.severity == "high"
    pem = scan("-----BEGIN RSA PRIVATE KEY-----\n" + fake("", 64) + "\n" + fake("", 64)
               + "\n-----END RSA PRIVATE KEY-----\n", "certs/server.key", role="secret_file", language="other")
    assert ids(pem) == ["secrets.private_key"]
    assert not file_findings(entry("certs/server.key", role="secret_file", language="other"), "x", pem)


def test_published_source_map() -> None:
    (f,) = file_findings(entry("web/public/assets/app.js.map", role="generated", language="sourcemap"),
                         '{"version":3,"sourcesContent":["x"]}', [])
    assert f.rule_id == "secrets.browser.source_map" and "sourcesContent" in f.evidence
    assert not file_findings(entry("src/app.js.map", role="generated", language="sourcemap"), "{}", [])


# ---------------------------------------------------------------- grouping


def test_same_secret_in_many_files_is_one_finding() -> None:
    all_findings = []
    for i in range(30):
        all_findings += scan(f"k = '{STRIPE}'", f"src/m{i:02d}.py")
    all_findings += scan(f"k = '{STRIPE}'", "tests/t.py", role="test")
    all_findings += scan(f"k = '{GITHUB}'", "src/other.py")
    merged = group(all_findings)
    stripe = [f for f in merged if f.rule_id == "secrets.stripe.secret_key"]
    assert len(stripe) == 1 and stripe[0].occurrences == 31 and len(stripe[0].also_in) == 20
    assert stripe[0].severity == "critical" and not stripe[0].needs_triage
    assert len(merged) == 2


def test_fingerprints_are_stable_and_keyed() -> None:
    from scanner.engine.secrets.scan import FileContext, scan_file
    a = scan(f"k = '{STRIPE}'")[0]
    b = scan(f"\n\n\nk = '{STRIPE}'")[0]  # moved lines: same fingerprint
    assert a.fingerprint == b.fingerprint
    other_key = scan_file(FileContext(entry("src/app.py"), False), f"k = '{STRIPE}'", b"\x02" * 32)[0]
    assert other_key.details["secret_hash"] != a.details["secret_hash"]


@pytest.mark.parametrize(("text", "found"), [
    ('"LABEL_PASSWORD": "Passw0rd1"', False),            # i18n label (not under an i18n folder)
    ('"SHOW_PASSWORD_ADVICE": "Adv1ce!!"', False),
    ('showPassword = "Abc123xyz"', False),
    (f'user_password = "{PASSWORD}"', True),             # "use" is a stop word, "user" is not
    (f'settings_secret = "{fake("", 30)}"', True),
    ('BeeTokenAddress = "0x' + "ab12" * 10 + '"', False),  # a wallet address is public
    ('"password": "Lösenord1"', False),                  # natural language
])
def test_generic_rule_name_and_value_filters(text: str, found: bool) -> None:
    assert any(i.startswith("secrets.generic.") for i in ids(scan(text))) is found, text


def test_generic_rule_skips_translation_folders() -> None:
    assert not scan(f'"db_password": "{PASSWORD}"', "src/assets/i18n/en.json", role="source", language="json")


def test_a_repeated_value_on_the_same_line_is_masked_too() -> None:
    line = f"setModel({{ newPassword: '{PASSWORD}', repeatNewPassword: '{PASSWORD}' }})"
    (f,) = scan(line, "src/app.ts", language="typescript")
    assert PASSWORD not in f.evidence and PASSWORD[:6] not in f.evidence


@pytest.mark.parametrize(("head", "expected"), [
    ("'use client'\nimport x", "use client"),
    ('// comment\n/* block */\n"use server";', "use server"),
    ("/* unclosed", None),
    ("import 'use client'", None),
    ("", None),
])
def test_directive_detection(head: str, expected: str | None) -> None:
    assert context.directive(head) == expected


def test_directive_detection_is_linear_on_hostile_headers() -> None:
    hostile = "/* a */ /* b */ " * 500 + "x"  # made the old regex backtrack exponentially
    started = time.perf_counter()
    assert context.directive(hostile) is None
    assert context.reaches_browser("web/src/a.ts", "typescript", {"web": "client"}, hostile[:2048])
    assert time.perf_counter() - started < 0.5


def test_empty_env_value_does_not_swallow_the_next_line() -> None:
    text = f"JWT_SECRET=\nNEXT_TOKEN_SECRET={fake('', 30)}\n"
    found = [f for f in scan(text, ".env.example", role="config", language="env") if f.rule_id.startswith("secrets.gen")]
    assert len(found) == 1 and found[0].location.line == 2 and found[0].severity == "medium"


def test_sample_files_are_low_trust_but_env_examples_are_not() -> None:
    (f,) = scan(f"k = '{STRIPE}'", "public/.well-known/webhook-sample.json", role="config", language="json")
    assert f.needs_triage and f.severity == "medium"
    (g,) = scan(f"STRIPE_KEY={STRIPE}", ".env.example", role="config", language="env")
    assert not g.needs_triage and g.severity == "critical"


def test_committed_env_with_only_public_values_is_medium() -> None:
    e = entry("pro-test/.env.production", role="secret_file", language="env")
    (f,) = file_findings(e, "VITE_CLERK_PUBLISHABLE_KEY=pk_live_abc\nVITE_API_URL=https://api.example.org\n", [])
    assert f.severity == "medium" and "0 secret-looking" in f.evidence


@pytest.mark.parametrize("text", [
    "defiTokens: 'bootstrap:defi-tokens:v1',",
    "const FREE_MAP_PANEL_ACCESS_KEY = 'wm-free-map-panel-access-v1';",
    "tokenIdentifier: 'user|abcdef123456',",
    'UPSTASH_REDIS_REST_TOKEN: "${REDIS_TOKEN:?required, generate with openssl}"',
])
def test_real_repo_false_positives_stay_fixed(text: str) -> None:
    assert not [i for i in ids(scan(text, "src/x.ts", language="typescript")) if i.startswith("secrets.generic")]
    assert not [i for i in ids(scan(text, "docker-compose.yml", role="config", language="yaml"))
                if i.startswith("secrets.generic")]
