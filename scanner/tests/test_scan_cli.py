"""The `scan` command end to end on local folders: exit codes, policy, and that no raw secret ever leaks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from secrets_helpers import AWS_SECRET, GITHUB, OPENAI, PASSWORD, SECRETS, STRIPE
from typer.testing import CliRunner

from scanner.cli.main import app
from scanner.engine.policy import apply_policy, is_blocking
from scanner.runner import keys
from scanner.shared.findings import CheckResult, Finding, Location

runner = CliRunner()


def make_app(root: Path) -> None:
    """A small AI-built-style app with planted secrets and decoys."""
    (root / "web" / "src").mkdir(parents=True)
    (root / "web" / "package.json").write_text('{"dependencies": {"react": "19", "vite": "6"}}')
    (root / "web" / "src" / "pay.ts").write_text(f"export const key = '{STRIPE}';\n")
    (root / "web" / ".env").write_text(f"VITE_OPENAI_API_KEY={OPENAI}\n")
    (root / "api").mkdir()
    (root / "api" / "requirements.txt").write_text("fastapi==0.110.0\n")
    (root / "api" / "config.py").write_text(f'GITHUB_TOKEN = "{GITHUB}"\nDB_PASSWORD = "{PASSWORD}"\n')
    (root / "api" / "aws.py").write_text(f'aws_secret_access_key = "{AWS_SECRET}"\n')
    (root / "tests" / "fixtures").mkdir(parents=True)
    (root / "tests" / "fixtures" / "keys.py").write_text(f"TEST_KEY = '{STRIPE}'\n")  # decoy-ish: same secret


def run(*args: str) -> tuple[int, str]:
    result = runner.invoke(app, list(args))
    return result.exit_code, result.output


def test_json_report_never_contains_a_raw_secret(tmp_path: Path) -> None:
    make_app(tmp_path / "app")
    code, out = run("scan", str(tmp_path / "app"), "--checks", "secrets", "--json", "--cache-dir",
                    str(tmp_path / "cache"))
    assert code == 1, out
    report = json.loads(out)
    assert report["verdict"] == "block"
    for raw in SECRETS:
        assert raw not in out
        assert raw[4:-4] not in out  # not even the middle
    rules = {f["rule_id"] for f in report["findings"]}
    assert {"secrets.stripe.secret_key", "secrets.github.token", "secrets.aws.secret_access_key",
            "secrets.openai.api_key", "secrets.generic.password", "secrets.file.env_committed"} <= rules
    stripe = next(f for f in report["findings"] if f["rule_id"] == "secrets.stripe.secret_key")
    assert stripe["occurrences"] == 2 and "browser-exposed" in stripe["tags"]  # front end wins over the fixture


def test_text_output_never_contains_a_raw_secret_even_verbose(tmp_path: Path) -> None:
    make_app(tmp_path / "app")
    code, out = run("scan", str(tmp_path / "app"), "--checks", "secrets", "-v", "--cache-dir", str(tmp_path / "c"))
    assert code == 1
    assert "BLOCK" in out and "Exit code 1" in out
    for raw in SECRETS:
        assert raw not in out


def test_clean_project_passes(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text("import os\nKEY = os.environ['API_KEY']\n")
    code, out = run("scan", str(tmp_path / "app"), "--checks", "secrets", "--cache-dir", str(tmp_path / "c"))
    assert code == 0 and "PASS" in out


def test_fail_on_never_and_critical(tmp_path: Path) -> None:
    make_app(tmp_path / "app")
    base = ["scan", str(tmp_path / "app"), "--checks", "secrets", "--cache-dir", str(tmp_path / "c")]
    assert run(*base, "--fail-on", "never")[0] == 0
    assert run(*base, "--fail-on", "critical")[0] == 1  # the Stripe key in the browser is critical


def test_bad_options_exit_2(tmp_path: Path) -> None:
    assert run("scan", str(tmp_path), "--checks", "secrets,nope")[0] == 2
    assert run("scan", str(tmp_path), "--fail-on", "sometimes")[0] == 2
    assert run("scan", str(tmp_path / "missing"))[0] == 2


# ---------------------------------------------------------------- policy


def _f(sev: str, triage: bool = False, tags: list[str] | None = None) -> Finding:
    return Finding(check="secrets", rule_id="r", title="t", severity=sev, confidence="high",  # type: ignore[arg-type]
                   location=Location(path="a"), fingerprint="x", needs_triage=triage, tags=tags or [])


def test_policy_blocking_rules() -> None:
    assert is_blocking(_f("high"), "high")
    assert not is_blocking(_f("medium"), "high")
    assert not is_blocking(_f("critical", triage=True), "high")
    assert not is_blocking(_f("critical", tags=["public-by-design"]), "low")
    assert not is_blocking(_f("critical"), "never")


def test_policy_verdicts_fail_closed() -> None:
    ok = CheckResult(name="secrets", status="ok")
    broken = CheckResult(name="deps", status="incomplete")
    assert apply_policy([_f("low")], [ok], "high")[1] == "pass"
    assert apply_policy([_f("low")], [ok, broken], "high")[1] == "incomplete"
    assert apply_policy([_f("high")], [ok, broken], "high")[1] == "block"
    ordered, _ = apply_policy([_f("low"), _f("critical", triage=True), _f("high")], [ok], "high")
    assert [f.severity for f in ordered] == ["high", "critical", "low"]  # blocking first
    with pytest.raises(ValueError):
        apply_policy([], [], "sometimes")


# ---------------------------------------------------------------- fingerprint key


def test_key_is_created_once_and_reused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(keys.ENV_VAR, raising=False)
    k1 = keys.fingerprint_key(tmp_path)
    k2 = keys.fingerprint_key(tmp_path)
    assert k1 == k2 and len(k1) == 32
    (tmp_path / keys.FILE_NAME).write_bytes(b"short")  # corrupt → replaced
    assert len(keys.fingerprint_key(tmp_path)) == 32


def test_key_from_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(keys.ENV_VAR, "ab" * 32)
    assert keys.fingerprint_key(tmp_path) == bytes.fromhex("ab" * 32)
    monkeypatch.setenv(keys.ENV_VAR, "not-hex")
    with pytest.raises(keys.FingerprintKeyError):
        keys.fingerprint_key(tmp_path)
    monkeypatch.setenv(keys.ENV_VAR, "abcd")
    with pytest.raises(keys.FingerprintKeyError):
        keys.fingerprint_key(tmp_path)


def test_parallel_and_serial_scans_agree(tmp_path: Path) -> None:
    from scanner.ingest.pipeline import ingest
    from scanner.runner.secrets_check import run_secrets
    make_app(tmp_path / "app")
    snap = ingest(str(tmp_path / "app"))
    serial, r1 = run_secrets(snap, b"\x03" * 32, parallel=False)
    par, r2 = run_secrets(snap, b"\x03" * 32, parallel=True)
    assert sorted(f.fingerprint for f in serial) == sorted(f.fingerprint for f in par)
    assert r1.stats["files_scanned"] == r2.stats["files_scanned"]


def test_demo_app_end_to_end_offline(tmp_path: Path) -> None:
    import importlib.util
    import re
    spec = importlib.util.spec_from_file_location("make_demo_app", Path(__file__).parents[1] / "scripts" / "make_demo_app.py")
    assert spec and spec.loader
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)
    demo.build(tmp_path / "demo")
    code, out = run("scan", str(tmp_path / "demo"), "--offline", "--json", "--cache-dir", str(tmp_path / "c"))
    assert code == 1
    report = json.loads(out)
    planted = re.findall(r"(sk_live_\w+|sk_test_\w+|sk-proj-[\w-]+|eyJ[\w.-]+|postgres://\S+@)", "".join(
        p.read_text() for p in (tmp_path / "demo").rglob("*") if p.is_file()))
    assert len(planted) >= 4
    for raw in planted:
        assert raw.rstrip("@") not in out
    fixture = [f for f in report["findings"] if f["location"]["path"].startswith("tests/")]
    assert fixture and not any(f["blocking"] for f in fixture)
    rules = {f["rule_id"] for f in report["findings"]}
    assert {"secrets.supabase.jwt", "secrets.openai.api_key", "secrets.browser.client_env_use",
            "deps.suspicious_package"} <= rules  # the reqeusts typo is found even offline


def test_bom_latin1_and_binary_bytes_through_the_runner(tmp_path: Path) -> None:
    from scanner.ingest.pipeline import ingest
    from scanner.runner.secrets_check import run_secrets
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "bom.py").write_bytes(b"\xef\xbb\xbfKEY = '" + STRIPE.encode() + b"'\n")
    (app_dir / "latin1.py").write_bytes(b"# caf\xe9 \xff\xfe\nTOKEN = '" + GITHUB.encode() + b"'\n")
    (app_dir / "release.jks").write_bytes(b"\x00\x01binary keystore\x00")
    findings, result = run_secrets(ingest(str(app_dir)), b"\x04" * 32)
    rules = sorted(f.rule_id for f in findings)
    assert rules == ["secrets.file.key_file", "secrets.github.token", "secrets.stripe.secret_key"]
    assert next(f for f in findings if f.rule_id == "secrets.stripe.secret_key").location.line == 1
    assert result.stats["unreadable"] == 0
