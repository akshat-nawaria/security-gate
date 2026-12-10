"""OSV + registry clients against a fake HTTP transport (no network), and the deps check end to end."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from scanner.cli.main import app
from scanner.ingest.pipeline import ingest
from scanner.intel.http import IntelUnavailable, make_client, request
from scanner.intel.osv_client import OsvClient
from scanner.intel.registry import RegistryClient, npm_path
from scanner.runner.deps_check import run_deps
from scanner.runner.scan import ScanOptions, run_scan

DATA = Path(__file__).parent / "data" / "osv"
Handler = Callable[[httpx.Request], httpx.Response]


class Fake:
    """Routes requests to a handler and records them."""

    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)

    def paths(self) -> list[str]:
        return [r.url.path for r in self.requests]


def no_sleep(_: float) -> None:
    pass


def osv_handler(vulns_for: dict[str, list[str]], extra: Handler | None = None) -> Handler:
    """Fake OSV: `vulns_for` maps "name@version" -> advisory ids; details come from tests/data/osv."""
    def handle(req: httpx.Request) -> httpx.Response:
        if req.url.host == "api.osv.dev" and req.url.path == "/v1/querybatch":
            queries = json.loads(req.content)["queries"]
            assert len(queries) <= 1000
            results = []
            for q in queries:
                ids = vulns_for.get(f"{q['package']['name']}@{q['version']}", [])
                results.append({"vulns": [{"id": i, "modified": "2024-01-01T00:00:00Z"} for i in ids]} if ids else {})
            return httpx.Response(200, json={"results": results})
        if req.url.host == "api.osv.dev" and req.url.path.startswith("/v1/vulns/"):
            f = DATA / f"{req.url.path.rsplit('/', 1)[1]}.json"
            return httpx.Response(200, text=f.read_text()) if f.exists() else httpx.Response(404)
        if extra is not None:
            return extra(req)
        return httpx.Response(404)
    return handle


# ---------------------------------------------------------------- http policy


def test_retries_on_429_with_retry_after_then_succeeds() -> None:
    calls: list[float] = []
    answers = iter([httpx.Response(429, headers={"Retry-After": "2"}), httpx.Response(503), httpx.Response(200)])
    fake = Fake(lambda r: next(answers))
    with make_client(fake.transport) as c:
        resp = request(c, "GET", "https://api.osv.dev/v1/x", sleep=calls.append)
    assert resp.status_code == 200 and calls[0] == 2.0 and len(fake.requests) == 3


def test_retry_after_is_capped() -> None:
    slept: list[float] = []
    answers = iter([httpx.Response(429, headers={"Retry-After": "3600"}), httpx.Response(200)])
    with make_client(Fake(lambda r: next(answers)).transport) as c:
        request(c, "GET", "https://x.example/", sleep=slept.append)
    assert slept == [10.0]


def test_offline_gives_a_clear_error() -> None:
    def refuse(r: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=r)
    with make_client(Fake(refuse).transport) as c, pytest.raises(IntelUnavailable, match="HTTPS_PROXY"):
        request(c, "GET", "https://api.osv.dev/v1/querybatch", sleep=no_sleep)


def test_user_agent_is_polite_and_anonymous() -> None:
    fake = Fake(lambda r: httpx.Response(200))
    with make_client(fake.transport) as c:
        request(c, "GET", "https://x.example/", sleep=no_sleep)
    ua = fake.requests[0].headers["User-Agent"]
    assert ua.startswith("security-scanner/") and "@" not in ua


# ---------------------------------------------------------------- OSV client


def test_osv_batches_above_1000_and_follows_page_tokens(tmp_path: Path) -> None:
    pages = {"pkg0": 0}

    def handle(req: httpx.Request) -> httpx.Response:
        queries = json.loads(req.content)["queries"]
        assert len(queries) <= 1000
        results: list[dict[str, Any]] = []
        for q in queries:
            name = q["package"]["name"]
            if name == "pkg0" and "page_token" not in q:
                results.append({"vulns": [{"id": "A", "modified": ""}], "next_page_token": "t1"})
            elif name == "pkg0":
                pages["pkg0"] += 1
                results.append({"vulns": [{"id": "B", "modified": ""}]})
            else:
                results.append({})
        return httpx.Response(200, json={"results": results})

    fake = Fake(handle)
    with make_client(fake.transport) as c:
        client = OsvClient(c, tmp_path, sleep=no_sleep)
        found = client.query([("npm", f"pkg{i}", "1.0.0") for i in range(2500)])
    assert found[("npm", "pkg0", "1.0.0")] == {"A": "", "B": ""}
    assert len(fake.requests) == 4  # 1000 + 1000 + 500, plus one re-query for the page token
    assert pages["pkg0"] == 1


def test_osv_cache_means_zero_requests_on_rescan(tmp_path: Path) -> None:
    fake = Fake(osv_handler({"lodash@4.17.15": ["GHSA-35jh-r3h4-6jhm"]}))
    with make_client(fake.transport) as c:
        client = OsvClient(c, tmp_path, sleep=no_sleep)
        ids = client.query([("npm", "lodash", "4.17.15")])[("npm", "lodash", "4.17.15")]
        assert client.vulns(ids)["GHSA-35jh-r3h4-6jhm"]["id"] == "GHSA-35jh-r3h4-6jhm"
    first = len(fake.requests)
    with make_client(fake.transport) as c:
        client = OsvClient(c, tmp_path, sleep=no_sleep)
        client.vulns(client.query([("npm", "lodash", "4.17.15")])[("npm", "lodash", "4.17.15")])
    assert len(fake.requests) == first  # everything came from the disk cache


def test_osv_modified_time_invalidates_cached_details(tmp_path: Path) -> None:
    fake = Fake(osv_handler({}))
    with make_client(fake.transport) as c:
        client = OsvClient(c, tmp_path, sleep=no_sleep)
        client.vulns({"GHSA-35jh-r3h4-6jhm": "2020-01-01T00:00:00Z"})
        client.vulns({"GHSA-35jh-r3h4-6jhm": "2020-01-01T00:00:00Z"})  # cached
        client.vulns({"GHSA-35jh-r3h4-6jhm": "2999-01-01T00:00:00Z"})  # changed after we cached it
    assert fake.paths().count("/v1/vulns/GHSA-35jh-r3h4-6jhm") == 2


def test_osv_error_status_is_unavailable(tmp_path: Path) -> None:
    fake = Fake(lambda r: httpx.Response(400, json={"error": "bad"}))
    with make_client(fake.transport) as c, pytest.raises(IntelUnavailable):
        OsvClient(c, tmp_path, sleep=no_sleep).query([("npm", "x", "1.0.0")])


# ---------------------------------------------------------------- registry client


def test_npm_scoped_names_are_encoded() -> None:
    assert npm_path("@types/node") == "@types%2Fnode" and npm_path("left-pad") == "left-pad"


def test_registry_meta_npm_and_pypi(tmp_path: Path) -> None:
    def handle(req: httpx.Request) -> httpx.Response:
        host, path = req.url.host, req.url.raw_path.decode()
        if host == "registry.npmjs.org" and path == "/@corp%2Fthing":
            return httpx.Response(404)
        if host == "registry.npmjs.org" and path == "/tiny-lib":
            if req.headers["Accept"].startswith("application/vnd.npm"):
                return httpx.Response(200, json={"versions": {"1.0.0": {"hasInstallScript": True},
                                                              "0.9.0": {"deprecated": "old"}}})
            return httpx.Response(200, json={"time": {"created": "2026-12-01T00:00:00Z"}})
        if host == "api.npmjs.org":
            return httpx.Response(200, json={"downloads": 7})
        if host == "pypi.org" and path == "/pypi/made-up-pkg/json":
            return httpx.Response(404)
        if host == "pypi.org" and path == "/pypi/real-pkg/json":
            return httpx.Response(200, json={"releases": {
                "1.0": [{"upload_time_iso_8601": "2020-05-01T00:00:00Z"}],
                "0.9": [{"upload_time_iso_8601": "2019-05-01T00:00:00Z", "yanked": True}]}})
        return httpx.Response(500)

    fake = Fake(handle)
    with make_client(fake.transport) as c:
        reg = RegistryClient(c, tmp_path, sleep=no_sleep)
        metas = reg.meta([("npm", "@corp/thing"), ("npm", "tiny-lib"), ("PyPI", "made-up-pkg"),
                          ("PyPI", "real-pkg"), ("npm", "Bad Name!")])
    assert metas[("npm", "@corp/thing")].exists is False
    tiny = metas[("npm", "tiny-lib")]
    assert tiny.install_script_versions == ["1.0.0"] and tiny.deprecated_versions == ["0.9.0"]
    assert tiny.weekly_downloads == 7 and tiny.created == "2026-12-01T00:00:00Z"
    assert metas[("PyPI", "made-up-pkg")].exists is False
    real = metas[("PyPI", "real-pkg")]
    assert real.created == "2019-05-01T00:00:00Z" and real.deprecated_versions == ["0.9"]
    assert metas[("npm", "Bad Name!")].error and not any("Bad" in p for p in fake.paths())


# ---------------------------------------------------------------- the deps check end to end


def make_project(root: Path) -> None:
    (root / "web").mkdir(parents=True)
    (root / "web" / "package.json").write_text(json.dumps(
        {"dependencies": {"lodash": "4.17.15", "huggingface-react-helpers": "^1.0.0"}}, indent=2))
    (root / "web" / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"lodash": "4.17.15", "huggingface-react-helpers": "^1.0.0"}},
        "node_modules/lodash": {"version": "4.17.15"},
        "node_modules/huggingface-react-helpers": {"version": "1.0.0"}}}, indent=2))
    (root / "api").mkdir()
    (root / "api" / "requirements.txt").write_text("jinja2==2.10\nreqeusts==2.31.0\n")


def full_handler() -> Handler:
    def registry(req: httpx.Request) -> httpx.Response:
        if req.url.host in ("registry.npmjs.org", "pypi.org"):
            return httpx.Response(404)  # neither the invented package nor the typo exists
        return httpx.Response(404)
    return osv_handler({"lodash@4.17.15": ["GHSA-35jh-r3h4-6jhm", "GHSA-29mw-wpgm-hmr9"],
                        "jinja2@2.10": ["PYSEC-2019-217", "GHSA-462w-v97r-4m45"]}, registry)


def test_run_deps_end_to_end(tmp_path: Path) -> None:
    make_project(tmp_path / "app")
    snap = ingest(str(tmp_path / "app"))
    fake = Fake(full_handler())
    findings, result = run_deps(snap, cache_root=tmp_path / "c", extra={"transport": fake.transport,
                                                                       "sleep": no_sleep})
    by_rule: dict[str, list[str]] = {}
    for f in findings:
        by_rule.setdefault(f.rule_id, []).append(f.title)
    assert result.status == "ok" and result.stats["packages"] == 4
    assert any(t.startswith("lodash 4.17.15: 2 known") for t in by_rule["deps.vulnerable_package"])
    assert any(t.startswith("jinja2 2.10: 1 known") for t in by_rule["deps.vulnerable_package"])  # aliases merged
    assert any("huggingface-react-helpers" in t for t in by_rule["deps.missing_package"])
    assert any("reqeusts" in t for t in by_rule["deps.missing_package"])
    lodash = next(f for f in findings if f.title.startswith("lodash"))
    assert lodash.location.path == "web/package.json" and lodash.location.line == 3
    assert not any("lodash" in p for p in fake.paths() if "registry" in p)  # popular: no registry request


def test_deps_offline_mode_parses_only(tmp_path: Path) -> None:
    make_project(tmp_path / "app")
    snap = ingest(str(tmp_path / "app"))
    fake = Fake(lambda r: pytest.fail("no request may be made offline"))  # type: ignore[arg-type]
    findings, result = run_deps(snap, cache_root=tmp_path / "c", offline=True, extra={"transport": fake.transport})
    assert result.status == "ok" and "offline" in result.message
    assert [f.rule_id for f in findings] == ["deps.suspicious_package"]  # the reqeusts typo, found without network


def test_osv_down_makes_the_scan_incomplete_and_exit_2(tmp_path: Path) -> None:
    make_project(tmp_path / "app")
    snap = ingest(str(tmp_path / "app"))

    def refuse(r: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=r)
    opts = ScanOptions(checks=("deps",), cache_root=tmp_path / "c",
                       extra={"transport": Fake(refuse).transport, "sleep": no_sleep})
    report = run_scan(snap, opts)
    deps_check = report.checks[0]
    assert deps_check.status == "incomplete" and "HTTPS_PROXY" in deps_check.message
    assert report.verdict == "incomplete"


def test_cli_offline_deps_scan(tmp_path: Path) -> None:
    make_project(tmp_path / "app")
    result = CliRunner().invoke(app, ["scan", str(tmp_path / "app"), "--checks", "deps", "--offline",
                                      "--cache-dir", str(tmp_path / "c")])
    assert result.exit_code == 0, result.output
    assert "offline: parsed 4 packages" in result.output
