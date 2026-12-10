"""Advisory matching with RECORDED real OSV records (tests/data/osv), and the made-up/suspicious package logic."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from scanner.engine.deps import osv, suspicious
from scanner.shared.deps import Dependency, PackageMeta

DATA = Path(__file__).parent / "data" / "osv"
LODASH_IDS = ["GHSA-29mw-wpgm-hmr9", "GHSA-35jh-r3h4-6jhm", "GHSA-p6mc-m468-83gw", "GHSA-r5fr-rjxr-66jc",
              "GHSA-xxjr-mmjv-4gpg"]


def record(vid: str) -> dict[str, Any]:
    return json.loads((DATA / f"{vid}.json").read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def dep(name: str, version: str | None = None, eco: str = "npm", **kw: Any) -> Dependency:
    return Dependency(ecosystem=eco, name=name, version=version, path="package-lock.json", **kw)  # type: ignore[arg-type]


def test_advisory_picks_the_right_affected_entry_and_fix() -> None:
    # GHSA-35jh lists several lodash packages; only "lodash" applies to us
    adv = osv.advisory(record("GHSA-35jh-r3h4-6jhm"), dep("lodash", "4.17.15"), "4.17.15")
    assert adv.fixed == "4.17.21" and adv.severity == "high" and adv.scored_by == "github"
    assert "CVE-2021-23337" in adv.aliases and adv.cvss_score == 7.2


def test_lodash_group_one_finding_with_one_upgrade_target() -> None:
    d = dep("lodash", "4.17.15", direct=True)
    advisories = osv.merge_aliases([osv.advisory(record(v), d, "4.17.15") for v in LODASH_IDS], "npm")
    f = osv.package_finding([osv.VersionHit(d, "4.17.15", advisories, [d])])
    assert f.rule_id == "deps.vulnerable_package" and f.severity == "high"
    assert f.title.startswith("lodash 4.17.15: 5 known vulnerabilities")
    assert f.details["fix_version"] is not None and "Upgrade lodash to" in f.fix
    assert "transitive" not in f.tags


def test_pypi_aliases_are_merged() -> None:
    d = dep("jinja2", "2.10", eco="PyPI")
    advs = [osv.advisory(record(v), d, "2.10") for v in ("PYSEC-2019-217", "GHSA-462w-v97r-4m45")]
    merged = osv.merge_aliases(advs, "PyPI")
    assert len(merged) == 1 and merged[0].id == "GHSA-462w-v97r-4m45"
    assert "PYSEC-2019-217" in merged[0].aliases and merged[0].fixed == "2.10.1"


def _vuln(events: list[dict[str, str]], name: str = "pkg", eco: str = "npm", label: str | None = None,
          vector: str | None = None, vid: str = "GHSA-test") -> dict[str, Any]:
    v: dict[str, Any] = {"id": vid, "affected": [{"package": {"ecosystem": eco, "name": name},
                                                  "ranges": [{"type": "SEMVER" if eco == "npm" else "ECOSYSTEM",
                                                              "events": events}]}]}
    if label:
        v["database_specific"] = {"severity": label}
    if vector:
        v["severity"] = [{"type": "CVSS_V3", "score": vector}]
    return v


@pytest.mark.parametrize(("events", "version", "fixed"), [
    ([{"introduced": "0"}, {"fixed": "1.2.0"}], "1.1.0", "1.2.0"),
    ([{"introduced": "0"}, {"fixed": "1.2.0"}, {"introduced": "2.0.0"}, {"fixed": "2.3.1"}], "2.1.0", "2.3.1"),
    ([{"introduced": "1.0.0"}, {"last_affected": "1.4.0"}], "1.4.0", None),
    ([{"introduced": "1.0.0"}], "3.0.0", None),
    ([{"introduced": "0"}, {"fixed": "1.0.0-rc.2"}], "1.0.0-rc.1", "1.0.0-rc.2"),
])
def test_fixed_version_walk(events: list[dict[str, str]], version: str, fixed: str | None) -> None:
    inside, fix = osv.fixed_version(_vuln(events)["affected"], "npm", version)
    assert inside and fix == fixed


def test_severity_sources() -> None:
    d = dep("pkg", "1.0.0")
    ev = [{"introduced": "0"}, {"fixed": "2.0.0"}]
    assert osv.advisory(_vuln(ev, label="MODERATE"), d, "1.0.0").severity == "medium"
    cvss = osv.advisory(_vuln(ev, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), d, "1.0.0")
    assert cvss.severity == "critical" and cvss.scored_by == "cvss3"
    unscored = osv.advisory(_vuln(ev), d, "1.0.0")
    assert unscored.severity == "medium" and unscored.scored_by == "unscored"
    mal = osv.advisory(_vuln(ev, vid="MAL-2024-1"), d, "1.0.0")
    assert mal.severity == "critical"


def test_malicious_versions_are_never_lowered() -> None:
    d = dep("evil", "1.0.0", dev=True)
    adv = osv.advisory(_vuln([{"introduced": "0"}], name="evil", vid="MAL-2025-9"), d, "1.0.0")
    f = osv.package_finding([osv.VersionHit(d, "1.0.0", [adv], [d])])
    assert f.severity == "critical" and "malicious" in f.tags and "MALICIOUS" in f.title


def test_dev_only_and_transitive_adjustments() -> None:
    d = dep("pkg", "1.0.0", dev=True, direct=False)
    adv = osv.advisory(_vuln([{"introduced": "0"}, {"fixed": "1.1.0"}], label="HIGH"), d, "1.0.0")
    f = osv.package_finding([osv.VersionHit(d, "1.0.0", [adv], [d])])
    assert f.severity == "medium" and {"dev-only", "transitive"} <= set(f.tags)
    assert "overrides" in f.fix


def test_unpinned_range_logic() -> None:
    ev = [{"introduced": "0"}, {"fixed": "4.17.21"}]
    inside_range = dep("lodash", None, spec="^4.17.0", direct=True)
    adv = osv.advisory(_vuln(ev, name="lodash", label="HIGH"), inside_range, "4.17.0")
    f = osv.package_finding([osv.VersionHit(inside_range, "4.17.0", [adv], [inside_range])])
    assert f.severity == "low" and "unpinned" in f.tags and f.confidence == "medium"
    outside = dep("lodash", None, spec="~4.16.0", direct=True)
    f2 = osv.package_finding([osv.VersionHit(outside, "4.16.0", [adv], [outside])])
    assert f2.severity == "high" and "every allowed version" in f2.explanation


def test_several_versions_of_one_package_are_one_finding() -> None:
    a = dep("minimist", "0.0.8", direct=False)
    b = dep("minimist", "1.2.0", direct=True, line=12)
    adv_a = osv.advisory(_vuln([{"introduced": "0"}, {"fixed": "1.2.6"}], name="minimist", label="CRITICAL"), a, "0.0.8")
    adv_b = osv.advisory(_vuln([{"introduced": "0"}, {"fixed": "1.2.6"}], name="minimist", label="CRITICAL"), b, "1.2.0")
    f = osv.package_finding([osv.VersionHit(a, "0.0.8", [adv_a], [a]), osv.VersionHit(b, "1.2.0", [adv_b], [b])])
    assert "2 versions" in f.title and f.location.line == 12 and f.details["fix_version"] == "1.2.6"
    assert f.fingerprint == osv.package_finding([osv.VersionHit(b, "1.2.0", [adv_b], [b])]).fingerprint


# ---------------------------------------------------------------- made-up / suspicious packages

NOW = datetime(2026, 12, 9, tzinfo=UTC)


def test_popular_lists_load() -> None:
    assert "express" in suspicious.popular("npm") and len(suspicious.popular("npm")) >= 4000
    assert "requests" in suspicious.popular("PyPI") and "django" in suspicious.popular("PyPI")


@pytest.mark.parametrize(("name", "eco", "target"), [
    ("expres", "npm", "express"), ("expresss", "npm", "express"), ("lodahs", "npm", "lodash"),
    ("react_dom", "npm", "react-dom"), ("reqeusts", "PyPI", "requests"), ("djnago", "PyPI", "django"),
    ("express", "npm", None), ("ms", "npm", None), ("my-company-internal-thing", "npm", None),
])
def test_typo_index(name: str, eco: str, target: str | None) -> None:
    assert suspicious.typo_index(eco).near(name) == target


@pytest.mark.parametrize(("a", "b", "dist"), [("express", "expres", 1), ("lodash", "lodahs", 1), ("abc", "abc", 0),
                                              ("kitten", "sitting", 3), ("react", "angular", 3)])
def test_osa_distance(a: str, b: str, dist: int) -> None:
    assert suspicious.osa_distance(a, b, 2) == min(dist, 3)


def test_missing_package_is_critical() -> None:
    d = dep("huggingface-react-helpers", "1.0.0", direct=True)
    (f,) = suspicious.judge(d, PackageMeta(ecosystem="npm", name=d.name, exists=False), now=NOW)
    assert f.rule_id == "deps.missing_package" and f.severity == "critical" and "slopsquatting" in f.explanation


def test_missing_package_with_extra_index_is_dependency_confusion() -> None:
    d = dep("acme-internal-auth", "1.0", eco="PyPI", direct=True)
    (f,) = suspicious.judge(d, PackageMeta(ecosystem="PyPI", name=d.name, exists=False), extra_index=True, now=NOW)
    assert f.rule_id == "deps.dependency_confusion" and f.severity == "high"


def test_new_typo_package_with_install_script_is_high() -> None:
    d = dep("expres", "1.0.0", direct=True)
    meta = PackageMeta(ecosystem="npm", name="expres", exists=True, versions=["1.0.0"],
                       created=(NOW - timedelta(days=3)).isoformat(), weekly_downloads=12,
                       install_script_versions=["1.0.0"])
    (f,) = suspicious.judge(d, meta, now=NOW)
    assert f.rule_id == "deps.suspicious_package" and f.severity == "high" and "express" in f.title
    assert len(f.details["reasons"]) == 4  # type: ignore[arg-type]


def test_established_package_is_quiet_and_offline_typo_is_low() -> None:
    meta = PackageMeta(ecosystem="npm", name="obscure-lib", exists=True, versions=["2.0.0"],
                       created="2015-01-01T00:00:00Z", weekly_downloads=50_000)
    assert suspicious.judge(dep("obscure-lib", "2.0.0", direct=True), meta, now=NOW) == []
    (f,) = suspicious.judge(dep("lodahs", "1.0.0", direct=True), None, now=NOW)
    assert f.severity == "low" and f.confidence == "medium"


def test_new_package_alone_is_medium_and_unpublished_version_and_deprecation() -> None:
    meta = PackageMeta(ecosystem="npm", name="fresh-lib", exists=True, versions=["0.1.0"],
                       created=(NOW - timedelta(days=10)).isoformat(), weekly_downloads=5_000,
                       deprecated_versions=["0.1.0"])
    out = {f.rule_id: f for f in suspicious.judge(dep("fresh-lib", "0.2.0", direct=True), meta, now=NOW)}
    assert out["deps.suspicious_package"].severity == "medium"
    assert out["deps.version_not_published"].severity == "medium"
    deprecated = suspicious.judge(dep("fresh-lib", "0.1.0", direct=True), meta, now=NOW)
    assert any(f.rule_id == "deps.deprecated" for f in deprecated)


def test_install_script_alone_on_a_popular_package_is_not_reported() -> None:
    meta = PackageMeta(ecosystem="npm", name="native-thing", exists=True, versions=["5.0.0"],
                       created="2016-01-01T00:00:00Z", weekly_downloads=2_900_000, install_script_versions=["5.0.0"])
    assert suspicious.judge(dep("native-thing", "5.0.0", direct=True), meta, now=NOW) == []
    unknown = meta.model_copy(update={"weekly_downloads": 40})
    (f,) = suspicious.judge(dep("native-thing", "5.0.0", direct=True), unknown, now=NOW)
    assert f.severity == "high"
