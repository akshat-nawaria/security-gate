"""npm semver, PEP 440 helpers, Poetry ranges and the CVSS 3.x calculator."""

from __future__ import annotations

import pytest

from scanner.engine.deps import npm_semver as sv
from scanner.engine.deps import pyversions as pv
from scanner.engine.deps.cvss import base_score, severity_of


@pytest.mark.parametrize(("a", "b", "expected"), [
    ("1.0.0", "1.0.1", -1), ("1.10.0", "1.9.9", 1), ("2.0.0", "2.0.0", 0),
    ("1.0.0-alpha", "1.0.0", -1), ("1.0.0-alpha", "1.0.0-alpha.1", -1), ("1.0.0-alpha.1", "1.0.0-alpha.beta", -1),
    ("1.0.0-beta.2", "1.0.0-beta.11", -1), ("1.0.0-rc.1", "1.0.0", -1), ("1.0.0+build.5", "1.0.0", 0),
    ("v1.2.3", "1.2.3", 0), ("1.2", "1.2.0", None), ("banana", "1.0.0", None),
])
def test_semver_ordering(a: str, b: str, expected: int | None) -> None:
    assert sv.compare(a, b) == expected


@pytest.mark.parametrize(("version", "spec", "ok"), [
    ("4.17.21", "^4.17.0", True), ("5.0.0", "^4.17.0", False), ("0.2.5", "^0.2.3", True), ("0.3.0", "^0.2.3", False),
    ("0.0.3", "^0.0.3", True), ("0.0.4", "^0.0.3", False), ("1.2.9", "~1.2.3", True), ("1.3.0", "~1.2.3", False),
    ("1.9.0", "1.x", True), ("2.0.0", "1.x", False), ("3.0.0", "*", True), ("1.5.0", "1.2.3 - 1.6", True),
    ("1.7.0", "1.2.3 - 1.6", False), ("1.0.0", ">=1.0.0 <2.0.0", True), ("2.0.0", ">=1.0.0 <2.0.0", False),
    ("3.1.0", "^1.0.0 || ^3.0.0", True), ("2.1.0", "^1.0.0 || ^3.0.0", False), ("1.2.0", ">= 1.2", True),
    ("2.0.0-beta.1", "^1.0.0", False), ("1.0.0-beta.2", ">=1.0.0-beta.1 <1.0.0", True),
    ("1.2.4-rc.1", "^1.2.3", False),  # prereleases don't sneak into ordinary ranges
    ("1.0.0", "latest", None), ("1.0.0", "github:user/repo", None),
])
def test_semver_ranges(version: str, spec: str, ok: bool | None) -> None:
    assert sv.satisfies(version, spec) is ok


@pytest.mark.parametrize(("spec", "lowest"), [
    ("^4.17.0", "4.17.0"), ("~1.2", "1.2.0"), (">=2.1.0 <3", "2.1.0"), ("1.x", "1.0.0"), ("*", "0.0.0"),
    ("^1.0.0 || ^0.9.0", "0.9.0"), (">1.2.3", "1.2.4"), ("<2.0.0", "0.0.0"), ("latest", None),
])
def test_semver_lowest_allowed(spec: str, lowest: str | None) -> None:
    assert sv.lowest_allowed(spec) == lowest


@pytest.mark.parametrize(("name", "norm"), [("Django_REST.framework", "django-rest-framework"),
                                            ("PyYAML", "pyyaml"), ("zope.interface", "zope-interface")])
def test_pep503_names(name: str, norm: str) -> None:
    assert pv.normalize_name(name) == norm


@pytest.mark.parametrize(("spec", "pinned"), [("==1.2.3", "1.2.3"), ("===1.0", "1.0"), ("==1.2.*", None),
                                              (">=1.0", None), ("==1.0,<2", None), ("", None), ("~=1.4", None)])
def test_pinned_versions(spec: str, pinned: str | None) -> None:
    assert pv.pinned_version(spec) == pinned


@pytest.mark.parametrize(("spec", "lowest"), [(">=2.0,<3", "2.0"), ("~=1.4.2", "1.4.2"), ("==1.2.*", "1.2.0"),
                                              ("<3", None), ("", None), (">1.0", "1.0.post0")])
def test_pep440_lowest_allowed(spec: str, lowest: str | None) -> None:
    assert pv.lowest_allowed(spec) == lowest


def test_pep440_compare_and_satisfies() -> None:
    assert pv.compare("2.10", "2.9") == 1
    assert pv.compare("1.0rc1", "1.0") == -1
    assert pv.satisfies("2.11.3", ">=2.10,<3") is True
    assert pv.satisfies("x", ">=1") is None


@pytest.mark.parametrize(("poetry", "pep440"), [
    ("^1.2.3", ">=1.2.3,<2"), ("^0.2.3", ">=0.2.3,<0.3"), ("^0.0.3", ">=0.0.3,<0.0.4"), ("~1.2", ">=1.2,<1.3"),
    ("*", ""), ("1.2.3", "==1.2.3"), (">=1.0,<2.0", ">=1.0,<2.0"),
])
def test_poetry_ranges(poetry: str, pep440: str) -> None:
    assert pv.poetry_to_pep440(poetry) == pep440


@pytest.mark.parametrize(("vector", "score"), [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),   # e.g. CVE-2021-44228 class
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2),   # lodash GHSA-35jh-r3h4-6jhm (CVE-2021-23337)
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),   # classic reflected XSS
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:2.0/AV:N", None), ("garbage", None), ("CVSS:3.1/AV:X/AC:L", None),
])
def test_cvss3_base_scores(vector: str, score: float | None) -> None:
    assert base_score(vector) == score


def test_cvss_severity_bands() -> None:
    assert [severity_of(s) for s in (9.0, 7.0, 4.0, 0.1, 0.0)] == ["critical", "high", "medium", "low", "info"]
