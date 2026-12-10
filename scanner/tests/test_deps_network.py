"""Real services, opt-in only: `pytest -m network` (needs HTTPS_PROXY on networks that require a proxy)."""

from __future__ import annotations

from pathlib import Path

import pytest

from scanner.engine.deps import osv
from scanner.intel.http import make_client
from scanner.intel.osv_client import OsvClient
from scanner.intel.registry import RegistryClient
from scanner.shared.deps import Dependency


@pytest.mark.network
def test_real_osv_lodash(tmp_path: Path) -> None:
    with make_client() as c:
        client = OsvClient(c, tmp_path)
        found = client.query([("npm", "lodash", "4.17.15"), ("npm", "left-pad", "1.3.0")])
        ids = found[("npm", "lodash", "4.17.15")]
        assert len(ids) >= 5 and found[("npm", "left-pad", "1.3.0")] == {}
        records = client.vulns(ids)
    dep = Dependency(ecosystem="npm", name="lodash", version="4.17.15", direct=True, path="package-lock.json")
    advisories = osv.merge_aliases([osv.advisory(r, dep, "4.17.15") for r in records.values()], "npm")
    finding = osv.package_finding([osv.VersionHit(dep, "4.17.15", advisories, [dep])])
    assert finding.severity in ("high", "critical") and finding.details["fix_version"]


@pytest.mark.network
def test_real_registries_404_and_existing(tmp_path: Path) -> None:
    with make_client() as c:
        reg = RegistryClient(c, tmp_path)
        metas = reg.meta([("npm", "this-package-should-not-exist-zz9x"), ("PyPI", "this-package-should-not-exist-zz9x"),
                          ("npm", "left-pad"), ("PyPI", "requests")])
    assert metas[("npm", "this-package-should-not-exist-zz9x")].exists is False
    assert metas[("PyPI", "this-package-should-not-exist-zz9x")].exists is False
    assert metas[("npm", "left-pad")].exists and (metas[("npm", "left-pad")].weekly_downloads or 0) > 1000
    assert metas[("PyPI", "requests")].exists and metas[("PyPI", "requests")].created
