"""npm and PyPI metadata for the made-up / suspicious package checks.

npm: the small "abbreviated" document (versions, install scripts, deprecations) + last week's downloads; the full
document (which has the first-publish date) is fetched only for low-download packages, where "how new is it?"
matters and the document is small. PyPI: the JSON API (release upload times give the first-publish date).
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from scanner.engine.deps.pyversions import valid_name
from scanner.intel.cache import JsonCache
from scanner.intel.http import IntelUnavailable, request
from scanner.shared.deps import PackageMeta

NPM = "https://registry.npmjs.org"
NPM_DOWNLOADS = "https://api.npmjs.org/downloads/point/last-week"
PYPI = "https://pypi.org/pypi"
TTL = 24 * 3600
LOW_DOWNLOADS = 1_000
_NPM_NAME = re.compile(r"^(?:@[a-z0-9~][a-z0-9._~-]*/)?[a-z0-9~][a-z0-9._~-]*$")


def npm_path(name: str) -> str:
    """`@scope/name` -> `@scope%2Fname` (the registry's form for scoped packages)."""
    return quote(name, safe="@")


class RegistryClient:
    def __init__(self, client: httpx.Client, cache_root: Path | None, *, workers: int = 8,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.client = client
        self.cache = JsonCache(cache_root, "registry", TTL)
        self.workers = workers
        self.sleep = sleep
        self.requests = 0

    def _get(self, url: str, accept: str = "application/json") -> httpx.Response:
        self.requests += 1
        return request(self.client, "GET", url, headers={"Accept": accept}, sleep=self.sleep)

    def _npm(self, name: str) -> PackageMeta:
        if not _NPM_NAME.match(name):
            return PackageMeta(ecosystem="npm", name=name, error="not a valid npm package name")
        resp = self._get(f"{NPM}/{npm_path(name)}", "application/vnd.npm.install-v1+json")
        if resp.status_code == 404:
            return PackageMeta(ecosystem="npm", name=name, exists=False)
        if resp.status_code != 200:
            return PackageMeta(ecosystem="npm", name=name, error=f"HTTP {resp.status_code}")
        doc: dict[str, Any] = resp.json()
        versions: dict[str, Any] = doc["versions"] if isinstance(doc.get("versions"), dict) else {}
        meta = PackageMeta(
            ecosystem="npm", name=name, exists=True, versions=list(versions),
            install_script_versions=[v for v, i in versions.items()
                                     if isinstance(i, dict) and i.get("hasInstallScript")],
            deprecated_versions=[v for v, i in versions.items() if isinstance(i, dict) and i.get("deprecated")],
        )
        dl = self._get(f"{NPM_DOWNLOADS}/{name}")
        if dl.status_code == 200 and isinstance(dl.json().get("downloads"), int):
            meta.weekly_downloads = dl.json()["downloads"]
        if meta.weekly_downloads is None or meta.weekly_downloads < LOW_DOWNLOADS:
            full = self._get(f"{NPM}/{npm_path(name)}")
            if full.status_code == 200:
                times = full.json().get("time")
                if isinstance(times, dict) and isinstance(times.get("created"), str):
                    meta.created = times["created"]
        return meta

    def _pypi(self, name: str) -> PackageMeta:
        if not valid_name(name):
            return PackageMeta(ecosystem="PyPI", name=name, error="not a valid PyPI package name")
        resp = self._get(f"{PYPI}/{name}/json")
        if resp.status_code == 404:
            return PackageMeta(ecosystem="PyPI", name=name, exists=False)
        if resp.status_code != 200:
            return PackageMeta(ecosystem="PyPI", name=name, error=f"HTTP {resp.status_code}")
        doc: dict[str, Any] = resp.json()
        releases: dict[str, Any] = doc["releases"] if isinstance(doc.get("releases"), dict) else {}
        uploads = [str(f["upload_time_iso_8601"]) for files in releases.values() if isinstance(files, list)
                   for f in files if isinstance(f, dict) and f.get("upload_time_iso_8601")]
        yanked = [v for v, files in releases.items()
                  if isinstance(files, list) and files and all(isinstance(f, dict) and f.get("yanked") for f in files)]
        return PackageMeta(ecosystem="PyPI", name=name, exists=True, versions=list(releases),
                           created=min(uploads) if uploads else None, deprecated_versions=yanked)

    def _one(self, key: tuple[str, str]) -> PackageMeta:
        eco, name = key
        cached = self.cache.get(f"{eco}|{name}")
        if isinstance(cached, dict):
            return PackageMeta.model_validate(cached)
        try:
            meta = self._npm(name) if eco == "npm" else self._pypi(name)
        except (IntelUnavailable, ValueError) as e:  # one flaky package must not sink the whole check
            return PackageMeta(ecosystem=eco, name=name, error=str(e)[:200])  # type: ignore[arg-type]
        if meta.error is None:
            self.cache.put(f"{eco}|{name}", meta.model_dump())
        return meta

    def meta(self, packages: list[tuple[str, str]]) -> dict[tuple[str, str], PackageMeta]:
        keys = list(dict.fromkeys(packages))
        if not keys:
            return {}
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            result = dict(zip(keys, pool.map(self._one, keys), strict=True))
        self.cache.flush()
        return result
