"""OSV.dev client: which advisories affect these package versions, and what they say.

Verified behaviour (Dec 2026): POST /v1/querybatch takes ≤ 1000 queries and answers, per query, only
`{"vulns": [{"id", "modified"}]}` (or `{}` when nothing matches), possibly with `next_page_token`; details come from
GET /v1/vulns/{id}. Both are cached on disk; a newer `modified` time invalidates a cached advisory early.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

from scanner.intel.cache import JsonCache
from scanner.intel.http import IntelUnavailable, request

API = "https://api.osv.dev/v1"
BATCH = 1000
MAX_PAGES = 20
QUERY_TTL = 6 * 3600
VULN_TTL = 24 * 3600

PkgKey = tuple[str, str, str]  # (ecosystem, name, version)


def _epoch(iso: str) -> float | None:
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


class OsvClient:
    def __init__(self, client: httpx.Client, cache_root: Path | None, *, workers: int = 8,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.client = client
        self.queries = JsonCache(cache_root, "osv-query", QUERY_TTL)
        self.details = JsonCache(cache_root, "osv-vuln", VULN_TTL)
        self.workers = workers
        self.sleep = sleep
        self.requests = 0
        self.warnings: list[str] = []

    def _post(self, queries: list[dict[str, Any]]) -> list[dict[str, Any]]:
        self.requests += 1
        resp = request(self.client, "POST", f"{API}/querybatch", json={"queries": queries}, sleep=self.sleep)
        if resp.status_code != 200:
            raise IntelUnavailable(f"OSV query failed (HTTP {resp.status_code}); can't check known vulnerabilities.")
        results = resp.json().get("results")
        if not isinstance(results, list) or len(results) != len(queries):
            raise IntelUnavailable("OSV returned an unexpected answer; can't check known vulnerabilities.")
        return [r if isinstance(r, dict) else {} for r in results]

    def query(self, packages: list[PkgKey]) -> dict[PkgKey, dict[str, str]]:
        """package version -> {advisory id: modified time}."""
        found: dict[PkgKey, dict[str, str]] = {}
        todo: list[PkgKey] = []
        for key in dict.fromkeys(packages):
            hit = self.queries.get("|".join(key))
            if isinstance(hit, dict):
                found[key] = hit
            else:
                todo.append(key)
        for start in range(0, len(todo), BATCH):
            chunk = todo[start:start + BATCH]
            pending: list[tuple[PkgKey, str | None]] = [(k, None) for k in chunk]
            for _ in range(MAX_PAGES):
                if not pending:
                    break
                queries = []
                for (eco, name, version), token in pending:
                    q: dict[str, Any] = {"package": {"ecosystem": eco, "name": name}, "version": version}
                    if token:
                        q["page_token"] = token
                    queries.append(q)
                results = self._post(queries)
                nxt: list[tuple[PkgKey, str | None]] = []
                for (key, _), res in zip(pending, results, strict=True):
                    vulns = found.setdefault(key, {})
                    for v in res.get("vulns", []) or []:
                        if isinstance(v, dict) and isinstance(v.get("id"), str):
                            vulns[v["id"]] = str(v.get("modified", ""))
                    if res.get("next_page_token"):
                        nxt.append((key, str(res["next_page_token"])))
                pending = nxt
            else:
                self.warnings.append("OSV kept paginating; some advisories may be missing.")
            for key in chunk:
                self.queries.put("|".join(key), found.get(key, {}))
            self.queries.flush()  # per chunk: a later failure keeps what was already learned
        return found

    def _fetch(self, vid: str) -> dict[str, Any] | None:
        self.requests += 1
        resp = request(self.client, "GET", f"{API}/vulns/{vid}", sleep=self.sleep)
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            self.warnings.append(f"OSV details for {vid}: HTTP {resp.status_code}")
            return None
        data = resp.json()
        return data if isinstance(data, dict) else None

    def vulns(self, modified: dict[str, str]) -> dict[str, dict[str, Any]]:
        """advisory id -> full OSV record, fetched only for ids not cached (or changed since caching)."""
        out: dict[str, dict[str, Any]] = {}
        missing: list[str] = []
        for vid, mod in modified.items():
            hit = self.details.get(vid, not_before=_epoch(mod) if mod else None)
            if isinstance(hit, dict):
                out[vid] = hit
            else:
                missing.append(vid)
        if missing:
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                for vid, data in zip(missing, pool.map(self._fetch, missing), strict=True):
                    if data is not None:
                        out[vid] = data
                        self.details.put(vid, data)
            self.details.flush()
        return out
