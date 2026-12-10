"""A small on-disk JSON cache for public data (OSV answers, registry metadata). Never holds anything secret.

<cache root>/intel/<namespace>/<0-f>.json: 16 shard files, each {key: {"t": saved-at, "data": ...}}.

Why shards instead of one file per entry: a big lockfile means thousands of entries, and on Windows every
freshly written file is scanned by the antivirus the first time it is read (measured: 2,600 small files turned a
1.6 s re-scan into 44 s). 16 files avoid that and still keep each write small.
Writes are atomic (temp file + rename), so a crash never leaves half a file that a later scan would trust.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any


class JsonCache:
    def __init__(self, root: Path | None, namespace: str, ttl_seconds: float) -> None:
        self.folder = root / "intel" / namespace if root else None
        self.ttl = ttl_seconds
        self._shards: dict[str, dict[str, Any]] = {}
        self._dirty: set[str] = set()
        self._lock = threading.Lock()  # clients fetch from several threads at once

    @staticmethod
    def _shard_of(key: str) -> str:
        return hashlib.sha256(key.encode()).hexdigest()[0]

    def _load(self, shard: str) -> dict[str, Any]:
        if shard not in self._shards:
            data: Any = {}
            if self.folder is not None:
                with contextlib.suppress(OSError, ValueError):
                    data = json.loads((self.folder / f"{shard}.json").read_text(encoding="utf-8"))
            self._shards[shard] = data if isinstance(data, dict) else {}
        return self._shards[shard]

    def get(self, key: str, not_before: float | None = None) -> Any | None:
        """The cached value, if present, younger than the TTL, and saved after `not_before` (epoch seconds)."""
        if self.folder is None:
            return None
        with self._lock:
            entry = self._load(self._shard_of(key)).get(key)
        if not isinstance(entry, dict):
            return None
        saved = float(entry.get("t", 0))
        if time.time() - saved > self.ttl or (not_before is not None and saved < not_before):
            return None
        return entry.get("data")

    def put(self, key: str, data: Any) -> None:
        if self.folder is None:
            return
        shard = self._shard_of(key)
        with self._lock:
            self._load(shard)[key] = {"t": time.time(), "data": data}
            self._dirty.add(shard)

    def flush(self) -> None:
        """Write changed shards (expired entries are dropped on the way)."""
        if self.folder is None:
            return
        with self._lock:
            now = time.time()
            for shard in sorted(self._dirty):
                entries = {k: v for k, v in self._shards[shard].items()
                           if isinstance(v, dict) and now - float(v.get("t", 0)) <= self.ttl}
                with contextlib.suppress(OSError):
                    self.folder.mkdir(parents=True, exist_ok=True)
                    tmp = self.folder / f".{shard}.{uuid.uuid4().hex[:8]}.tmp"
                    tmp.write_text(json.dumps(entries), encoding="utf-8")
                    os.replace(tmp, self.folder / f"{shard}.json")
            self._dirty.clear()
