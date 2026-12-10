"""The website's side of the optional AI explanations: answer cache, cost caps, one call per finding at a time.

Answers are cached per (scan, finding) in the same SQLite file as the scans, so a second click or a reload costs
nothing. Only real calls to the AI service count against the caps; cached answers and "off" never do.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from scanner.intel.advisor import AdviceResult, ClientFactory, explain
from scanner.shared.findings import Finding


@dataclass
class AiLimits:
    per_ip: int = 10                      # AI answers per address ...
    per_ip_window: float = 600.0          # ... per 10 minutes
    per_day: int = 100                    # the whole site, rolling 24 hours: bounds the bill on a bad day


class AiBusy(Exception):
    """Over a cap, or the same finding is already being explained: HTTP 429 with this message."""


class AiGate:
    def __init__(self, db_path: Path, key: Callable[[], str | None], limits: AiLimits | None = None,
                 client_factory: ClientFactory | None = None) -> None:
        self._key = key
        self.limits = limits or AiLimits()
        self._factory = client_factory
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(db_path), check_same_thread=False)
        self._db.execute("CREATE TABLE IF NOT EXISTS ai_advice (scan TEXT NOT NULL, idx INTEGER NOT NULL, "
                         "created REAL NOT NULL, body TEXT NOT NULL, PRIMARY KEY (scan, idx))")
        self._db.commit()
        self._recent: dict[str, deque[float]] = defaultdict(deque)
        self._day: deque[float] = deque()
        self._inflight: set[tuple[str, int]] = set()
        self.calls = 0                                       # real calls made (tests and the log read it)

    @property
    def enabled(self) -> bool:
        return bool(self._key())

    def _cached(self, scan: str, idx: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute("SELECT body FROM ai_advice WHERE scan=? AND idx=?", (scan, idx)).fetchone()
        return json.loads(row[0]) if row else None

    def _admit(self, ip: str, item: tuple[str, int]) -> None:
        now = time.monotonic()
        with self._lock:
            if item in self._inflight:
                raise AiBusy("The AI is already explaining this finding: wait a few seconds and try again.")
            q = self._recent[ip]
            while q and now - q[0] > self.limits.per_ip_window:
                q.popleft()
            if len(q) >= self.limits.per_ip:
                wait = int(self.limits.per_ip_window - (now - q[0])) + 1
                raise AiBusy(f"Too many AI explanations from your address: try again in {wait} s.")
            while self._day and now - self._day[0] > 86_400:
                self._day.popleft()
            if len(self._day) >= self.limits.per_day:
                raise AiBusy("This site has used its AI explanations for today. The scan results are unaffected.")
            q.append(now)
            self._day.append(now)
            self._inflight.add(item)

    def advise(self, ip: str, scan: str, idx: int, finding: Finding) -> dict[str, Any]:
        key = self._key()
        if not key:
            return AdviceResult("off").to_json()
        if (hit := self._cached(scan, idx)) is not None:
            return {**hit, "cached": True}
        item = (scan, idx)
        self._admit(ip, item)
        try:
            self.calls += 1
            result = explain(finding, key, self._factory)
            body = result.to_json()
            if result.status == "ok":                        # failures are never cached: a retry may work
                with self._lock:
                    self._db.execute("INSERT OR REPLACE INTO ai_advice (scan, idx, created, body) VALUES (?,?,?,?)",
                                     (scan, idx, time.time(), json.dumps(body)))
                    self._db.commit()
            return {**body, "cached": False}
        finally:
            with self._lock:
                self._inflight.discard(item)
