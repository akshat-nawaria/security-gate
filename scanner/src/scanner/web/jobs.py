"""Scan jobs for the website: a small SQLite store, a worker pool, and the abuse limits.

Kept deliberately simple (one process, threads, SQLite). If the process restarts, scans that were running are
marked "interrupted" so nothing is silently lost (a resumable queue is the planned durable runtime, not built yet).

Sources come in three shapes only, each mapped to its own ingest function:
- a GitHub spec, checked by `github.parse_repo` and fetched with `ingest_github` (never `ingest()`, which would
  accept a folder path on our own disk);
- an uploaded zip, saved by the API under the data folder and fetched with `ingest_zip`;
- a demo app from a fixed allowlist, read with `ingest_local`.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import threading
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from scanner.engine.policyfile import PolicyError
from scanner.ingest import github
from scanner.ingest.cache import Cache
from scanner.ingest.errors import IngestError
from scanner.ingest.pipeline import ingest_github, ingest_local, ingest_zip
from scanner.runner.keys import FingerprintKeyError
from scanner.runner.scan import ScanOptions, run_scan
from scanner.shared.models import Limits, Snapshot

SourceKind = Literal["github", "zip", "demo"]
FETCH_STEP = {"github": "download", "zip": "unpack", "demo": "load"}
CHECK_STEPS = ["secrets", "deps", "map", "routes", "auth", "config", "database", "ai", "verdict"]


@dataclass
class WebLimits:
    max_running: int = 2
    max_waiting: int = 8
    per_ip: int = 6                       # scans ...
    per_ip_window: float = 600.0          # ... per 10 minutes
    global_per_window: int = 60           # all addresses together, per window: bounds abuse even if the client
                                          # address can't be trusted (deploy-day sweep, 10 Dec)
    upload_bytes: int = 50 * 1024 * 1024
    ingest: Limits = field(default_factory=lambda: Limits(
        max_download_bytes=100 * 1024 * 1024, max_unpacked_bytes=300 * 1024 * 1024, max_files=15_000,
        total_seconds=90.0))


class Busy(Exception):
    """Too many scans: the caller gets HTTP 429 with this message."""


class Store:
    """Scan rows in SQLite. One connection shared by threads, guarded by a lock."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.execute("""CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY, created REAL NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL,
            status TEXT NOT NULL, steps TEXT NOT NULL, error TEXT, report TEXT, verdict TEXT, seconds REAL)""")
        cols = {r[1] for r in self._db.execute("PRAGMA table_info(scans)")}
        for col in ("owner", "counts"):                      # Feature 15: added to stores made before it
            if col not in cols:
                self._db.execute(f"ALTER TABLE scans ADD COLUMN {col} TEXT")
        self._db.execute("CREATE INDEX IF NOT EXISTS scans_owner ON scans(owner, created)")
        self._db.commit()

    def mark_interrupted(self) -> int:
        with self._lock:
            cur = self._db.execute(
                "UPDATE scans SET status='error', error='The server restarted during this scan. Please run it again.'"
                " WHERE status IN ('queued', 'running')")
            self._db.commit()
            return cur.rowcount

    def create(self, kind: str, label: str, steps: list[str], owner: str | None = None) -> str:
        sid = uuid.uuid4().hex
        initial = [{"name": s, "state": "waiting", "seconds": None} for s in steps]
        with self._lock:
            self._db.execute("INSERT INTO scans (id, created, kind, label, status, steps, owner) "
                             "VALUES (?,?,?,?,?,?,?)",
                             (sid, time.time(), kind, label, "queued", json.dumps(initial), owner))
            self._db.commit()
        return sid

    def _set(self, sid: str, **cols: Any) -> None:
        names = ", ".join(f"{k}=?" for k in cols)
        with self._lock:
            self._db.execute(f"UPDATE scans SET {names} WHERE id=?", (*cols.values(), sid))  # noqa: S608 (fixed names)
            self._db.commit()

    def get(self, sid: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute("SELECT id, created, kind, label, status, steps, error, report, verdict, seconds, "
                                   "owner FROM scans WHERE id=?", (sid,)).fetchone()
        if row is None:
            return None
        keys = ["id", "created", "kind", "label", "status", "steps", "error", "report", "verdict", "seconds", "owner"]
        out = dict(zip(keys, row, strict=True))
        out["steps"] = json.loads(out["steps"])
        out["report"] = json.loads(out["report"]) if out["report"] else None
        return out

    def step(self, sid: str, name: str) -> None:
        """Mark `name` running and everything before it done (steps only ever move forward)."""
        row = self.get(sid)
        if row is None:
            return
        now = time.time()
        steps = row["steps"]
        names = [s["name"] for s in steps]
        if name not in names:
            return
        idx = names.index(name)
        for i, s in enumerate(steps):
            if i < idx and s["state"] != "done":
                if s["state"] == "running" and s.get("started"):
                    s["seconds"] = round(now - s["started"], 2)
                s["state"] = "done" if s["state"] == "running" else "skipped"
            elif i == idx:
                s["state"], s["started"] = "running", now
        self._set(sid, status="running", steps=json.dumps(steps))

    def finish(self, sid: str, report: dict[str, Any], seconds: float) -> None:
        row = self.get(sid)
        steps = row["steps"] if row else []
        now = time.time()
        for s in steps:
            if s["state"] == "running":
                s["seconds"] = round(now - s.get("started", now), 2)
                s["state"] = "done"
            elif s["state"] == "waiting":
                s["state"] = "skipped"
        findings = report.get("findings") or []
        counts: dict[str, int] = {"blocking": sum(1 for f in findings if f.get("blocking"))}
        for f in findings:
            counts[str(f.get("severity"))] = counts.get(str(f.get("severity")), 0) + 1
        self._set(sid, status="done", steps=json.dumps(steps), report=json.dumps(report),
                  verdict=str(report.get("verdict")), seconds=round(seconds, 2), counts=json.dumps(counts))

    # ------------------------------------------------------------------ dashboard (Feature 15)
    def list_for(self, owner: str, limit: int = 200) -> list[dict[str, Any]]:
        """One user's scans, newest first, without the report bodies."""
        with self._lock:
            rows = self._db.execute(
                "SELECT id, created, kind, label, status, steps, error, verdict, seconds, counts FROM scans "
                "WHERE owner=? ORDER BY created DESC LIMIT ?", (owner, limit)).fetchall()
            queued = [r[0] for r in self._db.execute(
                "SELECT id FROM scans WHERE status='queued' ORDER BY created").fetchall()]
        keys = ["id", "created", "kind", "label", "status", "steps", "error", "verdict", "seconds", "counts"]
        out = []
        for r in rows:
            d = dict(zip(keys, r, strict=True))
            d["steps"] = [{k: v for k, v in st.items() if k != "started"} for st in json.loads(d["steps"])]
            d["counts"] = json.loads(d["counts"]) if d["counts"] else {}
            d["queue_position"] = queued.index(d["id"]) + 1 if d["id"] in queued else None
            out.append(d)
        return out

    def activity(self) -> dict[str, int]:
        """Site-wide counts only: never another user's repository names."""
        with self._lock:
            rows = dict(self._db.execute(
                "SELECT status, COUNT(*) FROM scans WHERE status IN ('queued','running') GROUP BY status").fetchall())
        return {"running": int(rows.get("running", 0)), "waiting": int(rows.get("queued", 0))}

    def fail(self, sid: str, message: str) -> None:
        row = self.get(sid)
        steps = row["steps"] if row else []
        for s in steps:
            if s["state"] == "running":
                s["state"] = "failed"
        self._set(sid, status="error", steps=json.dumps(steps), error=message[:500])


class Scanner:
    """Accepts scans, runs them on a small pool, enforces the limits."""

    def __init__(self, data_dir: Path, demos: dict[str, Path], limits: WebLimits | None = None,
                 token: str | None = None, extra: dict[str, object] | None = None, offline: bool = False,
                 state_dir: Path | None = None) -> None:
        self.data_dir = data_dir
        self.demos = demos
        self.limits = limits or WebLimits()
        self.token = token
        self.extra = extra or {}
        self.offline = offline
        self.store = Store((state_dir or data_dir) / "scans.db")   # state_dir: the persistent volume (Feature 15)
        self.store.mark_interrupted()
        self.cache = Cache(data_dir / "cache")
        self.uploads = data_dir / "uploads"
        self.uploads.mkdir(parents=True, exist_ok=True)
        self._pool = ThreadPoolExecutor(max_workers=self.limits.max_running, thread_name_prefix="scan")
        self._lock = threading.Lock()
        self._active = 0                                     # queued + running
        self._recent: dict[str, deque[float]] = defaultdict(deque)
        self._all: deque[float] = deque()

    # ------------------------------------------------------------------ admission
    def admit(self, ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            q = self._recent[ip]
            while q and now - q[0] > self.limits.per_ip_window:
                q.popleft()
            if len(q) >= self.limits.per_ip:
                wait = int(self.limits.per_ip_window - (now - q[0])) + 1
                raise Busy(f"Too many scans from your address: try again in {wait} s.")
            while self._all and now - self._all[0] > self.limits.per_ip_window:
                self._all.popleft()
            if len(self._all) >= self.limits.global_per_window:
                raise Busy("The scanner has had too many scans in the last few minutes: try again in a few minutes.")
            if self._active >= self.limits.max_running + self.limits.max_waiting:
                raise Busy("The scanner is busy right now: try again in a minute.")
            q.append(now)
            self._all.append(now)
            self._active += 1

    def _release(self) -> None:
        with self._lock:
            self._active -= 1

    # ------------------------------------------------------------------ sources
    def submit_github(self, ip: str, repo: str, ref: str | None, owner: str | None = None) -> str:
        spec = github.parse_repo(repo, ref)                  # raises BadInput: shown to the user
        label = f"{spec.owner}/{spec.repo}" + (f" @ {spec.ref}" if spec.ref else "")
        self.admit(ip)
        return self._start("github", label, lambda: ingest_github(
            repo, ref, self.limits.ingest, self.cache, True, self.extra.get("transport"),  # type: ignore[arg-type]
            token=self.token), owner)

    def submit_zip(self, ip: str, name: str, data: bytes, owner: str | None = None) -> str:
        self.admit(ip)
        path = self.uploads / f"{uuid.uuid4().hex}.zip"
        path.write_bytes(data)

        def fetch() -> Snapshot:
            try:
                return ingest_zip(path, self.limits.ingest, self.cache, False)
            finally:
                path.unlink(missing_ok=True)
        return self._start("zip", name, fetch, owner)

    def submit_demo(self, ip: str, name: str, owner: str | None = None) -> str:
        folder = self.demos.get(name)
        if folder is None:
            raise KeyError(name)
        self.admit(ip)
        return self._start("demo", name, lambda: ingest_local(folder, self.limits.ingest), owner)

    # ------------------------------------------------------------------ work
    def _start(self, kind: SourceKind, label: str, fetch: Callable[[], Snapshot], owner: str | None = None) -> str:
        sid = self.store.create(kind, label, [FETCH_STEP[kind], *CHECK_STEPS], owner)
        try:
            self._pool.submit(self._run, sid, kind, fetch)
        except RuntimeError:
            self._release()
            self.store.fail(sid, "The scanner is shutting down.")
        return sid

    def _run(self, sid: str, kind: SourceKind, fetch: Callable[[], Snapshot]) -> None:
        started = time.perf_counter()
        snap: Snapshot | None = None
        try:
            self.store.step(sid, FETCH_STEP[kind])
            snap = fetch()
            options = ScanOptions(cache_root=self.data_dir / "cache", progress=lambda s: self.store.step(sid, s),
                                  extra=self.extra, offline=self.offline)
            report = run_scan(snap, options)
            self.store.finish(sid, report.model_dump(mode="json"), time.perf_counter() - started)
        except (IngestError, PolicyError, FingerprintKeyError) as e:
            self.store.fail(sid, str(e))
        except Exception as e:  # a bug must still end the scan visibly, never hang it
            self.store.fail(sid, f"Internal error ({type(e).__name__}). The scan was stopped; nothing was lost.")
        finally:
            self._release()
            if snap is not None and kind == "zip":
                shutil.rmtree(snap.root, ignore_errors=True)

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)
