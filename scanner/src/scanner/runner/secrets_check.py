"""Feed every Snapshot file to the (pure) secrets engine.

Big snapshots are split into batches and scanned in parallel processes (the work is pure CPU: regexes over text,
which Python threads can't parallelise). Small ones stay in-process: starting worker processes costs ~0.5 s on
Windows, more than scanning a small repo.
"""

from __future__ import annotations

import os
import time
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path

from scanner.engine.secrets.context import FrontKind, frontend_roots, reaches_browser
from scanner.engine.secrets.scan import FileContext, file_findings, group, scan_file
from scanner.shared.findings import CheckResult, Finding
from scanner.shared.fs import long_path
from scanner.shared.models import FileEntry, Snapshot

UNREADABLE_EXT = (".p12", ".pfx", ".jks", ".keystore", ".der", ".gpg")  # binary key stores: judged by name only
PARALLEL_MIN_BYTES = 40 * 1024 * 1024
PARALLEL_MIN_FILES = 2_000
BATCH_BYTES = 8 * 1024 * 1024


def file_path(root: str, entry: FileEntry) -> Path:
    return Path(root) / (entry.stored_as or entry.path)


def read_text(root: str, entry: FileEntry) -> str | None:
    """UTF-8 with replacement (odd encodings must never crash a scan); None if unreadable."""
    try:
        with open(long_path(file_path(root, entry)), "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    return data.decode("utf-8", errors="replace").removeprefix("﻿")


def package_jsons(snap: Snapshot) -> dict[str, str]:
    out: dict[str, str] = {}
    by_path = {f.path: f for f in snap.files}
    for root in snap.project_roots:
        entry = by_path.get("package.json" if root == "." else f"{root}/package.json")
        if entry is not None and (text := read_text(snap.root, entry)) is not None:
            out[root] = text
    return out


def scan_batch(
    root: str, entries: list[FileEntry], roots: dict[str, FrontKind | None], key: bytes
) -> tuple[list[Finding], int, int, int]:
    """Scan some files -> (findings, files scanned, unreadable, bytes). Top-level so worker processes can run it."""
    findings: list[Finding] = []
    scanned = unreadable = nbytes = 0
    for entry in entries:
        text: str | None = None
        if not entry.path.lower().endswith(UNREADABLE_EXT):
            text = read_text(root, entry)
            if text is None:
                unreadable += 1
        content: list[Finding] = []
        if text is not None:
            scanned += 1
            nbytes += entry.size
            browser = reaches_browser(entry.path, entry.language, roots, text[:2048])
            content = scan_file(FileContext(entry, browser), text, key)
        findings += content + file_findings(entry, text, content)
    return findings, scanned, unreadable, nbytes


def _batches(entries: list[FileEntry]) -> list[list[FileEntry]]:
    batches: list[list[FileEntry]] = [[]]
    size = 0
    for e in entries:
        if size >= BATCH_BYTES:
            batches.append([])
            size = 0
        batches[-1].append(e)
        size += e.size
    return batches


def _workers() -> int:
    return max(1, min(8, (os.cpu_count() or 2) - 1))


def run_secrets(snap: Snapshot, key: bytes, parallel: bool | None = None) -> tuple[list[Finding], CheckResult]:
    started = time.perf_counter()
    roots = frontend_roots(package_jsons(snap))
    total = sum(f.size for f in snap.files)
    if parallel is None:
        parallel = _workers() > 1 and (total >= PARALLEL_MIN_BYTES or len(snap.files) >= PARALLEL_MIN_FILES)
    results: list[tuple[list[Finding], int, int, int]] = []
    processes = 1
    if parallel:
        try:
            with ProcessPoolExecutor(max_workers=_workers()) as pool:
                futures = [pool.submit(scan_batch, snap.root, b, roots, key) for b in _batches(snap.files)]
                results = [f.result() for f in futures]
            processes = _workers()
        except (BrokenProcessPool, OSError):
            results = []  # e.g. a sandbox that forbids subprocesses: fall back to one process
    if not results:
        results = [scan_batch(snap.root, snap.files, roots, key)]
    findings = [f for r in results for f in r[0]]
    scanned = sum(r[1] for r in results)
    unreadable = sum(r[2] for r in results)
    nbytes = sum(r[3] for r in results)
    grouped = group(findings)
    result = CheckResult(
        name="secrets", status="ok", seconds=round(time.perf_counter() - started, 2),
        stats={"files_scanned": scanned, "bytes_scanned": nbytes, "unreadable": unreadable,
               "findings": len(grouped), "frontend_roots": sum(1 for k in roots.values() if k),
               "processes": processes},
    )
    if unreadable:
        result.warnings.append(f"{unreadable} file(s) could not be read and were not scanned.")
    return grouped, result
