"""The local key for secret hashes (HMAC). Created once, never printed, never sent anywhere.

Why keyed: a plain SHA-256 of a short password in a shared report could be brute-forced; an HMAC can't be without
this key. Set SCANNER_FINGERPRINT_KEY (hex, ≥ 32 hex chars) to share one key between CI and laptops so that
fingerprints match across machines.
"""

from __future__ import annotations

import contextlib
import os
import secrets
from pathlib import Path

ENV_VAR = "SCANNER_FINGERPRINT_KEY"
FILE_NAME = "fingerprint.key"


class FingerprintKeyError(ValueError):
    pass


def fingerprint_key(cache_root: Path) -> bytes:
    if env := os.environ.get(ENV_VAR):
        try:
            key = bytes.fromhex(env.strip())
        except ValueError:
            raise FingerprintKeyError(f"{ENV_VAR} must be hex (e.g. from `python -c \"import secrets;"
                            f"print(secrets.token_hex(32))\"`).") from None
        if len(key) < 16:
            raise FingerprintKeyError(f"{ENV_VAR} must be at least 32 hex characters.")
        return key
    path = cache_root / FILE_NAME
    with contextlib.suppress(OSError):
        existing = path.read_bytes()
        if len(existing) == 32:
            return existing
    cache_root.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    try:
        # O_EXCL: if two scans start at once, exactly one creates the key and the other reads it.
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    except FileExistsError:
        data = path.read_bytes()
        if len(data) == 32:
            return data
        path.unlink()  # corrupt (e.g. half-written): replace it
        return fingerprint_key(cache_root)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    return key
