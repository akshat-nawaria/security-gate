"""Shared helpers for the secrets tests. Test secrets are generated (model.fake), never written literally."""

from __future__ import annotations

from scanner.engine.secrets.model import ALNUM, B64URL, fake
from scanner.engine.secrets.scan import FileContext, scan_file
from scanner.shared.findings import Finding
from scanner.shared.models import FileEntry, Role

KEY = b"\x01" * 32

STRIPE = fake("sk_live_", 24)
GITHUB = fake("ghp_", 36)
OPENAI = fake("sk-proj-", 80, B64URL)
AWS_SECRET = fake("", 40, ALNUM + "/+")
PASSWORD = "Tr0ub4dor&3xq"
SECRETS = (STRIPE, GITHUB, OPENAI, AWS_SECRET, PASSWORD)


def entry(path: str, role: Role = "source", language: str = "python", minified: bool = False) -> FileEntry:
    return FileEntry(path=path, size=0, sha256="", language=language, role=role, minified=minified)


def scan(text: str, path: str = "src/app.py", role: Role = "source", language: str = "python",
         browser: bool = False, minified: bool = False) -> list[Finding]:
    return scan_file(FileContext(entry(path, role, language, minified), browser), text, KEY)


def ids(findings: list[Finding]) -> list[str]:
    return [f.rule_id for f in findings]
