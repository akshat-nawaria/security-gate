"""Errors with messages written for the person running the scan, not for a stack trace."""

from __future__ import annotations


class IngestError(Exception):
    """Base class. `str(err)` is safe and useful to show to users."""


class BadInput(IngestError):
    pass


class NotFound(IngestError):
    pass


class ToolMissing(IngestError):
    pass


class DownloadFailed(IngestError):
    pass


class ArchiveRejected(IngestError):
    """The archive itself looks hostile (zip bomb, commit mismatch ...)."""


class LimitExceeded(IngestError):
    def __init__(self, kind: str, limit: str, hint: str | None = None) -> None:
        self.kind = kind
        self.limit = limit
        msg = f"Stopped: this code is larger than the scanner's {kind} limit ({limit})."
        msg += " " + (hint or "Run the scanner in GitHub Actions or on your own machine instead.")
        super().__init__(msg)
