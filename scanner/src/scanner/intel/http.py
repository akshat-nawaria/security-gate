"""One HTTP client policy for every outside service: timeouts, retries with backoff, honest offline errors.

httpx reads HTTPS_PROXY / HTTP_PROXY / NO_PROXY from the environment (trust_env=True), which networks like the
one this was developed on require.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import httpx

from scanner import __version__

USER_AGENT = f"security-scanner/{__version__} (static analysis; +no-contact)"  # polite, and no personal data
RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
MAX_ATTEMPTS = 3
MAX_RETRY_AFTER = 10.0


class IntelUnavailable(Exception):
    """A service can't be reached at all (offline, proxy, DNS). The message is written for the user."""


def make_client(transport: httpx.BaseTransport | None = None, timeout: float = 30.0) -> httpx.Client:
    return httpx.Client(
        transport=transport,
        timeout=httpx.Timeout(timeout, connect=10.0),
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        follow_redirects=True,
        trust_env=True,
        limits=httpx.Limits(max_connections=16, max_keepalive_connections=16),
    )


def _retry_after(resp: httpx.Response, attempt: int) -> float:
    header = resp.headers.get("Retry-After", "")
    try:
        return min(float(str(header)), MAX_RETRY_AFTER)
    except ValueError:
        return min(0.5 * 2.0**attempt, MAX_RETRY_AFTER)


def request(client: httpx.Client, method: str, url: str, *, sleep: Callable[[float], None] = time.sleep,
            **kw: Any) -> httpx.Response:
    """Send with retries on 429/5xx and transient connection errors. Raises IntelUnavailable when unreachable."""
    last_error: Exception | None = None
    for attempt in range(MAX_ATTEMPTS):
        try:
            resp = client.request(method, url, **kw)
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ProxyError) as e:
            last_error = e
            if attempt + 1 < MAX_ATTEMPTS:
                sleep(0.5 * 2.0**attempt)
                continue
            host = httpx.URL(url).host
            raise IntelUnavailable(
                f"Can't reach {host}. Are you offline or behind a proxy? Set HTTPS_PROXY (and HTTP_PROXY), "
                "or use --offline to only parse package files."
            ) from e
        except (httpx.ReadTimeout, httpx.RemoteProtocolError, httpx.ReadError) as e:
            last_error = e
            sleep(0.5 * 2.0**attempt)
            continue
        if resp.status_code in RETRY_STATUS and attempt + 1 < MAX_ATTEMPTS:
            sleep(_retry_after(resp, attempt))
            continue
        return resp
    reason = last_error.__class__.__name__ if last_error else "error"
    raise IntelUnavailable(f"{httpx.URL(url).host} kept failing ({reason}).")
