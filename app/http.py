"""HTTP helper with bounded retries. 4xx responses are not retried, except 429."""

from __future__ import annotations

import logging
import re
import time

import httpx

from app.config import settings

logger = logging.getLogger(__name__)
_SECRET_QUERY = re.compile(r"(?i)(key|apikey|api_key|token)=([^&\s]+)")


class UpstreamError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def _safe_url(url: str) -> str:
    return _SECRET_QUERY.sub(r"\1=REDACTED", url)

USER_AGENT = "AlshayaTIP/1.0 (+https://www.alshaya.com; defensive-threat-intelligence)"
RETRY_STATUS = {429, 500, 502, 503, 504}


def fetch_bytes(
    url: str,
    *,
    headers: dict | None = None,
    max_bytes: int = 2_000_000,
    timeout: float | None = None,
    limiter=None,
    proxy: str | None = None,
    follow_redirects: bool = True,
) -> bytes:
    request_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        request_headers.update(headers)
    last_error: Exception | None = None
    for attempt in range(3):
        if limiter is not None:
            limiter.wait()
        try:
            client_kwargs = {
                "timeout": timeout or settings.http_timeout,
                "follow_redirects": follow_redirects,
                "headers": request_headers,
            }
            if proxy:
                client_kwargs["proxy"] = proxy
            with httpx.Client(**client_kwargs) as client:
                response = client.get(url)
            if response.status_code in {401, 403}:
                logger.info("Provider rejected the request with HTTP %s for %s", response.status_code, _safe_url(url))
                raise UpstreamError(response.status_code, f"HTTP {response.status_code}")
            if response.status_code in RETRY_STATUS:
                last_error = UpstreamError(response.status_code, f"HTTP {response.status_code}")
                time.sleep(min(2 ** attempt, 8))
                continue
            response.raise_for_status()
            content = response.content
            if len(content) > max_bytes:
                raise ValueError(f"Response from {url} exceeded {max_bytes} bytes")
            return content
        except httpx.TransportError as exc:
            last_error = exc
            logger.info("Transport error for %s on attempt %s", _safe_url(url), attempt + 1)
            time.sleep(min(2 ** attempt, 8))
    assert last_error is not None
    raise last_error


def fetch_json(url: str, **kwargs) -> dict | list:
    import json

    return json.loads(fetch_bytes(url, **kwargs).decode("utf-8", errors="replace"))
