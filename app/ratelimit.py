"""Small token window used before paid or quota-limited enrichment calls."""

from __future__ import annotations

import threading
import time
from collections import deque


class RateLimiter:
    def __init__(self, calls: int, period: float) -> None:
        self.calls = calls
        self.period = period
        self._hits: deque[float] = deque()
        self._lock = threading.Lock()

    def wait(self, max_wait: float = 30) -> None:
        deadline = time.monotonic() + max_wait
        while True:
            with self._lock:
                now = time.monotonic()
                while self._hits and now - self._hits[0] > self.period:
                    self._hits.popleft()
                if len(self._hits) < self.calls:
                    self._hits.append(now)
                    return
                sleep_for = self.period - (now - self._hits[0])
            if time.monotonic() > deadline:
                raise TimeoutError(f"Rate limit wait exceeded ({self.calls} calls / {self.period}s)")
            time.sleep(min(max(sleep_for, 0.05), 5))


NVD_LIMITER = RateLimiter(5, 30)
NVD_KEY_LIMITER = RateLimiter(50, 30)
VT_LIMITER = RateLimiter(4, 60)


def nvd_limiter() -> RateLimiter:
    from app.config import settings

    if settings.nvd_api_key.strip():
        return NVD_KEY_LIMITER
    return NVD_LIMITER
ABUSE_LIMITER = RateLimiter(1, 1.2)
OTX_LIMITER = RateLimiter(1, 1.2)
GREYNOISE_LIMITER = RateLimiter(1, 1.2)
SHODAN_LIMITER = RateLimiter(1, 1.2)
RANSOM_LIMITER = RateLimiter(1, 60)
TOR_LIMITER = RateLimiter(1, 15)
LOOKALIKE_LIMITER = RateLimiter(1, 2)
