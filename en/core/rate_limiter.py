"""
core/rate_limiter.py

Request rate limiter. Many bug bounty programs state a hard cap on req/s in
their policy (e.g. "no more than 5 requests per second"). Exceeding that cap
can:
1) get your account banned
2) in the worst case, look like a real DoS attack and cause legal trouble

This class is a simple token bucket used by all hunters.
"""

from __future__ import annotations
import time
import threading


class RateLimiter:
    def __init__(self, requests_per_second: float = 5.0):
        if not 0.01 <= requests_per_second <= 1000:
            raise ValueError(
                f"requests_per_second must be between 0.01 and 1000, got: {requests_per_second}"
            )
        self.min_interval = 1.0 / requests_per_second
        self._lock = threading.Lock()
        self._last_call = 0.0

    def wait(self):
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_call
            sleep_for = self.min_interval - elapsed
            if sleep_for > 0:
                time.sleep(sleep_for)
            self._last_call = time.monotonic()
