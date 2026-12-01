"""Token-bucket rate limiting with global + per-host concurrency control.

The original tool shipped a `rate_limit` config section (global_rps,
host_rps, concurrency, browser_concurrency) and a README section describing
"adaptive rate limiting" — but no code anywhere ever read those values.
Every scan ran fully unthrottled. This module makes the config real.
"""
import asyncio
import time
from collections import defaultdict
from ..config import RateLimitConfig


class TokenBucket:
    def __init__(self, rate_per_sec: float, burst: float | None = None):
        self.rate = max(rate_per_sec, 0.001)
        self.capacity = burst if burst is not None else max(self.rate, 1)
        self.tokens = self.capacity
        self.updated_at = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self):
        async with self._lock:
            while True:
                now = time.monotonic()
                elapsed = now - self.updated_at
                self.updated_at = now
                self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                wait = (1 - self.tokens) / self.rate
                await asyncio.sleep(wait)


class RateLimiter:
    """Global + per-host token buckets, plus a global concurrency semaphore.

    Also implements simple adaptive backoff: callers report 429/403
    responses via `report_throttled(host)`, which temporarily shrinks that
    host's effective rate (exponential, capped) until a clean response
    is seen again via `report_ok(host)`.
    """

    def __init__(self, config: RateLimitConfig, backoff_base: float = 1.0, backoff_max: float = 30.0):
        self.config = config
        self.global_bucket = TokenBucket(config.global_rps)
        self.host_buckets: dict[str, TokenBucket] = {}
        self.semaphore = asyncio.Semaphore(max(1, config.concurrency))
        self.browser_semaphore = asyncio.Semaphore(max(1, config.browser_concurrency))
        self._backoff: dict[str, float] = defaultdict(lambda: 0.0)
        self.backoff_base = backoff_base
        self.backoff_max = backoff_max

    def _bucket_for(self, host: str) -> TokenBucket:
        if host not in self.host_buckets:
            self.host_buckets[host] = TokenBucket(self.config.host_rps)
        return self.host_buckets[host]

    async def acquire(self, host: str):
        await self.semaphore.acquire()
        try:
            await self.global_bucket.acquire()
            await self._bucket_for(host).acquire()
            backoff = self._backoff.get(host, 0.0)
            if backoff:
                await asyncio.sleep(backoff)
        finally:
            self.semaphore.release()

    def report_throttled(self, host: str):
        current = self._backoff.get(host, 0.0)
        self._backoff[host] = min(self.backoff_max, max(self.backoff_base, current * 2 or self.backoff_base))

    def report_ok(self, host: str):
        if self._backoff.get(host):
            self._backoff[host] = max(0.0, self._backoff[host] / 2)
            if self._backoff[host] < 0.05:
                self._backoff[host] = 0.0
