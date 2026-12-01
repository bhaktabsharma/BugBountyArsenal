"""
SQLReconX v4 — Async-Safe Token Bucket Rate Limiter

v3 BUGS FIXED:
  - Race condition: concurrent tasks shared global_last without locks
  - No handling of 429/5xx adaptive backoff
  - No Retry-After header support
  - No cooldown / recovery state
"""
from __future__ import annotations
import asyncio
import time
from collections import defaultdict
from urllib.parse import urlparse
from structlog import get_logger

logger = get_logger(__name__)


class TokenBucket:
    """Thread-safe async token bucket for a single rate limit domain."""

    def __init__(self, rate: float, burst: float = 1.0):
        self._rate = rate            # tokens per second
        self._tokens = burst
        self._burst = burst
        self._last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self, tokens: float = 1.0):
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_refill
            self._tokens = min(self._burst, self._tokens + elapsed * self._rate)
            self._last_refill = now

            if self._tokens >= tokens:
                self._tokens -= tokens
                return

            # Wait until we have enough tokens
            wait = (tokens - self._tokens) / self._rate
            self._tokens = 0
            await asyncio.sleep(wait)


class AdaptiveRateLimiter:
    """
    Global + per-host token bucket limiter with adaptive backoff.
    Handles 429, 5xx, connection failures gracefully.
    """

    def __init__(self, config):
        rl = config.rate_limit
        self._global_bucket = TokenBucket(rate=rl.global_rps, burst=max(rl.global_rps, 1.0))
        self._host_buckets: dict[str, TokenBucket] = {}
        self._host_rps = rl.host_rps
        self._config = rl

        # Error counters per host
        self._error_counts: dict[str, int] = defaultdict(int)
        self._in_cooldown: dict[str, float] = {}   # host -> resume_at monotonic time
        self._lock = asyncio.Lock()

    def _host(self, url: str) -> str:
        return urlparse(url).hostname or url

    async def _get_host_bucket(self, host: str) -> TokenBucket:
        async with self._lock:
            if host not in self._host_buckets:
                self._host_buckets[host] = TokenBucket(
                    rate=self._host_rps,
                    burst=max(self._host_rps, 1.0),
                )
            return self._host_buckets[host]

    async def acquire(self, url: str):
        """Acquire rate limit token. Will sleep until ready."""
        host = self._host(url)

        # Check cooldown
        resume_at = self._in_cooldown.get(host, 0)
        now = time.monotonic()
        if resume_at > now:
            wait = resume_at - now
            logger.debug("rate_limit_cooldown", host=host, wait_s=round(wait, 2))
            await asyncio.sleep(wait)

        # Global bucket
        await self._global_bucket.acquire()
        # Per-host bucket
        bucket = await self._get_host_bucket(host)
        await bucket.acquire()

    async def on_response(self, url: str, status_code: int, retry_after: str = None):
        """Called after receiving a response to adjust future rate."""
        host = self._host(url)

        if status_code == 429:
            # Respect Retry-After if present
            if retry_after:
                try:
                    wait = float(retry_after)
                except ValueError:
                    wait = self._config.cooldown_seconds
            else:
                # Exponential backoff: double per consecutive 429
                count = self._error_counts[host]
                wait = min(self._config.cooldown_seconds * (2 ** count),
                           self._config.max_backoff_seconds)

            self._error_counts[host] += 1
            self._in_cooldown[host] = time.monotonic() + wait
            logger.warning("rate_limited_429", host=host, cooldown_s=round(wait, 1))

        elif status_code >= 500:
            if self._config.backoff_on_5xx:
                count = self._error_counts[host]
                wait = min(2.0 * (2 ** count), self._config.max_backoff_seconds)
                self._error_counts[host] += 1
                self._in_cooldown[host] = time.monotonic() + wait
                logger.warning("server_error_backoff", host=host, status=status_code,
                               cooldown_s=round(wait, 1))

        elif 200 <= status_code < 400:
            # Successful response - reset error count
            if host in self._error_counts:
                self._error_counts[host] = 0
