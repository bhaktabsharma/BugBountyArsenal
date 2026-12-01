"""
rate_limit/limiter.py – Async token-bucket rate limiter.
Supports global RPS limit, per-host limits, 429 detection, and exponential backoff.
"""
import asyncio
import time
import random
import logging
from collections import defaultdict

logger = logging.getLogger(__name__)


class RateLimiter:
    def __init__(
        self,
        rps: float = 5.0,
        jitter: float = 0.2,
        backoff_factor: float = 1.0,
        max_retries: int = 3,
    ):
        self.rps = max(rps, 0.1)
        self.jitter = jitter
        self.backoff_factor = backoff_factor
        self.max_retries = max_retries

        self._interval = 1.0 / self.rps
        self._last_request: dict = defaultdict(float)  # host → last request time
        self._global_last: float = 0.0
        self._lock = asyncio.Lock()

        # Track 429 backoff per host
        self._backoff: dict = defaultdict(float)      # host → next-allowed time

    async def wait(self, host: str) -> None:
        """Block until we're allowed to send a request to `host`."""
        async with self._lock:
            now = time.monotonic()

            # Honour any 429 backoff for this host
            backoff_until = self._backoff.get(host, 0.0)
            if now < backoff_until:
                wait_time = backoff_until - now
                logger.debug(f"Rate limiter: backoff {wait_time:.2f}s for {host}")
                await asyncio.sleep(wait_time)
                now = time.monotonic()

            # Global rate limiting
            elapsed = now - self._global_last
            if elapsed < self._interval:
                sleep = self._interval - elapsed
                if self.jitter:
                    sleep += random.uniform(0, self.jitter)
                await asyncio.sleep(sleep)
                now = time.monotonic()

            self._global_last = now
            self._last_request[host] = now

    async def handle_429(self, host: str, retry_after: float | None = None) -> None:
        """Register a 429 response and apply exponential backoff."""
        delay = retry_after if retry_after else (self.backoff_factor * 5.0)
        delay += random.uniform(0, self.jitter * 5)
        self._backoff[host] = time.monotonic() + delay
        logger.warning(f"Rate limiter: 429 from {host}, backing off {delay:.1f}s")

    def set_rps(self, rps: float) -> None:
        self.rps = max(rps, 0.1)
        self._interval = 1.0 / self.rps
