"""
workers/pool.py – Adaptive worker pool with per-host concurrency control.

Key behaviors:
  - Each host has an independent semaphore
  - Concurrency increases when responses are fast with no errors
  - Concurrency decreases on 429 / WAF / connection errors
  - Global semaphore caps total concurrent requests across all hosts
  - Workers never starve: round-robin across host queues
"""
import asyncio
import time
import logging
from collections import defaultdict
from typing import Optional, Callable, Awaitable

logger = logging.getLogger(__name__)


class AdaptiveSemaphore:
    """
    A semaphore that automatically adjusts its limit based on feedback.
    Grows when utilization is high and no errors.
    Shrinks on 429s, timeouts, or connection errors.
    """

    def __init__(self, initial: int = 5, min_limit: int = 1, max_limit: int = 50):
        self._limit = initial
        self.min_limit = min_limit
        self.max_limit = max_limit
        self._sem = asyncio.Semaphore(initial)
        self._active = 0
        self._errors_recent = 0
        self._success_recent = 0
        self._last_adjust = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self):
        await self._sem.acquire()
        self._active += 1

    def release(self):
        self._active -= 1
        self._sem.release()

    async def __aenter__(self):
        await self.acquire()
        return self

    async def __aexit__(self, *args):
        self.release()

    async def report_success(self, elapsed: float):
        self._success_recent += 1
        await self._maybe_adjust()

    async def report_error(self, is_429: bool = False):
        self._errors_recent += 1
        async with self._lock:
            if is_429:
                # Aggressive shrink on rate limiting
                new_limit = max(self.min_limit, self._limit - 2)
            else:
                new_limit = max(self.min_limit, self._limit - 1)
            if new_limit < self._limit:
                self._limit = new_limit
                # Rebuild semaphore at new limit
                self._sem = asyncio.Semaphore(self._limit)
                logger.debug(f"Concurrency → {self._limit} (error)")

    async def _maybe_adjust(self):
        """Periodically auto-tune concurrency upward if things are going well."""
        now = time.monotonic()
        if now - self._last_adjust < 5.0:   # Check at most every 5s
            return
        async with self._lock:
            self._last_adjust = now
            if self._errors_recent == 0 and self._success_recent >= 10:
                new_limit = min(self.max_limit, self._limit + 1)
                if new_limit > self._limit:
                    self._limit = new_limit
                    self._sem = asyncio.Semaphore(self._limit)
                    logger.debug(f"Concurrency → {self._limit} (auto-increase)")
            # Reset counters
            self._errors_recent = 0
            self._success_recent = 0

    @property
    def current_limit(self) -> int:
        return self._limit

    @property
    def active(self) -> int:
        return self._active


class WorkerPool:
    """
    Manages a pool of async workers that process candidates from host queues.
    Workers are distributed across hosts to prevent any single host from
    monopolizing all workers.
    """

    def __init__(
        self,
        global_concurrency: int = 20,
        per_host_concurrency: int = 5,
    ):
        self.global_sem = AdaptiveSemaphore(
            initial=global_concurrency,
            min_limit=1,
            max_limit=global_concurrency * 3,
        )
        self._host_sems: dict[str, AdaptiveSemaphore] = {}
        self._per_host_concurrency = per_host_concurrency
        self._tasks_completed = 0
        self._tasks_failed = 0
        self._total_elapsed = 0.0

    def _host_sem(self, host: str) -> AdaptiveSemaphore:
        if host not in self._host_sems:
            self._host_sems[host] = AdaptiveSemaphore(
                initial=self._per_host_concurrency,
                min_limit=1,
                max_limit=self._per_host_concurrency * 4,
            )
        return self._host_sems[host]

    async def run_with_limits(
        self,
        host: str,
        coro_fn: Callable[[], Awaitable],
    ) -> bool:
        """
        Execute coro_fn under both global and per-host concurrency limits.
        Returns True on success, False on failure.
        Updates adaptive limits based on outcome.
        """
        host_sem = self._host_sem(host)
        start = time.monotonic()

        async with self.global_sem:
            async with host_sem:
                try:
                    await coro_fn()
                    elapsed = time.monotonic() - start
                    self._tasks_completed += 1
                    self._total_elapsed += elapsed
                    await self.global_sem.report_success(elapsed)
                    await host_sem.report_success(elapsed)
                    return True
                except Exception as exc:
                    elapsed = time.monotonic() - start
                    self._tasks_failed += 1
                    is_429 = "429" in str(exc) or "Too Many" in str(exc)
                    await self.global_sem.report_error(is_429=is_429)
                    await host_sem.report_error(is_429=is_429)
                    logger.debug(f"Worker error [{host}]: {exc}")
                    return False

    def stats(self) -> dict:
        avg_latency = (
            self._total_elapsed / self._tasks_completed
            if self._tasks_completed > 0 else 0.0
        )
        return {
            "tasks_completed": self._tasks_completed,
            "tasks_failed": self._tasks_failed,
            "global_concurrency": self.global_sem.current_limit,
            "global_active": self.global_sem.active,
            "avg_latency_ms": round(avg_latency * 1000, 1),
            "hosts": {
                host: {
                    "concurrency": sem.current_limit,
                    "active": sem.active,
                }
                for host, sem in self._host_sems.items()
            },
        }
