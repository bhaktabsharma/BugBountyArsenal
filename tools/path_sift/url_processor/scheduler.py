"""
url_processor/scheduler.py – Adaptive scan scheduler.

Instead of processing URLs in file order, the scheduler:
  1. Groups URLs by host
  2. Scores each candidate by likelihood of being vulnerable
  3. Interleaves work across hosts (no single host monopolizes workers)
  4. Prioritizes high-value endpoints first for early detection

Priority tiers (higher = tested first):
  Tier 0: Confirmed high-score candidates (score >= 7)
  Tier 1: Download / export / attachment endpoints
  Tier 2: Preview / viewer / template endpoints
  Tier 3: File / document / resource endpoints
  Tier 4: Config / backup / log endpoints
  Tier 5: Everything else

Per-host queues prevent one slow host from blocking others.
"""
import re
import asyncio
import logging
from collections import defaultdict
from typing import Optional, AsyncIterator

from intelligence.scorer import score_candidate

logger = logging.getLogger(__name__)

# Endpoint path patterns mapped to priority tier
ENDPOINT_PATTERNS = [
    (0, re.compile(r"/(download|export|attach|file|fetch|get|serve|static|assets)", re.I)),
    (1, re.compile(r"/(view|preview|render|display|show|image|thumb|pdf)", re.I)),
    (2, re.compile(r"/(template|include|module|plugin|theme|locale|lang)", re.I)),
    (3, re.compile(r"/(doc|document|resource|report|backup|log|config|conf)", re.I)),
    (4, re.compile(r"/(api|v\d|rest|endpoint|data|stream|read|load)", re.I)),
]

# Parameter name patterns that increase priority
PARAM_PRIORITY_BOOST = re.compile(
    r"^(file|path|doc|page|template|include|resource|view|download|src|url|uri|dir)$",
    re.I,
)


def _endpoint_tier(url: str) -> int:
    """Return priority tier for a URL based on its path."""
    from urllib.parse import urlparse
    path = urlparse(url).path.lower()
    for tier, pattern in ENDPOINT_PATTERNS:
        if pattern.search(path):
            return tier
    return 5


def _candidate_priority(candidate) -> float:
    """
    Combined priority score for scheduling.
    Higher = tested sooner.
    """
    base = candidate.score or 0.0
    tier = _endpoint_tier(candidate.url)
    tier_bonus = max(0, 5 - tier) * 2.0  # tier 0 = +10, tier 5 = +0
    param_bonus = 3.0 if PARAM_PRIORITY_BOOST.match(candidate.param_name) else 0.0
    return base + tier_bonus + param_bonus


class HostQueue:
    """Per-host work queue with independent rate tracking."""

    def __init__(self, host: str, max_concurrency: int = 5):
        self.host = host
        self.queue: asyncio.Queue = asyncio.Queue()
        self.max_concurrency = max_concurrency
        self._active = 0
        self._completed = 0
        self._errors = 0
        self._rate_limited = 0
        self._lock = asyncio.Lock()

    async def put(self, item) -> None:
        await self.queue.put(item)

    async def get(self):
        return await self.queue.get()

    def task_done(self):
        self.queue.task_done()

    def empty(self) -> bool:
        return self.queue.empty()

    def size(self) -> int:
        return self.queue.qsize()

    async def record_error(self):
        async with self._lock:
            self._errors += 1
            # Auto-reduce concurrency on repeated errors
            if self._errors % 5 == 0 and self.max_concurrency > 1:
                self.max_concurrency = max(1, self.max_concurrency - 1)
                logger.debug(f"Host {self.host}: reduced concurrency to {self.max_concurrency}")

    async def record_rate_limit(self):
        async with self._lock:
            self._rate_limited += 1
            self.max_concurrency = max(1, self.max_concurrency - 1)
            logger.warning(f"Host {self.host}: rate limited, concurrency → {self.max_concurrency}")

    async def record_success(self):
        async with self._lock:
            self._completed += 1
            self._errors = max(0, self._errors - 1)  # Forgive past errors


class AdaptiveScheduler:
    """
    Distributes scan work across per-host queues.
    Yields candidates in priority order, interleaved across hosts.
    """

    def __init__(self, max_concurrency_per_host: int = 5):
        self.host_queues: dict[str, HostQueue] = {}
        self.max_concurrency = max_concurrency_per_host
        self._total_enqueued = 0
        self._total_processed = 0

    def _get_or_create_queue(self, host: str) -> HostQueue:
        if host not in self.host_queues:
            self.host_queues[host] = HostQueue(host, self.max_concurrency)
        return self.host_queues[host]

    def enqueue(self, candidate, host: str) -> None:
        """Add a candidate to its host queue."""
        q = self._get_or_create_queue(host)
        priority = -_candidate_priority(candidate)  # asyncio.PriorityQueue: lower = higher priority
        asyncio.get_event_loop().run_until_complete(q.put((priority, candidate)))
        self._total_enqueued += 1

    async def enqueue_async(self, candidate, host: str) -> None:
        q = self._get_or_create_queue(host)
        priority = -_candidate_priority(candidate)
        await q.put((priority, candidate))
        self._total_enqueued += 1

    def active_hosts(self) -> list[str]:
        return [h for h, q in self.host_queues.items() if not q.empty()]

    def total_pending(self) -> int:
        return sum(q.size() for q in self.host_queues.values())

    def host_stats(self) -> dict:
        return {
            host: {
                "pending": q.size(),
                "completed": q._completed,
                "errors": q._errors,
                "concurrency": q.max_concurrency,
            }
            for host, q in self.host_queues.items()
        }

    def stats(self) -> dict:
        return {
            "total_enqueued": self._total_enqueued,
            "total_pending": self.total_pending(),
            "active_hosts": len(self.active_hosts()),
            "hosts": self.host_stats(),
        }
