"""
budget/tracker.py – Request budget enforcement.

Every real HTTP request MUST call consume() before being sent.
If the budget is exhausted, the caller should stop immediately.
No detector can bypass this tracker.
"""
import asyncio
from collections import defaultdict
from typing import Optional
import logging

logger = logging.getLogger(__name__)


class BudgetTracker:
    def __init__(
        self,
        max_total: int = 2000,
        max_per_candidate: int = 50,
        max_per_host: int = 500,
    ):
        self.max_total = max_total
        self.max_per_candidate = max_per_candidate
        self.max_per_host = max_per_host

        self._total: int = 0
        self._per_candidate: dict = defaultdict(int)
        self._per_host: dict = defaultdict(int)
        self._lock = asyncio.Lock()

    async def consume(
        self,
        candidate_id: str,
        host: str,
        count: int = 1,
    ) -> bool:
        """
        Attempt to consume `count` requests from the budget.
        Returns True if the budget was available and consumed.
        Returns False if any limit would be exceeded — caller must stop.
        """
        async with self._lock:
            if self._total + count > self.max_total:
                logger.warning(
                    f"Global budget exhausted ({self._total}/{self.max_total})"
                )
                return False

            if self._per_candidate[candidate_id] + count > self.max_per_candidate:
                logger.debug(
                    f"Candidate budget exhausted for {candidate_id} "
                    f"({self._per_candidate[candidate_id]}/{self.max_per_candidate})"
                )
                return False

            if self._per_host[host] + count > self.max_per_host:
                logger.debug(
                    f"Host budget exhausted for {host} "
                    f"({self._per_host[host]}/{self.max_per_host})"
                )
                return False

            self._total += count
            self._per_candidate[candidate_id] += count
            self._per_host[host] += count
            return True

    def total_used(self) -> int:
        return self._total

    def candidate_used(self, candidate_id: str) -> int:
        return self._per_candidate.get(candidate_id, 0)

    def host_used(self, host: str) -> int:
        return self._per_host.get(host, 0)

    def remaining(self) -> int:
        return max(0, self.max_total - self._total)

    def stats(self) -> dict:
        return {
            "total_used": self._total,
            "total_budget": self.max_total,
            "remaining": self.remaining(),
            "hosts": dict(self._per_host),
        }
