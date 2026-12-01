"""
SQLReconX v4 — Request Budget Manager

v3 BUG FIXED:
  - max_per_param was set to `config.detection` (a DetectionConfig object, not int)
  - is_exhausted() comparison would raise TypeError or always return False

v4 IMPROVEMENTS:
  - Tracks actual HTTP requests consumed, not just detector invocations
  - Per-stage budgets (baseline, detection, confirmation, verification)
  - Hard cap per candidate
  - Thread-safe with asyncio.Lock
"""
from __future__ import annotations
import asyncio
from dataclasses import dataclass, field
from typing import Dict, Optional
from structlog import get_logger

logger = get_logger(__name__)


@dataclass
class CandidateBudget:
    candidate_id: str
    baseline_limit: int
    detection_limit: int
    confirmation_limit: int
    verification_limit: int
    global_limit: int

    baseline_used: int = 0
    detection_used: int = 0
    confirmation_used: int = 0
    verification_used: int = 0
    total_used: int = 0

    def consume(self, stage: str, amount: int = 1) -> bool:
        """
        Consume `amount` requests from `stage` budget.
        Returns True if budget allows the request, False if exhausted.
        """
        if self.total_used + amount > self.global_limit:
            logger.warning("global_budget_exhausted",
                           candidate=self.candidate_id, total=self.total_used)
            return False

        stage_used = getattr(self, f"{stage}_used", 0)
        stage_limit = getattr(self, f"{stage}_limit", 0)

        if stage_used + amount > stage_limit:
            logger.debug("stage_budget_exhausted",
                         candidate=self.candidate_id, stage=stage,
                         used=stage_used, limit=stage_limit)
            return False

        setattr(self, f"{stage}_used", stage_used + amount)
        self.total_used += amount
        return True

    def remaining(self, stage: str) -> int:
        stage_used = getattr(self, f"{stage}_used", 0)
        stage_limit = getattr(self, f"{stage}_limit", 0)
        global_remaining = self.global_limit - self.total_used
        return min(stage_limit - stage_used, global_remaining)

    def is_exhausted(self, stage: Optional[str] = None) -> bool:
        if self.total_used >= self.global_limit:
            return True
        if stage:
            return self.remaining(stage) <= 0
        return False


class BudgetManager:
    """
    Manages per-candidate request budgets across all scan stages.
    Uses asyncio.Lock for safe concurrent access.
    """

    def __init__(self, config):
        bc = config.budgets
        self._baseline_limit = bc.baseline_requests
        self._detection_limit = bc.detection_requests
        self._confirmation_limit = bc.confirmation_requests
        self._verification_limit = bc.verification_requests
        self._global_limit = bc.global_max_per_candidate
        self._budgets: Dict[str, CandidateBudget] = {}
        self._lock = asyncio.Lock()

    async def get(self, candidate_id: str) -> CandidateBudget:
        async with self._lock:
            if candidate_id not in self._budgets:
                self._budgets[candidate_id] = CandidateBudget(
                    candidate_id=candidate_id,
                    baseline_limit=self._baseline_limit,
                    detection_limit=self._detection_limit,
                    confirmation_limit=self._confirmation_limit,
                    verification_limit=self._verification_limit,
                    global_limit=self._global_limit,
                )
            return self._budgets[candidate_id]

    async def consume(self, candidate_id: str, stage: str, amount: int = 1) -> bool:
        budget = await self.get(candidate_id)
        async with self._lock:
            return budget.consume(stage, amount)

    async def is_exhausted(self, candidate_id: str, stage: Optional[str] = None) -> bool:
        budget = await self.get(candidate_id)
        return budget.is_exhausted(stage)

    async def summary(self) -> dict:
        async with self._lock:
            return {
                cid: {
                    "total_used": b.total_used,
                    "global_limit": b.global_limit,
                    "stages": {
                        "baseline": f"{b.baseline_used}/{b.baseline_limit}",
                        "detection": f"{b.detection_used}/{b.detection_limit}",
                        "confirmation": f"{b.confirmation_used}/{b.confirmation_limit}",
                        "verification": f"{b.verification_used}/{b.verification_limit}",
                    }
                }
                for cid, b in self._budgets.items()
            }
