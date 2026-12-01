from typing import List, Callable, Awaitable, Optional
from datetime import datetime, timezone
from .models import TestCase, FindingState, TERMINAL_STATES
import logging

logger = logging.getLogger(__name__)


class Pipeline:
    def __init__(self, steps: List[Callable[[TestCase], Awaitable[None]]],
                 pause_checker: Optional[Callable[[], Awaitable[bool]]] = None):
        """`pause_checker`, if given, is awaited before *every* step
        (including the first). This is what makes pause/cancel actually
        interrupt a candidate that's already mid-pipeline — checking only
        once at dispatch time meant a scan with candidate count <= the
        engine's concurrency limit would have every candidate already past
        that single check within milliseconds of starting, making
        pause/cancel silently do nothing until the *next* scan invocation."""
        self.steps = steps
        self.pause_checker = pause_checker

    async def run(self, test_case: TestCase) -> None:
        for step in self.steps:
            if self.pause_checker and await self.pause_checker():
                test_case.evidence["paused_mid_pipeline"] = True
                break
            try:
                await step(test_case)
            except Exception as e:
                logger.error(f"Step '{getattr(step, '__name__', step)}' failed for test case {test_case.id} "
                              f"({test_case.target.url} param={test_case.parameter}): {e}")
                test_case.state = FindingState.NEEDS_MANUAL_REVIEW
                test_case.evidence["pipeline_error"] = str(e)
                break
            if test_case.state in TERMINAL_STATES:
                break
        test_case.finished_at = datetime.now(timezone.utc)
