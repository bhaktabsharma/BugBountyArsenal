import pytest
from xssscanner.core.models import (
    Target, ParamLocation, TestCase, FindingState, candidate_identity,
)
from xssscanner.core.pipeline import Pipeline


def test_candidate_identity_ignores_query_values():
    a = candidate_identity("GET", "https://example.test/search?q=1", "q", ParamLocation.QUERY)
    b = candidate_identity("GET", "https://example.test/search?q=2", "q", ParamLocation.QUERY)
    assert a == b


def test_candidate_identity_distinguishes_parameter():
    a = candidate_identity("GET", "https://example.test/search?q=1", "q", ParamLocation.QUERY)
    b = candidate_identity("GET", "https://example.test/search?q=1", "id", ParamLocation.QUERY)
    assert a != b


def test_candidate_identity_distinguishes_method():
    a = candidate_identity("GET", "https://example.test/x", "q", ParamLocation.QUERY)
    b = candidate_identity("POST", "https://example.test/x", "q", ParamLocation.QUERY)
    assert a != b


def test_candidate_identity_distinguishes_location():
    a = candidate_identity("POST", "https://example.test/x", "q", ParamLocation.QUERY)
    b = candidate_identity("POST", "https://example.test/x", "q", ParamLocation.FORM)
    assert a != b


def _tc() -> TestCase:
    return TestCase(id=1, scan_id="scan-1", target=Target(url="https://example.test/x?q=1"), parameter="q")


@pytest.mark.asyncio
async def test_pipeline_runs_all_steps_when_never_paused():
    calls = []

    async def step1(tc):
        calls.append("step1")

    async def step2(tc):
        calls.append("step2")

    async def never_paused():
        return False

    pipeline = Pipeline([step1, step2], pause_checker=never_paused)
    tc = _tc()
    await pipeline.run(tc)
    assert calls == ["step1", "step2"]
    assert "paused_mid_pipeline" not in tc.evidence


@pytest.mark.asyncio
async def test_pipeline_stops_before_next_step_when_paused():
    """Regression test: the pause_checker must be awaited before *every*
    step, not just once before the whole pipeline — otherwise a scan whose
    candidate count fits inside the concurrency window has every candidate
    already past a single dispatch-time check within milliseconds, and
    pause/cancel silently does nothing until the next scan invocation."""
    calls = []

    async def step1(tc):
        calls.append("step1")

    async def step2(tc):
        calls.append("step2")

    pause_after_first = {"count": 0}

    async def pause_after_one_step():
        pause_after_first["count"] += 1
        return pause_after_first["count"] > 1

    pipeline = Pipeline([step1, step2], pause_checker=pause_after_one_step)
    tc = _tc()
    await pipeline.run(tc)
    assert calls == ["step1"]  # step2 never ran
    assert tc.evidence.get("paused_mid_pipeline") is True


@pytest.mark.asyncio
async def test_pipeline_still_stops_on_terminal_state():
    async def step1(tc):
        tc.state = FindingState.FALSE_POSITIVE

    async def step2(tc):
        raise AssertionError("should never run — step1 reached a terminal state")

    async def never_paused():
        return False

    pipeline = Pipeline([step1, step2], pause_checker=never_paused)
    tc = _tc()
    await pipeline.run(tc)
    assert tc.state == FindingState.FALSE_POSITIVE
