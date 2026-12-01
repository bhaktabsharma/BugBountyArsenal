"""
SQLReconX v4.1 — Time-Based Blind Detector

FIX: v4 collected only 2 test samples per payload, but TimingAnalyzer
requires MIN_TEST_SAMPLES=3 (returns reliable=False for fewer samples).
This meant time-based detection NEVER flagged anything as reliable.

FIX: requests_made was not tracked, so budget was consumed as 1 per detector.
"""
import time
from structlog import get_logger
from sqlreconx.core.models import DetectionResult
from sqlreconx.analysis.timing import TimingAnalyzer
from sqlreconx.payloads.registry import PayloadRegistry

logger = get_logger(__name__)

# Match TimingAnalyzer.MIN_BASELINE_SAMPLES and MIN_TEST_SAMPLES
BASELINE_SAMPLES = 4
TEST_SAMPLES = 3


class TimeBasedDetector:
    name = "time_based"

    def __init__(self, client, config, waf_info=None, registry=None):
        self.client = client
        self.config = config
        self.payloads = (registry or PayloadRegistry()).get_family("time")
        self.timing = TimingAnalyzer()
        self._requests = 0

    async def run(self, parsed, param, baseline) -> DetectionResult:
        if not baseline.stable:
            return DetectionResult(
                detector=self.name, status="unstable_target",
                confidence=0.0, requests_made=0,
            )

        self._requests = 0

        # Collect fresh baseline timing (separate from structural baseline)
        original_value = (parsed.params.get(param) or ["1"])[0]
        baseline_times = await self._collect(parsed, param, original_value, BASELINE_SAMPLES)

        if len(baseline_times) < TimingAnalyzer.MIN_BASELINE_SAMPLES:
            return DetectionResult(
                detector=self.name, status="not_interesting",
                confidence=0.0, requests_made=self._requests,
            )

        best_result = None
        best_payload = None

        for payload in self.payloads:
            # FIX: collect TEST_SAMPLES (3) not 2
            test_times = await self._collect(parsed, param, payload.value, TEST_SAMPLES)

            if len(test_times) < TimingAnalyzer.MIN_TEST_SAMPLES:
                continue

            result = self.timing.analyze(baseline_times, test_times)

            if not result.reliable:
                logger.debug("time_unreliable", param=param, note=result.note)
                continue

            if result.significant:
                # Require a second confirmation pass before returning
                confirm_times = await self._collect(parsed, param, payload.value, TEST_SAMPLES)
                confirm_result = self.timing.analyze(baseline_times, confirm_times)

                if confirm_result.significant:
                    logger.info("time_based_confirmed", param=param,
                                delta=result.delta, payload=payload.id)
                    # Average confidence across both passes
                    avg_conf = (result.confidence + confirm_result.confidence) / 2
                    return DetectionResult(
                        detector=self.name,
                        status="interesting",
                        confidence=round(min(avg_conf, 0.88), 3),
                        db_type=payload.database if payload.database != "any" else "unknown",
                        payload_used=payload.value,
                        evidence={
                            "baseline_median_s": result.baseline_median,
                            "test_median_s": result.test_median,
                            "delta_s": result.delta,
                            "baseline_stdev_s": result.baseline_stdev,
                            "jitter_coefficient": result.jitter_coefficient,
                            "payload_id": payload.id,
                            "database_hint": payload.database,
                            "confirmed_delta_s": confirm_result.delta,
                        },
                        requests_made=self._requests,
                    )

        return DetectionResult(
            detector=self.name, status="not_interesting",
            confidence=0.0, requests_made=self._requests,
        )

    async def _collect(self, parsed, param, value, count):
        times = []
        for _ in range(count):
            try:
                start = time.monotonic()
                await self.client.request(
                    parsed.method,
                    parsed.build_url(param, value),
                    headers=parsed.headers,
                    content=parsed.body,
                )
                times.append(time.monotonic() - start)
                self._requests += 1
            except Exception:
                self._requests += 1  # Failed requests still consume budget
        return times
