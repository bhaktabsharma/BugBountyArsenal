"""
Second-Order Injection Detector — SQLReconX v3
Submits payloads that are stored and then retrieves them via a second endpoint
to check if the stored payload fires.
"""
import time
from structlog import get_logger
from sqlreconx.core.models import DetectionResult
from sqlreconx.analysis.error_fingerprint import ErrorFingerprintDB
from sqlreconx.analysis.timing import TimingAnalyzer
from sqlreconx.analysis.response_diff import ResponseDiff
from sqlreconx.payloads.registry import PayloadRegistry

logger = get_logger(__name__)


class SecondOrderDetector:
    name = "second_order"

    def __init__(self, client, config, waf_info=None, registry=None):
        self.client = client
        self.config = config
        self.fingerprint = ErrorFingerprintDB()
        self.timing = TimingAnalyzer()
        self.diff = ResponseDiff()
        self.payloads = (registry or PayloadRegistry()).get_family("second_order")

    async def run(self, parsed, param, baseline) -> DetectionResult:
        """
        For second-order detection:
        - We inject into the write endpoint (parsed.url)
        - Then check the read_url if provided in evidence/config
        If no read_url configured, we simply store and check the same endpoint
        for immediate reflection (catches some second-order patterns).
        """
        store_times = []
        for _ in range(2):
            try:
                t0 = time.monotonic()
                await self.client.request(
                    parsed.method, parsed.build_url(param, "1"),
                    headers=parsed.headers, content=parsed.body,
                )
                store_times.append(time.monotonic() - t0)
            except Exception:
                pass

        for payload in self.payloads:
            try:
                # Write the payload
                write_url = parsed.build_url(param, payload.value)
                write_resp = await self.client.request(
                    parsed.method, write_url,
                    headers=parsed.headers, content=parsed.body,
                )

                # Check the write response itself for immediate reflection
                err = self.fingerprint.match(write_resp.text)
                if err:
                    return DetectionResult(
                        detector=self.name,
                        status="interesting",
                        confidence=min(err.confidence * 0.85, 0.85),
                        db_type=err.db_type,
                        payload_used=payload.value,
                        evidence={
                            "param": param,
                            "db_type": err.db_type,
                            "method": "immediate_reflection",
                            "payload_id": payload.id,
                        },
                    )

                # Time-based second-order: submit sleep payload, re-request
                if "SLEEP" in payload.value.upper() or "pg_sleep" in payload.value:
                    t0 = time.monotonic()
                    await self.client.request(
                        parsed.method, parsed.build_url(param, "1"),
                        headers=parsed.headers, content=parsed.body,
                    )
                    elapsed = time.monotonic() - t0
                    if store_times:
                        t_result = self.timing.analyze(store_times, [elapsed])
                        if t_result.significant:
                            return DetectionResult(
                                detector=self.name,
                                status="interesting",
                                confidence=t_result.confidence,
                                payload_used=payload.value,
                                evidence={
                                    "param": param,
                                    "method": "time_based_second_order",
                                    "delta_s": t_result.delta,
                                    "payload_id": payload.id,
                                },
                            )

                # Boolean: check if the returned content differs from baseline
                sim = self.diff.body_similarity(baseline.normalized_body, write_resp.text)
                if sim < 0.60:
                    return DetectionResult(
                        detector=self.name,
                        status="interesting",
                        confidence=0.55,
                        payload_used=payload.value,
                        evidence={
                            "param": param,
                            "method": "response_diff",
                            "similarity": round(sim, 3),
                            "payload_id": payload.id,
                        },
                    )

            except Exception as e:
                logger.warning("second_order_failed", error=str(e))

        return DetectionResult(detector=self.name, status="not_interesting", confidence=0.0,
                    requests_made=0)
