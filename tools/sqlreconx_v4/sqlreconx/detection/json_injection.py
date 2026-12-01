"""
JSON Body Injection Detector — SQLReconX v3
Tests JSON API parameters for SQL injection.
"""
import time
from structlog import get_logger
from sqlreconx.core.models import DetectionResult
from sqlreconx.analysis.error_fingerprint import ErrorFingerprintDB
from sqlreconx.analysis.timing import TimingAnalyzer
from sqlreconx.analysis.response_diff import ResponseDiff
from sqlreconx.payloads.registry import PayloadRegistry

logger = get_logger(__name__)


class JsonInjectionDetector:
    name = "json_injection"

    def __init__(self, client, config, waf_info=None, registry=None):
        self.client = client
        self.config = config
        self.fingerprint = ErrorFingerprintDB()
        self.timing = TimingAnalyzer()
        self.diff = ResponseDiff()
        self.payloads = (registry or PayloadRegistry()).get_family("json")

    async def run(self, parsed, param, baseline) -> DetectionResult:
        if not parsed.json_body:
            return DetectionResult(detector=self.name, status="disabled", confidence=0.0)

        json_headers = {**parsed.headers, "Content-Type": "application/json"}
        baseline_times = []

        # Collect baseline timing
        for _ in range(2):
            try:
                t0 = time.monotonic()
                await self.client.request(
                    "POST", parsed.url,
                    headers=json_headers,
                    content=parsed.build_json_body(param, str(parsed.json_body.get(param, "1"))),
                )
                baseline_times.append(time.monotonic() - t0)
            except Exception:
                pass

        for payload in self.payloads:
            try:
                body = parsed.build_json_body(param, payload.value)
                t0 = time.monotonic()
                resp = await self.client.request(
                    "POST", parsed.url, headers=json_headers, content=body,
                )
                elapsed = time.monotonic() - t0

                # Error-based
                err = self.fingerprint.match(resp.text)
                if err:
                    logger.info("json_error_hit", param=param, db=err.db_type)
                    return DetectionResult(
                        detector=self.name,
                        status="interesting",
                        confidence=err.confidence,
                        db_type=err.db_type,
                        payload_used=payload.value,
                        evidence={
                            "param": param,
                            "db_type": err.db_type,
                            "method": "error_based",
                            "payload_id": payload.id,
                            "response_snippet": resp.text[:300],
                        },
                    )

                # Time-based
                if baseline_times:
                    t_result = self.timing.analyze(baseline_times, [elapsed])
                    if t_result.significant:
                        return DetectionResult(
                            detector=self.name,
                            status="interesting",
                            confidence=t_result.confidence,
                            payload_used=payload.value,
                            evidence={
                                "param": param,
                                "delta_s": t_result.delta,
                                "method": "time_based",
                                "payload_id": payload.id,
                            },
                        )

            except Exception as e:
                logger.warning("json_injection_failed", error=str(e))

        return DetectionResult(detector=self.name, status="not_interesting", confidence=0.0,
                    requests_made=0)
