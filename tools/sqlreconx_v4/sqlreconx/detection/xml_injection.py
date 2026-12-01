"""
XML Body Injection Detector — SQLReconX v3
Tests XML API parameters for SQL injection.
"""
import time
from structlog import get_logger
from sqlreconx.core.models import DetectionResult
from sqlreconx.analysis.error_fingerprint import ErrorFingerprintDB
from sqlreconx.analysis.timing import TimingAnalyzer
from sqlreconx.payloads.registry import PayloadRegistry

logger = get_logger(__name__)


class XmlInjectionDetector:
    name = "xml_injection"

    def __init__(self, client, config, waf_info=None, registry=None):
        self.client = client
        self.config = config
        self.fingerprint = ErrorFingerprintDB()
        self.timing = TimingAnalyzer()
        self.payloads = (registry or PayloadRegistry()).get_family("xml")

    async def run(self, parsed, param, baseline) -> DetectionResult:
        if not parsed.xml_body:
            return DetectionResult(detector=self.name, status="disabled", confidence=0.0)

        xml_headers = {**parsed.headers, "Content-Type": "application/xml"}
        baseline_times = []

        for _ in range(2):
            try:
                t0 = time.monotonic()
                await self.client.request(
                    "POST", parsed.url,
                    headers=xml_headers, content=parsed.xml_body.encode(),
                )
                baseline_times.append(time.monotonic() - t0)
            except Exception:
                pass

        for payload in self.payloads:
            try:
                body = parsed.build_xml_body(param, payload.value)
                if not body:
                    continue
                t0 = time.monotonic()
                resp = await self.client.request(
                    "POST", parsed.url, headers=xml_headers, content=body,
                )
                elapsed = time.monotonic() - t0

                err = self.fingerprint.match(resp.text)
                if err:
                    logger.info("xml_error_hit", param=param, db=err.db_type)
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
                        },
                    )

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
                            },
                        )

            except Exception as e:
                logger.warning("xml_injection_failed", error=str(e))

        return DetectionResult(detector=self.name, status="not_interesting", confidence=0.0,
                    requests_made=0)
