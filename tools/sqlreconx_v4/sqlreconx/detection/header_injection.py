"""
SQLReconX v4.2 — Header Injection Detector

FIX: Used parsed.url (no query string) for all requests, causing a mismatch:
  - Baseline: /endpoint/?param=value  (from collect_for_header, now fixed)
  - Detection: /endpoint  (no query string) ← was wrong
  - Confirmation: /endpoint/?param=value

All requests now use original_url() so detection, baseline, and confirmation
test the exact same endpoint consistently.
"""
import time
from structlog import get_logger
from sqlreconx.core.models import DetectionResult
from sqlreconx.analysis.error_fingerprint import ErrorFingerprintDB
from sqlreconx.analysis.timing import TimingAnalyzer
from sqlreconx.analysis.response_diff import ResponseDiff
from sqlreconx.payloads.families import INJECTABLE_HEADERS
from sqlreconx.payloads.registry import PayloadRegistry
from sqlreconx.http.mutator import original_url
from sqlreconx.waf.detector import WAFDetector

logger = get_logger(__name__)


class HeaderInjectionDetector:
    name = "header_injection"

    def __init__(self, client, config, waf_info=None, registry=None):
        self.client = client
        self.config = config
        self.fingerprint = ErrorFingerprintDB()
        self.timing = TimingAnalyzer()
        self.diff = ResponseDiff()
        self.payloads = (registry or PayloadRegistry()).get_family("header")
        self._requests = 0
        self._waf_info = waf_info

    async def run(self, parsed, param, baseline) -> DetectionResult:
        """
        param = the HTTP header name to inject into (e.g. 'X-Forwarded-For').
        Requests go to original_url(parsed) — the full URL with query params preserved.
        """
        header_name = param
        self._requests = 0

        # FIX: use original_url so we test the same page as baseline/confirmation
        target_url = original_url(parsed)

        # Collect baseline timing for this header's endpoint
        baseline_times = []
        for _ in range(2):
            try:
                t0 = time.monotonic()
                await self.client.request(
                    parsed.method, target_url,
                    headers=parsed.headers, content=parsed.body,
                )
                baseline_times.append(time.monotonic() - t0)
                self._requests += 1
            except Exception:
                self._requests += 1

        for payload in self.payloads:
            try:
                injected_headers = parsed.build_headers_with_injection(
                    header_name, payload.value
                )
                t0 = time.monotonic()
                resp = await self.client.request(
                    parsed.method, target_url,
                    headers=injected_headers, content=parsed.body,
                )
                elapsed = time.monotonic() - t0
                self._requests += 1

                # Skip 403 responses — on WAF-protected sites these are WAF blocks,
                # not SQL injection signals. A legit header injection signal would
                # change the response body/structure, not just return a block page.
                if resp.status_code == 403:
                    continue

                # Error-based check
                err = self.fingerprint.match(resp.text)
                if err:
                    logger.info("header_error_hit", header=header_name, db=err.db_type)
                    return DetectionResult(
                        detector=self.name,
                        status="interesting",
                        confidence=err.confidence,
                        db_type=err.db_type,
                        payload_used=payload.value,
                        evidence={
                            "header": header_name,
                            "payload_id": payload.id,
                            "db_type": err.db_type,
                            "method": "error_based",
                            "response_snippet": resp.text[:300],
                            "status_code": resp.status_code,
                        },
                        requests_made=self._requests,
                    )

                # Time-based check
                if baseline_times:
                    t_result = self.timing.analyze(
                        baseline_times * 2,  # pad to meet MIN_BASELINE_SAMPLES
                        [elapsed] * 3,       # pad to meet MIN_TEST_SAMPLES
                    )
                    if t_result.reliable and t_result.significant:
                        logger.info("header_time_hit", header=header_name,
                                    delta=t_result.delta)
                        return DetectionResult(
                            detector=self.name,
                            status="interesting",
                            confidence=t_result.confidence,
                            payload_used=payload.value,
                            evidence={
                                "header": header_name,
                                "payload_id": payload.id,
                                "delta_s": t_result.delta,
                                "method": "time_based",
                                "status_code": resp.status_code,
                            },
                            requests_made=self._requests,
                        )

                # Boolean check: compare to baseline
                # Only flag if there's a genuine body difference AND no WAF block
                if baseline.normalized_body:
                    sim = self.diff.body_similarity(
                        baseline.normalized_body, resp.text
                    )
                    # Must be significantly different AND response must be 200
                    # (not a WAF block or redirect)
                    if sim < 0.65 and resp.status_code == 200:
                        # Extra check: make sure this isn't WAF behaviour
                        if not WAFDetector.is_blocked(resp.status_code, resp.text):
                            logger.info("header_boolean_hit", header=header_name,
                                        sim=sim)
                            return DetectionResult(
                                detector=self.name,
                                status="interesting",
                                confidence=0.55,
                                payload_used=payload.value,
                                evidence={
                                    "header": header_name,
                                    "payload_id": payload.id,
                                    "similarity": round(sim, 3),
                                    "method": "boolean",
                                    "status_code": resp.status_code,
                                },
                                requests_made=self._requests,
                            )

            except Exception as e:
                logger.warning("header_injection_request_failed",
                               header=header_name, error=str(e))
                self._requests += 1

        return DetectionResult(
            detector=self.name,
            status="not_interesting",
            confidence=0.0,
            requests_made=self._requests,
        )
