"""
SQLReconX v4.1 — Error-Based SQL Injection Detector

IMPROVEMENTS:
  - Tracks requests_made exactly
  - Stores response_snippet + status_code in evidence for FP engine
    (FP engine previously had to make an extra HTTP request just to get this)
  - Baseline comparison: only flags if error text was NOT in baseline
  - Avoids generic "SQL" string matches (uses ErrorFingerprintDB patterns)
  - Tries both single-quote and comment variants before giving up
"""
import asyncio
from structlog import get_logger
from sqlreconx.core.models import DetectionResult
from sqlreconx.analysis.error_fingerprint import ErrorFingerprintDB
from sqlreconx.payloads.registry import PayloadRegistry

logger = get_logger(__name__)

MAX_SNIPPET_LEN = 400


class ErrorBasedDetector:
    name = "error_based"

    def __init__(self, client, config, waf_info=None, registry=None):
        self.client = client
        self.config = config
        self.payloads = (registry or PayloadRegistry()).get_family("error")
        self.fingerprint = ErrorFingerprintDB()
        self._requests = 0

    async def run(self, parsed, param, baseline) -> DetectionResult:
        self._requests = 0

        # Pre-check: if the baseline already contains a SQL error pattern,
        # the endpoint is broken or leaking errors — don't count as SQLi
        if self.fingerprint.match(baseline.normalized_body or ""):
            return DetectionResult(
                detector=self.name,
                status="not_interesting",
                confidence=0.0,
                requests_made=0,
                evidence={"skipped_reason": "error_in_baseline"},
            )

        for payload in self.payloads:
            try:
                url = parsed.build_url(param, payload.value)
                resp = await self.client.request(
                    parsed.method, url,
                    headers=parsed.headers,
                    content=parsed.body,
                )
                self._requests += 1

                match = self.fingerprint.match(resp.text)
                if match:
                    # Extra sanity: error must NOT appear in baseline
                    baseline_match = self.fingerprint.match(baseline.normalized_body or "")
                    if baseline_match and baseline_match.db_type == match.db_type:
                        continue  # Same error already in baseline — skip

                    snippet = resp.text[:MAX_SNIPPET_LEN]
                    logger.info("error_based_hit", param=param,
                                db=match.db_type, payload=payload.id)
                    return DetectionResult(
                        detector=self.name,
                        status="interesting",
                        confidence=match.confidence,
                        db_type=match.db_type,
                        payload_used=payload.value,
                        evidence={
                            "error_db": match.db_type,
                            "payload_id": payload.id,
                            "matched_pattern": match.matched_pattern,
                            "response_snippet": snippet,
                            "status_code": resp.status_code,
                            "is_generic": match.db_type == "Generic",
                        },
                        requests_made=self._requests,
                    )

            except Exception as e:
                self._requests += 1
                logger.warning("error_based_request_failed", error=str(e))

        return DetectionResult(
            detector=self.name,
            status="not_interesting",
            confidence=0.0,
            requests_made=self._requests,
        )
