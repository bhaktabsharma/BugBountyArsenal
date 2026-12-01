"""
SQLReconX v4.2 — Stacked Query Detector

FIX: Previously flagged 403 WAF blocks as "interesting" stacked query hits.
On WAF-protected sites, the WAF returns 403 for SQL-looking payloads.
The detector saw status_changed (200→403) and flagged it as SQLi.

FIXES:
  - 403 responses are now explicitly skipped (WAF blocks, not SQLi)
  - length_delta threshold raised from 50 → 100 (reduces false positives)
  - When waf_info is present, threshold raised further to 200
  - Requires requests_made tracking
"""
from structlog import get_logger
from sqlreconx.core.models import DetectionResult
from sqlreconx.payloads.registry import PayloadRegistry

logger = get_logger(__name__)


class StackedDetector:
    name = "stacked"

    def __init__(self, client, config, waf_info=None, registry=None):
        self.client = client
        self.config = config
        self.payloads = (registry or PayloadRegistry()).get_family("stacked")
        self._waf_detected = waf_info is not None
        self._requests = 0

    async def run(self, parsed, param, baseline) -> DetectionResult:
        self._requests = 0

        # When WAF is present, require much stronger evidence to avoid
        # flagging WAF 403s as stacked query hits
        length_threshold = 200 if self._waf_detected else 100

        for payload in self.payloads:
            try:
                resp = await self.client.request(
                    parsed.method,
                    parsed.build_url(param, payload.value),
                    headers=parsed.headers,
                    content=parsed.body,
                )
                self._requests += 1

                # FIX: Skip 403 — WAF blocks, not stacked query execution
                # A legitimate stacked query would typically return 200 with
                # different content, not a WAF block page
                if resp.status_code == 403:
                    continue

                # FIX: Skip 429 — rate limiting, not SQLi
                if resp.status_code == 429:
                    continue

                status_changed = resp.status_code != baseline.status
                length_delta = abs(len(resp.text) - len(baseline.normalized_body))

                # Status change to a useful response code (not a WAF block)
                useful_status_change = (
                    status_changed
                    and resp.status_code not in (400, 403, 404, 429, 503)
                )

                if useful_status_change or length_delta > length_threshold:
                    logger.info("stacked_potential",
                                param=param, payload=payload.id,
                                status=resp.status_code,
                                length_delta=length_delta)
                    return DetectionResult(
                        detector=self.name,
                        status="interesting",
                        confidence=0.55,
                        db_type=payload.database if payload.database != "any" else "unknown",
                        payload_used=payload.value,
                        evidence={
                            "payload_id": payload.id,
                            "status_changed": status_changed,
                            "length_delta": length_delta,
                            "response_status": resp.status_code,
                            "database_hint": payload.database,
                        },
                        requests_made=self._requests,
                    )

            except Exception as e:
                self._requests += 1
                logger.warning("stacked_request_failed", error=str(e))

        return DetectionResult(
            detector=self.name,
            status="not_interesting",
            confidence=0.0,
            requests_made=self._requests,
        )
