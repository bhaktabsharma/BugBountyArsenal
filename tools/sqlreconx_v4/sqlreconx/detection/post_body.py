"""
POST Body Injection Detector — SQLReconX v3
Tests application/x-www-form-urlencoded POST parameters for SQL injection.
"""
from structlog import get_logger
from sqlreconx.core.models import DetectionResult
from sqlreconx.analysis.error_fingerprint import ErrorFingerprintDB
from sqlreconx.analysis.response_diff import ResponseDiff
from sqlreconx.payloads.registry import PayloadRegistry

logger = get_logger(__name__)


class PostBodyDetector:
    name = "post_body"

    def __init__(self, client, config, waf_info=None, registry=None):
        self.client = client
        self.config = config
        self.fingerprint = ErrorFingerprintDB()
        self.diff = ResponseDiff()
        self.error_payloads = (registry or PayloadRegistry()).get_family("error")
        self.bool_payloads = (registry or PayloadRegistry()).get_family("boolean")

    async def run(self, parsed, param, baseline) -> DetectionResult:
        post_headers = {
            **parsed.headers,
            "Content-Type": "application/x-www-form-urlencoded",
        }

        # Error-based
        for payload in self.error_payloads[:6]:
            try:
                body = parsed.build_post_body(param, payload.value)
                resp = await self.client.request(
                    "POST", parsed.url, headers=post_headers, content=body,
                )
                err = self.fingerprint.match(resp.text)
                if err:
                    logger.info("post_body_error_hit", param=param, db=err.db_type)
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
            except Exception as e:
                logger.warning("post_body_request_failed", error=str(e))

        # Boolean-based on POST
        true_p = next((p for p in self.bool_payloads if p.context == "true"), None)
        false_p = next((p for p in self.bool_payloads if p.context == "false"), None)
        if true_p and false_p and baseline.stable:
            try:
                true_body = parsed.build_post_body(param, true_p.value)
                false_body = parsed.build_post_body(param, false_p.value)
                true_resp = await self.client.request("POST", parsed.url, headers=post_headers, content=true_body)
                false_resp = await self.client.request("POST", parsed.url, headers=post_headers, content=false_body)
                sim_tf = self.diff.body_similarity(true_resp.text, false_resp.text)
                sim_bt = self.diff.body_similarity(baseline.normalized_body, true_resp.text)
                if sim_tf < 0.70 and sim_bt > 0.80:
                    return DetectionResult(
                        detector=self.name,
                        status="interesting",
                        confidence=0.72,
                        payload_used=true_p.value,
                        evidence={
                            "param": param,
                            "method": "boolean",
                            "true_false_sim": round(sim_tf, 3),
                        },
                    )
            except Exception as e:
                logger.warning("post_boolean_failed", error=str(e))

        return DetectionResult(detector=self.name, status="not_interesting", confidence=0.0,
                    requests_made=0)
