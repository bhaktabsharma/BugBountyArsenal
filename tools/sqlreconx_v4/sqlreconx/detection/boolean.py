"""
SQLReconX v4.1 — Boolean-Based Blind Detector

FIX: requests_made not tracked in the interesting path.
FIX: Confidence was computed as a ratio*scalar without considering baseline noise.
IMPROVEMENT: Now tracks exact HTTP requests made.
IMPROVEMENT: Uses 3 control pairs (not 3 retries of same pair).
IMPROVEMENT: Requires consistent differential across MULTIPLE pairs to confirm.
"""
from structlog import get_logger
from sqlreconx.core.models import DetectionResult
from sqlreconx.analysis.response_diff import ResponseDiff
from sqlreconx.payloads.registry import PayloadRegistry

logger = get_logger(__name__)

MIN_PAIRS = 3          # Minimum true/false pairs to test
HIT_RATIO_THRESHOLD = 0.67  # At least 2/3 pairs must show differential


class BooleanDetector:
    name = "boolean"

    def __init__(self, client, config, waf_info=None, registry=None):
        self.client = client
        self.config = config
        self.payloads = (registry or PayloadRegistry()).get_family("boolean")
        self.diff = ResponseDiff()
        self._requests = 0

    async def run(self, parsed, param, baseline) -> DetectionResult:
        if not baseline.stable or not baseline.normalized_body:
            return DetectionResult(
                detector=self.name, status="unstable_target",
                confidence=0.0, requests_made=0,
            )

        # Penalize high-noise endpoints
        noise_penalty = 0.0
        if baseline.noise_level == "high":
            return DetectionResult(
                detector=self.name,
                status="not_interesting",
                confidence=0.0,
                requests_made=0,
                evidence={"skipped_reason": "high_noise_baseline"},
            )
        elif baseline.noise_level == "medium":
            noise_penalty = 0.10

        self._requests = 0

        true_payloads  = [p for p in self.payloads if p.context == "true"]
        false_payloads = [p for p in self.payloads if p.context == "false"]

        if not true_payloads or not false_payloads:
            return DetectionResult(
                detector=self.name, status="not_interesting",
                confidence=0.0, requests_made=0,
            )

        hits = 0
        total = 0
        similarities = []
        best_evidence = {}

        n_pairs = min(MIN_PAIRS, len(true_payloads), len(false_payloads))

        for i in range(n_pairs):
            true_p  = true_payloads[i]
            false_p = false_payloads[i]

            true_body  = await self._send(parsed, param, true_p.value)
            false_body = await self._send(parsed, param, false_p.value)

            if true_body is None or false_body is None:
                continue

            sim_bt = self.diff.body_similarity(baseline.normalized_body, true_body)
            sim_bf = self.diff.body_similarity(baseline.normalized_body, false_body)
            sim_tf = self.diff.body_similarity(true_body, false_body)

            similarities.append(sim_tf)
            total += 1

            # True ≈ baseline and False ≠ baseline (or True ≠ False)
            differential = (
                sim_tf < 0.75
                and (sim_bt > 0.82 or sim_bf < 0.78)
            )
            if differential:
                hits += 1
                if not best_evidence or sim_tf < best_evidence.get("true_false_similarity", 1.0):
                    best_evidence = {
                        "true_false_similarity": round(sim_tf, 3),
                        "baseline_true_similarity": round(sim_bt, 3),
                        "baseline_false_similarity": round(sim_bf, 3),
                        "true_payload": true_p.id,
                        "false_payload": false_p.id,
                        "pairs_tested": total,
                        "pairs_hit": hits,
                    }

        if total == 0:
            return DetectionResult(
                detector=self.name, status="not_interesting",
                confidence=0.0, requests_made=self._requests,
            )

        ratio = hits / total
        if ratio >= HIT_RATIO_THRESHOLD:
            # Confidence scales with: hit ratio, differential clarity, and noise
            avg_sim = sum(similarities) / len(similarities) if similarities else 1.0
            clarity = max(0, 1.0 - avg_sim)           # 0.0 → 1.0 (lower sim = clearer)
            base_conf = 0.55 + (ratio * 0.20) + (clarity * 0.20) - noise_penalty
            confidence = round(min(base_conf, 0.88), 3)

            return DetectionResult(
                detector=self.name,
                status="interesting",
                confidence=confidence,
                evidence=best_evidence,
                requests_made=self._requests,
            )

        return DetectionResult(
            detector=self.name, status="not_interesting",
            confidence=0.0, requests_made=self._requests,
            evidence={"hit_ratio": round(ratio, 2), "pairs_tested": total},
        )

    async def _send(self, parsed, param, value):
        self._requests += 1
        try:
            resp = await self.client.request(
                parsed.method, parsed.build_url(param, value),
                headers=parsed.headers, content=parsed.body,
            )
            return resp.text
        except Exception:
            return None
