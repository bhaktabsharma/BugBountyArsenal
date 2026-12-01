"""
SQLReconX v4.2 — False Positive Analysis Engine

FIXES:
  - All check functions now use RequestMutator.build_injected_request() and
    build_baseline_request() instead of parsed.build_url() directly.
  - Header candidates no longer get X-Forwarded-For appended as a URL param.
  - `location` parameter added to analyze() so FP checks know where to inject.
  - Lazy coroutine evaluation preserved (callable references, not pre-called).
"""
from __future__ import annotations
import asyncio
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Dict, Any, Callable, List
from structlog import get_logger

from sqlreconx.core.models import DetectionResult, BaselineResult, FPAnalysis
from sqlreconx.http.client import ManagedClient, RateLimitError
from sqlreconx.http.request import ParsedRequest
from sqlreconx.http.mutator import build_injected_request, build_baseline_request
from sqlreconx.analysis.response_diff import ResponseDiff
from sqlreconx.waf.detector import WAFDetector

logger = get_logger(__name__)


class FPLevel(str, Enum):
    DEFINITIVE_FALSE_POSITIVE = "DEFINITIVE_FALSE_POSITIVE"
    LIKELY_FALSE_POSITIVE      = "LIKELY_FALSE_POSITIVE"
    INCONCLUSIVE               = "INCONCLUSIVE"
    NO_FP_SIGNAL               = "NO_FP_SIGNAL"


@dataclass
class FPCheckResult:
    level: FPLevel
    fp_type: str = ""
    confidence: float = 0.0
    evidence: Dict[str, Any] = field(default_factory=dict)
    explanation: str = ""

    @property
    def is_definitive(self) -> bool:
        return self.level == FPLevel.DEFINITIVE_FALSE_POSITIVE

    @property
    def is_likely(self) -> bool:
        return self.level == FPLevel.LIKELY_FALSE_POSITIVE

    def to_fp_analysis(self) -> FPAnalysis:
        is_fp = self.level in (FPLevel.DEFINITIVE_FALSE_POSITIVE,
                               FPLevel.LIKELY_FALSE_POSITIVE)
        return FPAnalysis(
            is_fp=is_fp,
            fp_type=self.fp_type,
            confidence=self.confidence,
            evidence={**self.evidence, "fp_level": self.level.value},
            explanation=self.explanation,
        )


_NO_FP = FPCheckResult(level=FPLevel.NO_FP_SIGNAL)

DETECTOR_FP_RESISTANCE = {
    "error_based":      0.7,
    "oob":              0.9,
    "union":            0.6,
    "boolean":          0.4,
    "time_based":       0.5,
    "stacked":          0.4,
    "header_injection": 0.4,
    "json_injection":   0.4,
    "xml_injection":    0.4,
    "post_body":        0.4,
    "second_order":     0.5,
}


class FalsePositiveEngine:
    def __init__(self, client: ManagedClient, config):
        self.client = client
        self.config = config
        self.diff = ResponseDiff()

    async def analyze(
        self,
        parsed: ParsedRequest,
        param: str,
        location: str,                # NEW: injection location
        baseline: BaselineResult,
        detection: DetectionResult,
        detection_response_text: str = "",
        detection_response_status: int = 200,
    ) -> FPAnalysis:
        cfg = self.config.false_positive
        if not cfg.enabled:
            return FPAnalysis(is_fp=False, explanation="fp_analysis_disabled")

        resistance = DETECTOR_FP_RESISTANCE.get(detection.detector, 0.4)

        # Lazy: store callables, not pre-created coroutines
        check_fns: List[Callable] = [
            lambda: self._check_rate_limited(detection_response_status),
            lambda: self._check_waf_block(
                detection_response_text, detection_response_status, detection
            ),
            lambda: self._check_instability(parsed, param, location, baseline),
            lambda: self._check_auth_failure(parsed, param, location),
            lambda: self._check_random_variation(parsed, param, location, baseline, detection),
        ]

        collected: List[FPCheckResult] = []

        for fn in check_fns:
            try:
                result: FPCheckResult = await fn()
                if result.level == FPLevel.NO_FP_SIGNAL:
                    continue
                collected.append(result)

                if result.is_definitive:
                    logger.info("definitive_fp", fp_type=result.fp_type, param=param)
                    return result.to_fp_analysis()

                if result.is_likely and result.confidence > resistance:
                    logger.info("likely_fp_overrides_weak_detector",
                                fp_type=result.fp_type, param=param,
                                resistance=resistance)
                    return result.to_fp_analysis()

            except Exception as e:
                logger.warning("fp_check_error", error=str(e))

        if collected and resistance < 0.5:
            combined_conf = max(r.confidence for r in collected)
            if combined_conf > 0.60:
                return FPAnalysis(
                    is_fp=True,
                    fp_type="accumulated_weak_signals",
                    confidence=combined_conf,
                    evidence={"checks": [r.fp_type for r in collected]},
                    explanation="Multiple weak FP signals for a low-resistance detector",
                )

        return FPAnalysis(is_fp=False, explanation="no_fp_indicators_found")

    # ─── Checks ──────────────────────────────────────────────────────

    async def _check_rate_limited(self, status_code: int) -> FPCheckResult:
        if status_code == 429:
            return FPCheckResult(
                level=FPLevel.DEFINITIVE_FALSE_POSITIVE,
                fp_type="rate_limited",
                confidence=0.97,
                evidence={"status_code": 429},
                explanation="Detection response was 429 Rate Limited — not SQLi",
            )
        return _NO_FP

    async def _check_waf_block(
        self,
        response_text: str,
        response_status: int,
        detection: DetectionResult,
    ) -> FPCheckResult:
        """Uses the detection response already received — no extra HTTP request."""
        if not response_text and response_status == 0:
            return _NO_FP

        waf_info = WAFDetector.detect({}, response_text)
        blocked  = WAFDetector.is_blocked(response_status, response_text)

        if not waf_info and not blocked:
            return _NO_FP

        if detection.detector == "error_based":
            return FPCheckResult(
                level=FPLevel.INCONCLUSIVE,
                fp_type="waf_possible_interference",
                confidence=0.50,
                evidence={"waf": waf_info.get("waf") if waf_info else None,
                           "blocked": blocked},
                explanation="WAF-like response seen, but error-based signals may still be valid",
            )

        return FPCheckResult(
            level=FPLevel.LIKELY_FALSE_POSITIVE,
            fp_type="waf_block",
            confidence=0.75 if waf_info else 0.60,
            evidence={"waf": waf_info.get("waf") if waf_info else None,
                       "status_code": response_status},
            explanation="WAF block pattern detected in detection response",
        )

    async def _check_instability(
        self,
        parsed: ParsedRequest,
        param: str,
        location: str,
        baseline: BaselineResult,
    ) -> FPCheckResult:
        """
        FIX: Uses RequestMutator.build_baseline_request() so header candidates
        send a plain request with original headers, NOT X-Forwarded-For=1 in the URL.
        """
        bodies = []
        for _ in range(2):
            try:
                method, url, headers, content = build_baseline_request(
                    parsed, param, location
                )
                resp = await self.client.request(
                    method, url, headers=headers, content=content
                )
                bodies.append(resp.text)
                await asyncio.sleep(0.15)
            except Exception:
                pass

        if len(bodies) < 2:
            return _NO_FP

        sim = self.diff.body_similarity(bodies[0], bodies[1])
        threshold = self.config.false_positive.instability_threshold

        if sim < threshold:
            return FPCheckResult(
                level=FPLevel.LIKELY_FALSE_POSITIVE,
                fp_type="endpoint_instability",
                confidence=min(0.85, 1.0 - sim),
                evidence={"similarity": round(sim, 3), "threshold": threshold},
                explanation=f"Endpoint varies naturally (sim={sim:.2f}) — behavioral detections unreliable",
            )
        return _NO_FP

    async def _check_auth_failure(
        self,
        parsed: ParsedRequest,
        param: str,
        location: str,
    ) -> FPCheckResult:
        """Check for session expiry / auth failure affecting ALL requests."""
        benign = "sqlreconx_fp_probe_1337"
        try:
            m, url_benign, hdrs_benign, body_benign = build_injected_request(
                parsed, param, location, benign
            )
            m, url_orig, hdrs_orig, body_orig = build_baseline_request(
                parsed, param, location
            )

            resp_benign = await self.client.request(m, url_benign,
                                                    headers=hdrs_benign,
                                                    content=body_benign)
            resp_orig   = await self.client.request(m, url_orig,
                                                    headers=hdrs_orig,
                                                    content=body_orig)

            if (resp_benign.status_code in (401, 403)
                    and resp_orig.status_code in (401, 403)):
                return FPCheckResult(
                    level=FPLevel.DEFINITIVE_FALSE_POSITIVE,
                    fp_type="auth_failure",
                    confidence=0.90,
                    evidence={
                        "status_benign": resp_benign.status_code,
                        "status_original": resp_orig.status_code,
                    },
                    explanation="Auth error on all requests — session likely expired",
                )

            loc_benign = resp_benign.headers.get("location", "").lower()
            if any(kw in loc_benign for kw in ("login", "signin", "auth")):
                return FPCheckResult(
                    level=FPLevel.DEFINITIVE_FALSE_POSITIVE,
                    fp_type="redirect_to_login",
                    confidence=0.88,
                    evidence={"redirect": loc_benign},
                    explanation="Benign request redirected to login — session expired",
                )

        except Exception:
            pass
        return _NO_FP

    async def _check_random_variation(
        self,
        parsed: ParsedRequest,
        param: str,
        location: str,
        baseline: BaselineResult,
        detection: DetectionResult,
    ) -> FPCheckResult:
        """
        FIX: Uses RequestMutator so header candidates inject into HTTP headers,
        not into the URL as query params.
        """
        if not detection.payload_used or detection.detector in ("error_based", "oob"):
            return _NO_FP

        reproduced = 0
        for _ in range(2):
            try:
                m, url, headers, content = build_injected_request(
                    parsed, param, location, detection.payload_used
                )
                resp = await self.client.request(m, url,
                                                  headers=headers, content=content)
                sim = self.diff.body_similarity(baseline.normalized_body, resp.text)
                if sim < 0.80:
                    reproduced += 1
                await asyncio.sleep(0.15)
            except Exception:
                pass

        if reproduced == 0:
            return FPCheckResult(
                level=FPLevel.LIKELY_FALSE_POSITIVE,
                fp_type="non_reproducible",
                confidence=0.68,
                evidence={"reproductions": 0, "attempts": 2},
                explanation="Detection signal did not reproduce on 2 follow-up requests",
            )
        return _NO_FP
