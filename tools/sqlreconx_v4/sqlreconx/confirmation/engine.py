"""
SQLReconX v4.2 — Confirmation Engine

FIXES:
  - Uses RequestMutator so header candidates are confirmed by injecting into
    HTTP headers, not by appending the header name to the URL as a query param.
  - `location` parameter added to confirm() and _reproduce_with_variants().
  - Fresh control requests also use the correct injection location.
"""
from __future__ import annotations
import asyncio
from structlog import get_logger

from sqlreconx.core.models import (
    DetectionResult, BaselineResult, ConfirmationResult, FindingStatus
)
from sqlreconx.http.client import ManagedClient
from sqlreconx.http.request import ParsedRequest
from sqlreconx.http.mutator import build_injected_request, build_baseline_request
from sqlreconx.analysis.error_fingerprint import ErrorFingerprintDB
from sqlreconx.analysis.response_diff import ResponseDiff
from sqlreconx.payloads.registry import PayloadRegistry

logger = get_logger(__name__)

POS = {
    "db_specific_error":         0.40,
    "error_reproduced":          0.20,
    "boolean_differential":      0.25,
    "boolean_reproduced":        0.15,
    "time_statistical_sep":      0.30,
    "time_reproduced":           0.15,
    "union_column_confirmed":    0.25,
    "oob_callback":              0.50,
    "stable_baseline":           0.05,
    "db_fingerprint_match":      0.10,
    "high_initial_confidence":   0.15,
    "multiple_payload_variants": 0.10,
}

NEG = {
    "waf_detected":            -0.15,
    "unstable_baseline":       -0.10,
    "high_noise_level":        -0.15,
    "low_reproducibility":     -0.20,
    "low_initial_confidence":  -0.10,
    "generic_error_only":      -0.10,
    "inconsistent_db_type":    -0.08,
}

THRESHOLDS = {
    FindingStatus.CONFIRMED:       (0.88, 0.80),
    FindingStatus.HIGH_CONFIDENCE: (0.72, 0.60),
    FindingStatus.INTERESTING:     (0.52, 0.40),
    FindingStatus.POTENTIAL:       (0.32, 0.00),
}

CONFIRMATION_FAMILIES = {
    "error_based":      "error",
    "boolean":          "boolean",
    "time_based":       "time",
    "union":            "union",
    "header_injection": "header",
    "json_injection":   "json",
    "xml_injection":    "xml",
    "post_body":        "error",
    "stacked":          "stacked",
    "second_order":     "second_order",
}


class ConfirmationEngine:
    def __init__(self, client: ManagedClient, config):
        self.client = client
        self.config = config
        self.fingerprint = ErrorFingerprintDB()
        self.diff = ResponseDiff()
        self._registry = PayloadRegistry()

    async def confirm(
        self,
        parsed: ParsedRequest,
        param: str,
        location: str,              # NEW: injection location
        baseline: BaselineResult,
        detection: DetectionResult,
        waf_detected: bool = False,
    ) -> ConfirmationResult:
        if detection.status != "interesting":
            return ConfirmationResult(
                confirmed=False, confidence=0.0, reproducibility_ratio=0.0,
                final_status=FindingStatus.NOT_INTERESTING,
            )

        factors: dict = {}
        contributing: list = []
        degrading: list = []

        if baseline.stable:
            factors["stable_baseline"] = POS["stable_baseline"]
            contributing.append("Stable baseline")
        else:
            factors["unstable_baseline"] = NEG["unstable_baseline"]
            degrading.append("Unstable baseline")

        if baseline.noise_level == "high":
            factors["high_noise_level"] = NEG["high_noise_level"]
            degrading.append("High endpoint noise")

        ic = detection.confidence
        if ic >= 0.85:
            factors["high_initial_confidence"] = POS["high_initial_confidence"]
            contributing.append(f"High initial confidence ({ic:.0%})")
        elif ic < 0.50:
            factors["low_initial_confidence"] = NEG["low_initial_confidence"]
            degrading.append(f"Low initial confidence ({ic:.0%})")

        if detection.detector == "error_based":
            db = detection.evidence.get("error_db", "")
            is_generic = detection.evidence.get("is_generic", True)
            if db and not is_generic:
                factors["db_specific_error"] = POS["db_specific_error"]
                contributing.append(f"DB-specific error: {db}")
            elif is_generic:
                factors["generic_error_only"] = NEG["generic_error_only"]
                degrading.append("Generic SQL error only")

        elif detection.detector == "boolean":
            sim = detection.evidence.get("true_false_similarity", 1.0)
            if sim < 0.75:
                factors["boolean_differential"] = POS["boolean_differential"]
                contributing.append(f"Boolean differential (sim={sim:.2f})")

        elif detection.detector == "time_based":
            delta = detection.evidence.get("delta_s", 0.0)
            if delta >= 3.0:
                factors["time_statistical_sep"] = POS["time_statistical_sep"]
                contributing.append(f"Timing delay: {delta:.1f}s")

        elif detection.detector == "oob":
            if detection.evidence.get("oob_callback"):
                factors["oob_callback"] = POS["oob_callback"]
                contributing.append("OOB callback confirmed")

        elif detection.detector == "union":
            col = detection.evidence.get("column_count", 0)
            if col > 0:
                factors["union_column_confirmed"] = POS["union_column_confirmed"]
                contributing.append(f"UNION columns: {col}")

        if detection.db_type not in ("unknown", "Generic", "any"):
            factors["db_fingerprint_match"] = POS["db_fingerprint_match"]
            contributing.append(f"DB fingerprint: {detection.db_type}")

        if waf_detected:
            factors["waf_detected"] = NEG["waf_detected"]
            degrading.append("WAF detected")

        # Reproducibility with fresh controls + alternate variants
        repro_ratio, repro_evidence = await self._reproduce_with_variants(
            parsed, param, location, baseline, detection, rounds=3
        )

        min_repro = self.config.false_positive.min_reproducibility
        if repro_ratio >= 0.80:
            key = f"{detection.detector}_reproduced"
            if key in POS:
                factors[key] = POS[key]
            contributing.append(f"Reproduced {repro_ratio:.0%} rounds with alternate variants")
        elif repro_ratio < min_repro:
            factors["low_reproducibility"] = NEG["low_reproducibility"]
            degrading.append(f"Low reproducibility: {repro_ratio:.0%}")

        if repro_evidence.get("variants_used", 0) >= 2:
            factors["multiple_payload_variants"] = POS["multiple_payload_variants"]
            contributing.append("Multiple payload variants confirmed")

        evidence_total = sum(factors.values())
        final_confidence = round(min(1.0, max(0.0, ic * 0.40 + evidence_total)), 3)

        final_status = self._classify(final_confidence, repro_ratio, detection)
        if detection.detector == "oob" and detection.evidence.get("oob_callback"):
            final_status = FindingStatus.CONFIRMED

        confirmed = final_status in (FindingStatus.CONFIRMED,
                                      FindingStatus.HIGH_CONFIDENCE)

        logger.info("confirmation_result",
                    param=param, location=location,
                    detector=detection.detector,
                    confidence=final_confidence,
                    status=final_status.value,
                    repro=round(repro_ratio, 2))

        return ConfirmationResult(
            confirmed=confirmed,
            confidence=final_confidence,
            reproducibility_ratio=round(repro_ratio, 3),
            contributing_factors=contributing,
            degrading_factors=degrading,
            evidence={
                "factors": {k: round(v, 3) for k, v in factors.items()},
                "repro_ratio": round(repro_ratio, 3),
                **repro_evidence,
            },
            final_status=final_status,
        )

    def _classify(self, conf, repro, det) -> FindingStatus:
        for status, (ct, rt) in THRESHOLDS.items():
            if conf >= ct and repro >= rt:
                return status
        if conf >= 0.25:
            return FindingStatus.NEEDS_MANUAL_REVIEW
        return FindingStatus.NOT_INTERESTING

    async def _reproduce_with_variants(
        self,
        parsed: ParsedRequest,
        param: str,
        location: str,              # NEW: determines how to inject
        baseline: BaselineResult,
        detection: DetectionResult,
        rounds: int = 3,
    ) -> tuple:
        """
        FIX: Uses RequestMutator so header candidates send payloads in HTTP
        headers, not as URL query parameters.
        """
        if detection.detector == "oob":
            return (1.0 if detection.evidence.get("oob_callback") else 0.0,
                    {"variants_used": 0})

        family = CONFIRMATION_FAMILIES.get(detection.detector, "error")
        alternates = self._registry.get_family(family)
        original = detection.payload_used or ""
        alternates = [p for p in alternates if p.value != original][:rounds]

        confirmed = 0
        variants_used = 0

        for i in range(rounds):
            # Fresh control request — uses correct location-aware method
            try:
                m, ctrl_url, ctrl_hdrs, ctrl_body = build_baseline_request(
                    parsed, param, location
                )
                ctrl_resp = await self.client.request(
                    m, ctrl_url, headers=ctrl_hdrs, content=ctrl_body
                )
                ctrl_sim = self.diff.body_similarity(
                    baseline.normalized_body, ctrl_resp.text
                )
                if ctrl_sim < 0.75:
                    # Baseline shifted — endpoint is too dynamic to confirm
                    break
            except Exception:
                pass

            # Alternate payload or original
            test_payload = alternates[i].value if i < len(alternates) else original
            if i < len(alternates):
                variants_used += 1
            if not test_payload:
                continue

            try:
                # FIX: inject using correct location (header/post/json/query)
                m, url, headers, content = build_injected_request(
                    parsed, param, location, test_payload
                )
                resp = await self.client.request(
                    m, url, headers=headers, content=content
                )
                await asyncio.sleep(0.2)

                if detection.detector == "error_based":
                    if self.fingerprint.match(resp.text):
                        confirmed += 1
                else:
                    sim = self.diff.body_similarity(baseline.normalized_body, resp.text)
                    if sim < 0.80:
                        confirmed += 1

            except Exception:
                pass

        ratio = confirmed / rounds
        return (ratio, {"variants_used": variants_used, "rounds": rounds,
                         "confirmed_rounds": confirmed})
