"""
detection/progressive.py – Staged escalation with full display integration.
Emits stage events to the console display. Uses 'observations' terminology.
"""
import asyncio, logging
from typing import Optional
from http_client_pkg.client import ManagedHTTPClient
from models.candidate import Candidate
from models.baseline import Baseline
from lfi.detector import DetectionResult, run_detection
from payloads.manager import get_payloads_for_scan, get_stage_description
from display.console import get_display

logger = logging.getLogger(__name__)

STAGE_THRESHOLDS = {1:0.0, 2:0.25, 3:0.30, 4:0.40, 5:0.50, 6:0.70}

STAGE_REASONS = {
    1: "Quick-win probes — lowest noise, first pass",
    2: "Platform-specific payloads — triggered by stage 1 observations",
    3: "Framework config & secrets — medium confidence reached",
    4: "Filter bypass & encoding — potential finding, testing WAF bypass",
    5: "Advanced techniques (PHP wrappers, cloud, log files) — high confidence",
    6: "Strict re-verification — confirming evidence before promoting",
}


async def run_progressive_detection(
    http_client, candidate, baseline,
    platform="unknown", framework="unknown", waf_detected=False,
    profile="balanced", custom_payloads_file=None,
    enabled_encodings=None, no_default_payloads=False,
) -> list[DetectionResult]:

    if enabled_encodings is None:
        enabled_encodings = ["plain", "url"]

    disp = get_display()
    all_results: list[DetectionResult] = []
    best_confidence = 0.0
    payloads_tested_total = 0

    max_stage = {"passive":0,"fast":2,"balanced":3,"stealth":3,
                 "thorough":5,"strict":6,"enterprise":6}.get(profile, 3)

    for stage in range(1, max_stage + 1):
        threshold = STAGE_THRESHOLDS.get(stage, 0.0)
        if stage > 1 and best_confidence < threshold:
            logger.debug(f"Stage {stage} skipped — confidence={best_confidence:.2f} < {threshold:.2f}")
            continue

        stage_payloads = get_payloads_for_scan(
            platform=platform, framework=framework, waf_detected=waf_detected,
            profile=profile,
            custom_payloads_file=custom_payloads_file if stage == 1 else None,
            no_default_payloads=no_default_payloads, stage=stage,
        )
        if not stage_payloads:
            continue

        desc = get_stage_description(stage)
        reason = STAGE_REASONS.get(stage, "")
        disp.stage_start(stage, desc, len(stage_payloads), reason)

        # Payload selection reasoning
        disp.payload_selection_reason(
            platform=platform,
            platform_conf=candidate.platform_confidence or 0.0,
            family=desc,
            payload_count=len(stage_payloads),
        )

        stage_encodings = _stage_encodings(stage, enabled_encodings, waf_detected)

        stage_results = await run_detection(
            http_client=http_client, candidate=candidate, baseline=baseline,
            payloads=stage_payloads, enabled_encodings=stage_encodings,
            platform=platform, staged=True,
        )
        payloads_tested_total += len(stage_payloads)

        old_conf = best_confidence
        if stage_results:
            all_results.extend(stage_results)
            new_best = max(r.confidence for r in stage_results)
            if new_best > best_confidence:
                best_confidence = new_best
                disp.confidence_update(stage, old_conf, best_confidence,
                                       f"{len(stage_results)} observation(s)")

        confirmed_in_stage = any(
            r.status == "confirmed" and r.confidence >= 0.90 for r in stage_results
        )
        escalating = (
            stage < max_stage and
            best_confidence >= STAGE_THRESHOLDS.get(stage + 1, 1.0)
        )
        stop_reason = ("Confirmed finding — stopping" if confirmed_in_stage
                       else "" if escalating else "Confidence below threshold")

        disp.stage_complete(
            stage=stage,
            payloads_tested=len(stage_payloads),
            observations=len(stage_results),
            escalating=escalating and not confirmed_in_stage,
            reason=stop_reason,
        )

        if confirmed_in_stage:
            break

        await asyncio.sleep(0.05)

    return all_results


def _stage_encodings(stage, base, waf_detected):
    if stage <= 2:
        return [e for e in base if e in ("plain","url")]
    if stage == 3:
        return [e for e in base if e in ("plain","url","double_url")]
    return base
