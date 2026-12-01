"""
SQLReconX v4.1 — Detection Engine (updated for shared PayloadRegistry)
"""
from __future__ import annotations
from typing import List, Dict, Optional
from structlog import get_logger

from sqlreconx.core.models import BaselineResult, DetectionResult, Candidate
from sqlreconx.http.request import ParsedRequest
from sqlreconx.rate_limit.budget import BudgetManager
from sqlreconx.payloads.registry import PayloadRegistry
from sqlreconx.detection.error_based import ErrorBasedDetector
from sqlreconx.detection.boolean import BooleanDetector
from sqlreconx.detection.time_based import TimeBasedDetector
from sqlreconx.detection.union import UnionDetector
from sqlreconx.detection.stacked import StackedDetector
from sqlreconx.detection.out_of_band import OutOfBandDetector
from sqlreconx.detection.header_injection import HeaderInjectionDetector
from sqlreconx.detection.post_body import PostBodyDetector
from sqlreconx.detection.json_injection import JsonInjectionDetector
from sqlreconx.detection.xml_injection import XmlInjectionDetector
from sqlreconx.detection.second_order import SecondOrderDetector

logger = get_logger(__name__)

# Ordered detector sequence per injection location (cheap → expensive)
STRATEGIES: Dict[str, List[str]] = {
    "query": [
        "error_based",
        "boolean",
        "union",
        "stacked",
        "time_based",
        "oob",
        "second_order",
    ],
    "cookie": [
        "error_based",
        "boolean",
        "time_based",
        "stacked",
    ],
    "post": [
        "post_body",
        "error_based",
        "boolean",
        "time_based",
        "stacked",
    ],
    "json": [
        "json_injection",
        "error_based",
        "time_based",
    ],
    "xml": [
        "xml_injection",
        "error_based",
        "time_based",
    ],
    "header": [
        "header_injection",
    ],
    "second_order": [
        "second_order",
        "error_based",
    ],
}

DEFAULT_STRATEGY = ["error_based", "boolean", "time_based"]


class DetectionEngine:
    def __init__(
        self,
        client,
        config,
        budget: BudgetManager,
        oob_provider=None,
        waf_info=None,
        registry: Optional[PayloadRegistry] = None,
    ):
        self._budget = budget
        self._waf_info = waf_info
        self._early_exit = config.detection.early_exit_on_hit
        # Shared registry — passed to every detector so custom payloads are used
        self._registry = registry or PayloadRegistry()

        dcfg = config.detection
        self._all_detectors = {}

        kwargs = dict(waf_info=waf_info, registry=self._registry)

        if dcfg.error_based:
            self._all_detectors["error_based"] = ErrorBasedDetector(client, config, **kwargs)
        if dcfg.boolean:
            self._all_detectors["boolean"] = BooleanDetector(client, config, **kwargs)
        if dcfg.time_based:
            self._all_detectors["time_based"] = TimeBasedDetector(client, config, **kwargs)
        if dcfg.union:
            self._all_detectors["union"] = UnionDetector(client, config, waf_info=waf_info)
        if dcfg.stacked:
            self._all_detectors["stacked"] = StackedDetector(client, config, **kwargs)
        if dcfg.oob and oob_provider:
            self._all_detectors["oob"] = OutOfBandDetector(client, config, oob_provider, **kwargs)
        if dcfg.second_order:
            self._all_detectors["second_order"] = SecondOrderDetector(client, config, **kwargs)
        if dcfg.post_body:
            self._all_detectors["post_body"] = PostBodyDetector(client, config, **kwargs)
        if dcfg.json_injection:
            self._all_detectors["json_injection"] = JsonInjectionDetector(client, config, **kwargs)
        if dcfg.xml_injection:
            self._all_detectors["xml_injection"] = XmlInjectionDetector(client, config, **kwargs)
        if dcfg.header_injection:
            self._all_detectors["header_injection"] = HeaderInjectionDetector(client, config, **kwargs)

    async def detect(
        self,
        candidate: Candidate,
        parsed: ParsedRequest,
        baseline: BaselineResult,
    ) -> List[DetectionResult]:
        results: List[DetectionResult] = []
        cid = candidate.id
        param = candidate.parameter
        location = candidate.location

        strategy = STRATEGIES.get(location, DEFAULT_STRATEGY)
        logger.debug("detection_strategy", location=location,
                     strategy=strategy, param=param,
                     custom_payloads=self._registry.custom_count)

        for name in strategy:
            detector = self._all_detectors.get(name)
            if not detector:
                continue

            if await self._budget.is_exhausted(cid, "detection"):
                logger.warning("detection_budget_exhausted",
                               candidate=cid, param=param, detector=name)
                break

            logger.debug("running_detector", name=name, param=param,
                         location=location, candidate=cid)

            try:
                result = await detector.run(parsed, param, baseline)
                consumed = result.requests_made if result.requests_made > 0 else 1
                await self._budget.consume(cid, "detection", consumed)
                results.append(result)

                if result.status == "interesting":
                    logger.info("detection_hit",
                                detector=name, param=param,
                                confidence=result.confidence,
                                db_type=result.db_type)
                    if self._early_exit:
                        break

            except Exception as e:
                logger.error("detector_error", name=name, param=param, error=str(e))
                results.append(DetectionResult(
                    detector=name, status="error", confidence=0.0,
                    evidence={"error": str(e)}, requests_made=0,
                ))

        return results
