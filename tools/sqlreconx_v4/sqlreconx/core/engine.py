"""
SQLReconX v4.1 — Main Scan Engine

FIXES:
  - _total_requests counter was never incremented (always reported 0)
  - detect_headers() separate path removed; headers go through normal pipeline
  - Extraction uses col_count from evidence — refuses to start if col_count=0
  - FP engine receives detection response text/status (no extra request)
  - State machine: QUEUED state added between DISCOVERED and BASELINING
  - Idempotent finding creation: checks for duplicate before saving
"""
from __future__ import annotations
import asyncio
import time
import uuid
from typing import List, Optional
from structlog import get_logger

from sqlreconx.config import ScannerConfig
from sqlreconx.core.models import (
    Candidate, CandidateState, Finding, FindingStatus, WAFEvent, StateTransition
)
from sqlreconx.http.client import ManagedClient
from sqlreconx.http.request import ParsedRequest
from sqlreconx.baseline.collector import BaselineCollector
from sqlreconx.waf.detector import WAFDetector
from sqlreconx.detection.engine import DetectionEngine
from sqlreconx.false_positive.engine import FalsePositiveEngine
from sqlreconx.confirmation.engine import ConfirmationEngine
from sqlreconx.intelligence.scoring import CandidateScorer
from sqlreconx.extraction.extractor import Extractor
from sqlreconx.crawl.param_crawler import ParamCrawler
from sqlreconx.dedup.candidate import CandidateDeduplicator
from sqlreconx.dedup.finding import FindingDeduplicator
from sqlreconx.rate_limit.limiter import AdaptiveRateLimiter
from sqlreconx.rate_limit.budget import BudgetManager
from sqlreconx.oob.burp_collaborator import build_oob_provider
from sqlreconx.payloads.registry import PayloadRegistry
from sqlreconx.storage.database import Database
from sqlreconx.reporting.html_reporter import HTMLReporter
from sqlreconx.reporting.json_reporter import JSONReporter
from sqlreconx.reporting.csv_reporter import CSVReporter
from sqlreconx.reporting.markdown_reporter import MarkdownReporter

logger = get_logger(__name__)


class RequestCounter:
    """Centralized HTTP request counter shared across all components."""
    def __init__(self):
        self._total = 0

    def add(self, n: int = 1):
        self._total += n

    @property
    def total(self) -> int:
        return self._total


class ScanEngine:
    def __init__(self, config: ScannerConfig, db_path: str = "sqlreconx.db", custom_payloads_file: str = None):
        self.config = config
        self.scan_id = str(uuid.uuid4())
        self.findings: List[Finding] = []
        self._start_time: float = 0.0
        self._counter = RequestCounter()
        self._db_path = db_path
        self._header_baseline_cache: dict = {}  # shared across header candidates
        self._registry = PayloadRegistry()
        if custom_payloads_file:
            count = self._registry.load_file(custom_payloads_file)
            logger.info("custom_payloads_loaded", file=custom_payloads_file, count=count)

    @property
    def total_requests(self) -> int:
        return self._counter.total

    # ──────────────────────────────────────────────────────────────────
    #  Entry point
    # ──────────────────────────────────────────────────────────────────
    async def run(
        self,
        url: str,
        method: str = "GET",
        body: bytes = None,
        headers: dict = None,
        resume_scan_id: str = None,
    ) -> List[Finding]:
        self._start_time = time.monotonic()

        if resume_scan_id:
            self.scan_id = resume_scan_id

        db = Database(self._db_path)

        existing = db.get_scan(self.scan_id)
        if existing:
            logger.info("resuming_scan", scan_id=self.scan_id,
                        status=existing["status"])
            db.resume_scan(self.scan_id)
        else:
            db.create_scan(
                self.scan_id, url, self.config.profile,
                self.config.model_dump() if hasattr(self.config, "model_dump") else {},
            )
            logger.info("scan_start", scan_id=self.scan_id, url=url, method=method)

        parsed = ParsedRequest.from_url(
            url, method=method, headers=headers or {}, body=body
        )

        async with ManagedClient(self.config) as client:
            rate_limiter = AdaptiveRateLimiter(self.config)
            client.attach_rate_limiter(rate_limiter)
            budget = BudgetManager(self.config)
            oob = build_oob_provider(self.config)

            # WAF passive fingerprint (benign probe, no payload)
            waf_info = await self._waf_fingerprint(client, parsed, db)
            self._counter.add(1)

            # Candidate discovery
            if resume_scan_id and existing:
                raw_candidates = db.get_incomplete_candidates(self.scan_id)
                candidates = [self._dict_to_candidate(r) for r in raw_candidates]
                logger.info("resume_candidates", count=len(candidates))
            else:
                candidates = self._discover_candidates(parsed, db)
                logger.info("candidates_discovered", count=len(candidates))

            if not candidates:
                logger.warning("no_candidates", url=url)
                self._finalize(db, 0)
                return []

            # Build engines
            det_engine  = DetectionEngine(client, self.config, budget, oob, waf_info, registry=self._registry)
            fp_engine   = FalsePositiveEngine(client, self.config)
            conf_engine = ConfirmationEngine(client, self.config)
            scorer      = CandidateScorer()
            extractor   = Extractor(client, self.config)

            # WAF-aware filtering: when WAF detected, skip header candidates
            # Reason: WAF blocks all SQL payloads in headers with 403, causing
            # false "hits" and wasting hundreds of requests confirming them.
            if waf_info and self.config.waf.skip_header_injection_on_waf:
                before = len(candidates)
                candidates = [c for c in candidates if c.location != "header"]
                skipped = before - len(candidates)
                if skipped:
                    logger.warning(
                        "header_candidates_skipped_waf_detected",
                        waf=waf_info["waf"],
                        skipped=skipped,
                        reason="WAF blocks header payloads — use --no-skip-headers-on-waf to override",
                    )

            # Score and prioritize
            scored = [scorer.score(c, waf_detected=waf_info is not None)
                      for c in candidates]
            scored.sort(key=lambda s: s.score, reverse=True)
            ordered = [s.candidate for s in scored]

            for c in ordered:
                db.save_candidate(c)

            # Process each candidate
            for candidate in ordered:
                scan_status = db.get_scan_status(self.scan_id)
                if scan_status == "paused":
                    logger.info("scan_paused", scan_id=self.scan_id)
                    self._finalize(db, len(candidates), status="paused")
                    return self.findings
                if scan_status == "cancelled":
                    logger.info("scan_cancelled", scan_id=self.scan_id)
                    return self.findings

                reqs = await self._process_candidate(
                    candidate, parsed, client,
                    det_engine, fp_engine, conf_engine, extractor,
                    waf_info, db,
                )
                self._counter.add(reqs)

            # Finding deduplication
            deduper = FindingDeduplicator()
            self.findings = deduper.deduplicate(self.findings)

        duration = time.monotonic() - self._start_time
        self._finalize(db, len(candidates))
        await self._write_reports(url, duration, len(candidates))

        logger.info("scan_complete",
                    findings=len(self.findings),
                    duration=round(duration, 2),
                    requests=self._counter.total,
                    scan_id=self.scan_id)
        return self.findings

    # ──────────────────────────────────────────────────────────────────
    #  Candidate pipeline
    # ──────────────────────────────────────────────────────────────────
    async def _process_candidate(
        self,
        candidate: Candidate,
        parsed: ParsedRequest,
        client,
        det_engine: DetectionEngine,
        fp_engine: FalsePositiveEngine,
        conf_engine: ConfirmationEngine,
        extractor: Extractor,
        waf_info: Optional[dict],
        db: Database,
    ) -> int:
        """Returns total HTTP requests made for this candidate."""
        cid = candidate.id
        param = candidate.parameter
        location = candidate.location
        local_requests = 0

        # STAGE 1: Baseline
        self._transition(candidate, CandidateState.BASELINED, "collecting_baseline", db)
        baseline_col = BaselineCollector(client, self.config)

        if location == "post":
            baseline = await baseline_col.collect_post(parsed, param)
        elif location == "header":
            # PERF FIX: share one baseline across all 13 header candidates
            # All header candidates test the same endpoint — no need to re-collect
            cache_key = parsed.url
            if cache_key in self._header_baseline_cache:
                baseline = self._header_baseline_cache[cache_key]
                logger.debug("header_baseline_cache_hit", param=param)
            else:
                baseline = await baseline_col.collect_for_header(parsed)
                self._header_baseline_cache[cache_key] = baseline
        elif location == "query":
            baseline = await baseline_col.collect(parsed, param)
        else:
            baseline = await baseline_col.collect(parsed, param)

        local_requests += self.config.budgets.baseline_requests
        db.save_baseline(cid, baseline)

        if not baseline.stable:
            self._transition(candidate, CandidateState.UNSTABLE,
                             f"unstable_baseline:{baseline.reason}", db)
            return local_requests

        # STAGE 2: Detection (adaptive strategy per location)
        self._transition(candidate, CandidateState.DETECTION, "starting_detection", db)
        det_results = await det_engine.detect(candidate, parsed, baseline)

        # Track requests from detectors
        for det in det_results:
            local_requests += det.requests_made or 0
            db.save_detection(cid, self.scan_id, det)

        interesting = [d for d in det_results if d.status == "interesting"]
        if not interesting:
            self._transition(candidate, CandidateState.SKIPPED,
                             "no_interesting_detections", db)
            return local_requests

        self._transition(candidate, CandidateState.INTERESTING,
                         f"detectors_hit:{[d.detector for d in interesting]}", db)

        # STAGE 3: FP Analysis — pass the detection response data (no extra request)
        self._transition(candidate, CandidateState.FP_ANALYSIS,
                         "running_fp_analysis", db)

        for det in interesting:
            # Get the last detection response text (stored in evidence)
            det_resp_text = det.evidence.get("response_snippet", "")
            det_resp_status = det.evidence.get("status_code", 200)

            fp = await fp_engine.analyze(
                parsed, param, location, baseline, det,
                detection_response_text=det_resp_text,
                detection_response_status=det_resp_status,
            )

            if fp.is_fp:
                logger.info("false_positive", param=param,
                            fp_type=fp.fp_type, detector=det.detector)
                self._transition(candidate, CandidateState.FALSE_POSITIVE,
                                 fp.explanation, db)
                return local_requests

        # STAGE 4: Confirmation
        self._transition(candidate, CandidateState.CONFIRMING,
                         "running_confirmation", db)

        for det in interesting:
            conf = await conf_engine.confirm(
                parsed, param, location, baseline, det,
                waf_detected=waf_info is not None,
            )

            # STAGE 5: Classify
            final_status = conf.final_status
            if final_status == FindingStatus.NOT_INTERESTING:
                continue

            if final_status == FindingStatus.CONFIRMED:
                self._transition(candidate, CandidateState.CONFIRMED, "confirmed", db)
            elif final_status == FindingStatus.HIGH_CONFIDENCE:
                self._transition(candidate, CandidateState.HIGH_CONFIDENCE,
                                 "high_confidence", db)
            elif final_status == FindingStatus.NEEDS_MANUAL_REVIEW:
                self._transition(candidate, CandidateState.NEEDS_MANUAL_REVIEW,
                                 "ambiguous", db)
            else:
                self._transition(candidate, CandidateState.VERIFICATION,
                                 "potential", db)

            # STAGE 6: Optional extraction — ONLY if col_count is known
            extraction = None
            col_count = det.evidence.get("column_count", 0)

            if (self.config.extraction.enabled and
                    det.db_type not in ("unknown", "Generic") and
                    final_status in (FindingStatus.CONFIRMED, FindingStatus.HIGH_CONFIDENCE)):

                if col_count > 0:
                    # col_count confirmed by UNION detector — safe to extract
                    extraction = await extractor.extract(
                        parsed, param, det.db_type, col_count
                    )
                else:
                    # col_count unknown — skip extraction to avoid malformed queries
                    logger.info("extraction_skipped_unknown_col_count",
                                param=param, db_type=det.db_type)

            # Build Finding — idempotent: check for duplicate
            finding_key = f"{candidate.endpoint}:{param}:{location}:{det.detector}"
            if any(
                f"{f.endpoint}:{f.parameter}:{f.injection_point}:{f.injection_type}" == finding_key
                for f in self.findings
            ):
                logger.debug("duplicate_finding_skipped", key=finding_key)
                continue

            finding = Finding(
                scan_id=self.scan_id,
                target=parsed.url,
                endpoint=parsed.url.split("?")[0],
                parameter=param,
                injection_point=location,
                injection_type=det.detector,
                db_type=det.db_type,
                confidence=conf.confidence,
                status=final_status,
                evidence={**det.evidence, **conf.evidence},
                contributing_factors=conf.contributing_factors,
                degrading_factors=conf.degrading_factors,
                payload=det.payload_used,
                extraction=extraction,
                waf_detected=waf_info.get("waf") if waf_info else None,
                reproducibility=conf.reproducibility_ratio,
                requests_made=local_requests,
            )

            self.findings.append(finding)
            db.save_finding(finding)

            logger.info("finding_recorded",
                        param=param, type=det.detector,
                        severity=finding.severity,
                        confidence=round(conf.confidence, 2),
                        status=final_status.value)

        self._transition(candidate, CandidateState.COMPLETED,
                         "processing_complete", db)
        return local_requests

    # ──────────────────────────────────────────────────────────────────
    #  Helpers
    # ──────────────────────────────────────────────────────────────────
    def _discover_candidates(self, parsed: ParsedRequest, db: Database) -> List[Candidate]:
        crawler = ParamCrawler()
        candidates = crawler.discover(parsed, self.config, scan_id=self.scan_id)
        deduper = CandidateDeduplicator()
        candidates = deduper.deduplicate(candidates)
        for c in candidates:
            db.save_candidate(c)
        return candidates

    def _transition(self, candidate: Candidate, new_state: CandidateState,
                    reason: str, db: Database):
        transition = candidate.transition(new_state, reason)
        db.update_candidate_state(candidate.id, new_state.value)
        db.record_transition(transition, self.scan_id)

    def _dict_to_candidate(self, row: dict) -> Candidate:
        return Candidate(
            id=row["id"], scan_id=row["scan_id"],
            target=row["target"], endpoint=row["endpoint"],
            parameter=row["parameter"], location=row["location"],
            original_value=row.get("original_value", "1"),
            method=row.get("method", "GET"),
            state=CandidateState(row["state"]),
        )

    async def _waf_fingerprint(self, client, parsed, db) -> Optional[dict]:
        try:
            probe_url = parsed.url
            if parsed.params:
                first = next(iter(parsed.params))
                val = (parsed.params[first] or ["1"])[0]
                probe_url = parsed.build_url(first, val)

            resp = await client.request(parsed.method, probe_url,
                                         headers=parsed.headers)
            waf_info = WAFDetector.detect(dict(resp.headers), resp.text)

            if waf_info:
                event = WAFEvent(
                    scan_id=self.scan_id,
                    waf_vendor=waf_info["waf"],
                    confidence=waf_info.get("confidence", 0.0),
                    detected_via=waf_info.get("detected_via", ""),
                    bypass_tips=waf_info.get("bypass_tips", []),
                )
                db.save_waf_event(event)
                logger.warning("waf_detected", waf=waf_info["waf"],
                               tips=waf_info.get("bypass_tips", []))
            return waf_info
        except Exception as e:
            logger.warning("waf_fingerprint_failed", error=str(e))
            return None

    def _finalize(self, db: Database, total_candidates: int,
                  status: str = "complete"):
        db.update_scan_status(self.scan_id, status,
                               total_candidates=total_candidates,
                               total_findings=len(self.findings))
        db.close()

    async def _write_reports(self, target: str, duration: float,
                             total_candidates: int):
        fmts = self.config.reporting.formats
        out_dir = self.config.reporting.output_dir
        kwargs = dict(
            target=target, scan_id=self.scan_id,
            scan_duration=duration, profile=self.config.profile,
            total_requests=self._counter.total,
            total_candidates=total_candidates,
        )

        if "html" in fmts:
            HTMLReporter(out_dir).write(self.findings, **kwargs)
        if "json" in fmts:
            JSONReporter(out_dir).write(self.findings, **kwargs)
        if "csv" in fmts:
            CSVReporter(out_dir).write(self.findings, target,
                                       self.scan_id, duration)
        if "markdown" in fmts:
            MarkdownReporter(out_dir).write(self.findings, target,
                                            self.scan_id, duration)
