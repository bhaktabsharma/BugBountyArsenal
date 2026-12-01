"""
core/engine.py – PathSift v4 engine.
Fixes: metrics passed to HTTP client, scan isolated from report generation,
       final summary box printed, version from version.py.
"""
import uuid, asyncio, logging, datetime, traceback
from typing import Optional
from urllib.parse import urlparse

from version import VERSION, USER_AGENT
from config.loader import load_config
from core.state_machine import ScanState, CandidateState, FindingSeverity
from storage.database import init_db, get_session
from storage.repositories.scan_repo import ScanRepository
from storage.repositories.candidate_repo import CandidateRepository
from storage.repositories.finding_repo import FindingRepository
from models.scan import Scan
from models.candidate import Candidate
from models.finding import Finding
from http_client_pkg.client import ManagedHTTPClient
from budget.tracker import BudgetTracker
from rate_limit.limiter import RateLimiter
from request.parser import parse_target, load_scope_file, load_request_file
from candidates.discovery import discover_candidates
from candidates.dedup import deduplicate_candidates
from intelligence.scorer import prioritize_candidates
from baseline.collector import collect_baseline, _build_request_kwargs
from waf.detector import detect_waf
from os_detect.detector import detect_platform
from detection.progressive import run_progressive_detection
from false_positive.analyzer import analyze as analyze_fp
from confirmation.engine import confirm_finding
from url_processor.deduplicator import URLDeduplicator
from url_processor.normalizer import extract_host
from analytics.metrics import ScanMetrics, FindingMetric
from display.console import get_display, Verbosity

logger = logging.getLogger(__name__)


def _severity(vuln_type: str, confidence: float) -> str:
    if any(x in vuln_type for x in ("arbitrary_file_read","ssh_","aws_","gcp_","k8s_")):
        return FindingSeverity.CRITICAL.value if confidence >= 0.80 else FindingSeverity.HIGH.value
    if any(x in vuln_type for x in ("lfi","env_file","wp_config","db_config")):
        return FindingSeverity.HIGH.value if confidence >= 0.70 else FindingSeverity.MEDIUM.value
    return FindingSeverity.MEDIUM.value if confidence >= 0.60 else FindingSeverity.LOW.value


class ScanEngine:
    def __init__(self, profile="balanced", proxy=None, user_agent=None,
                 extra_headers=None, auth_cookies=None, custom_payloads_file=None,
                 concurrency=None, rate_limit=None, max_requests=None, db_url=None,
                 no_default_payloads=False, checkpoint_dir=None):
        self.cfg = load_config(profile)
        if concurrency:  self.cfg["concurrency"]    = concurrency
        if rate_limit:   self.cfg["rate_limit_rps"] = rate_limit
        if max_requests: self.cfg["max_requests"]   = max_requests
        self.proxy                = proxy
        self.user_agent           = user_agent or USER_AGENT
        self.extra_headers        = extra_headers or {}
        self.auth_cookies         = auth_cookies or {}
        self.custom_payloads_file = custom_payloads_file
        self.no_default_payloads  = no_default_payloads
        self.db_url               = db_url
        self.checkpoint_dir       = checkpoint_dir
        self._profile             = profile
        self._pause               = asyncio.Event(); self._pause.set()
        self._cancel              = asyncio.Event()
        self.scan_id: Optional[str]       = None
        self.metrics: Optional[ScanMetrics] = None
        # Counters for final summary
        self._obs_count   = 0
        self._fp_count    = 0
        self._fail_conf   = 0

    def pause(self):  self._pause.clear()
    def resume(self): self._pause.set()
    def cancel(self): self._cancel.set()

    async def start_from_url(self, url):           return await self._run([parse_target(url)])
    async def start_from_scope_file(self, path):   return await self._run(load_scope_file(path))
    async def start_from_request_file(self, path): return await self._run([load_request_file(path)])
    async def start_from_url_file(self, path):     return await self._run_streaming(path)
    async def resume_scan(self, scan_id):
        self.scan_id = scan_id; return await self._run([], resume_id=scan_id)

    # ── Standard pipeline ────────────────────────────────────────────────────
    async def _run(self, targets, resume_id=None):
        await init_db(self.db_url or "sqlite+aiosqlite:///pathsift.db")
        cfg     = self.cfg
        scan_id = resume_id or str(uuid.uuid4())
        self.scan_id = scan_id
        self.metrics = ScanMetrics(scan_id)
        disp = get_display()

        budget = BudgetTracker(
            max_total=cfg["max_requests"],
            max_per_candidate=cfg["max_requests_per_candidate"],
            max_per_host=cfg.get("max_per_host", cfg["max_requests"]//2))
        rate_limiter = RateLimiter(
            rps=cfg["rate_limit_rps"], jitter=cfg["jitter"],
            backoff_factor=cfg["backoff_factor"])

        async with get_session() as session:
            sr = ScanRepository(session); cr = CandidateRepository(session)
            if resume_id:
                scan = await sr.get(resume_id)
                if not scan: raise ValueError(f"Scan {resume_id} not found")
                candidates = await cr.list_incomplete(resume_id)
            else:
                scan = Scan(id=scan_id, state=ScanState.RUNNING.value, config=cfg,
                            created_at=datetime.datetime.utcnow(),
                            updated_at=datetime.datetime.utcnow())
                await sr.create(scan)
                candidates = []
                for t in targets:
                    candidates.extend(discover_candidates(scan_id, t))
                candidates = deduplicate_candidates(candidates)
                candidates = prioritize_candidates(candidates, cfg["min_score_threshold"])
                for c in candidates: await cr.create(c)
                scan.total_candidates = str(len(candidates))
                await sr.update_state(scan, ScanState.RUNNING.value)
                self.metrics.candidates_discovered = len(candidates)
                self.metrics.urls_total = len(targets)

        target_str = targets[0]["url"] if targets else f"resume:{resume_id}"
        disp.scan_start(scan_id, self._profile, target_str)

        # Pass metrics to HTTP client so it records every request
        async with ManagedHTTPClient(
            budget=budget, rate_limiter=rate_limiter,
            timeout=cfg["timeout"], proxy=self.proxy,
            user_agent=self.user_agent, extra_headers=self.extra_headers,
            metrics=self.metrics,   # ← fixes RPS=0.0
        ) as http:
            sem = asyncio.Semaphore(cfg["concurrency"])
            async def process(c):
                async with sem:
                    await self._process_candidate(c, http, cfg, scan, budget)
            try:
                await asyncio.gather(*[process(c) for c in candidates], return_exceptions=True)
            except asyncio.CancelledError: pass

        await self._finalize_scan(scan, budget)
        self._print_final_summary(budget, scan_id)
        return scan_id

    # ── Streaming pipeline ────────────────────────────────────────────────────
    async def _run_streaming(self, url_file: str):
        await init_db(self.db_url or "sqlite+aiosqlite:///pathsift.db")
        cfg     = self.cfg
        scan_id = str(uuid.uuid4())
        self.scan_id = scan_id
        self.metrics = ScanMetrics(scan_id)
        disp = get_display()

        budget = BudgetTracker(
            max_total=cfg["max_requests"],
            max_per_candidate=cfg["max_requests_per_candidate"],
            max_per_host=cfg.get("max_per_host", cfg["max_requests"]//2))
        rate_limiter = RateLimiter(
            rps=cfg["rate_limit_rps"], jitter=cfg["jitter"],
            backoff_factor=cfg["backoff_factor"])
        deduplicator = URLDeduplicator(tier2_dedup=True)

        async with get_session() as session:
            scan = Scan(id=scan_id, state=ScanState.RUNNING.value, config=cfg,
                        created_at=datetime.datetime.utcnow(),
                        updated_at=datetime.datetime.utcnow())
            await ScanRepository(session).create(scan)

        import os
        checkpoint_file = None
        if self.checkpoint_dir:
            os.makedirs(self.checkpoint_dir, exist_ok=True)
            checkpoint_file = f"{self.checkpoint_dir}/{scan_id}.checkpoint"

        disp.scan_start(scan_id, self._profile, f"file:{url_file}")

        async def _ticker():
            while not self._cancel.is_set():
                await asyncio.sleep(10)
                if self.metrics:
                    disp.stats_tick(
                        reqs_sent=self.metrics.requests_sent,
                        reqs_budget=cfg["max_requests"],
                        rps=self.metrics.requests_per_second(),
                        active_workers=self.metrics.active_workers(),
                        active_hosts=self.metrics.active_hosts(),
                        retries=0,
                        timeouts=self.metrics.requests_timeout,
                        concurrency=cfg["concurrency"],
                        queue_size=0,
                        findings=len(self.metrics.findings),
                    )

        ticker = asyncio.create_task(_ticker())

        async with ManagedHTTPClient(
            budget=budget, rate_limiter=rate_limiter,
            timeout=cfg["timeout"], proxy=self.proxy,
            user_agent=self.user_agent, extra_headers=self.extra_headers,
            metrics=self.metrics,
        ) as http:
            from url_processor.stream import StreamingURLProcessor
            processor = StreamingURLProcessor(url_file, deduplicator, checkpoint_file)
            sem = asyncio.Semaphore(cfg["concurrency"])
            tasks = []

            async for target in processor.stream_urls():
                if self._cancel.is_set(): break
                if not self._pause.is_set(): await self._pause.wait()

                candidates = discover_candidates(scan_id, target)
                candidates = deduplicate_candidates(candidates)
                candidates = prioritize_candidates(candidates, cfg["min_score_threshold"])
                self.metrics.candidates_discovered += len(candidates)
                self.metrics.urls_total += 1

                async with get_session() as session:
                    cr = CandidateRepository(session)
                    for c in candidates: await cr.create(c)

                for c in candidates:
                    async def _proc(cand=c):
                        async with sem:
                            await self._process_candidate(cand, http, cfg, scan, budget)
                    tasks.append(asyncio.create_task(_proc()))

                if len(tasks) >= cfg["concurrency"] * 4:
                    done, remaining = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    tasks = list(remaining)

            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            if processor: processor.clear_checkpoint()

        ticker.cancel()
        try: await ticker
        except asyncio.CancelledError: pass

        await self._finalize_scan(scan, budget)
        self._print_final_summary(budget, scan_id)
        return scan_id

    # ── Single candidate pipeline ─────────────────────────────────────────────
    async def _process_candidate(self, candidate, http, cfg, scan, budget):
        host  = extract_host(candidate.url)
        stage = "init"
        trace = []
        disp  = get_display()

        try:
            if self._cancel.is_set(): return
            disp.candidate_start(host, candidate.url, candidate.param_name,
                                 candidate.param_location, candidate.score or 0.0)

            if cfg["max_requests_per_candidate"] == 0:
                disp.candidate_skipped(candidate.param_name, "passive mode")
                await self._set_state(candidate, CandidateState.SKIPPED.value)
                return

            # Baseline
            stage = "baseline"
            await self._set_state(candidate, CandidateState.BASELINE.value)
            baseline = await collect_baseline(http, candidate, samples=cfg["baseline_samples"])
            if not baseline:
                disp.candidate_skipped(candidate.param_name, "baseline failed")
                await self._set_state(candidate, CandidateState.SKIPPED.value)
                if self.metrics: await self.metrics.record_candidate_tested(host)
                return

            async with get_session() as s: s.add(baseline)
            disp.baseline_collected(candidate.param_name, baseline.stability_score,
                                    baseline.avg_length, baseline.status_codes,
                                    baseline.avg_response_time * 1000)
            if baseline.stability_score < 0.5:
                disp.baseline_unstable(candidate.param_name, baseline.stability_score)
            trace.append(f"Baseline: stable={baseline.stability_score:.2f} len≈{baseline.avg_length:.0f}")

            # WAF + Platform
            stage = "waf"
            await self._set_state(candidate, CandidateState.WAF_CHECK.value)
            platform, waf_active = "unknown", False
            try:
                kw  = _build_request_kwargs(candidate)
                url = kw.pop("_override_url", None) or candidate.url
                probe = await http.request(candidate.method, url, candidate.id, **kw)
                if probe:
                    waf_info  = detect_waf(probe)
                    plat_info = detect_platform(probe)
                    candidate.waf_detected        = waf_info.get("vendor","none")
                    candidate.platform_inference  = plat_info.get("platform","unknown")
                    candidate.platform_confidence = plat_info.get("confidence",0.0)
                    platform   = plat_info.get("platform","unknown")
                    waf_active = waf_info.get("confidence",0) > 0.5
                    if waf_active:
                        disp.waf_detected(waf_info.get("vendor","?"), waf_info.get("confidence",0),
                                          cfg["rate_limit_rps"], max(1.0,cfg["rate_limit_rps"]*0.5),
                                          cfg["concurrency"], max(1,cfg["concurrency"]//2))
                        if self.metrics: await self.metrics.record_waf(waf_info.get("vendor","?"), False)
                    disp.platform_inferred(platform, candidate.platform_confidence)
                    if self.metrics: await self.metrics.record_platform(platform)
                    trace.append(f"WAF={candidate.waf_detected} Platform={platform}")
            except Exception as exc:
                logger.warning(f"WAF probe failed: {exc}")

            # Detection
            stage = "detection"
            await self._set_state(candidate, CandidateState.TESTING.value)
            try:
                detections = await run_progressive_detection(
                    http_client=http, candidate=candidate, baseline=baseline,
                    platform=platform, waf_detected=waf_active, profile=self._profile,
                    custom_payloads_file=self.custom_payloads_file,
                    enabled_encodings=cfg["enabled_encodings"],
                    no_default_payloads=self.no_default_payloads,
                )
            except Exception as exc:
                logger.error(f"Detection error [{candidate.param_name}]: {exc}")
                disp.candidate_error(candidate.url, candidate.param_name, stage,
                                     type(exc).__name__, str(exc), traceback.format_exc())
                await self._set_state(candidate, CandidateState.ERROR.value)
                return

            self._obs_count += len(detections)
            if self.metrics:
                for _ in detections: await self.metrics.record_observation()
            trace.append(f"Observations: {len(detections)}")

            if not detections:
                await self._set_state(candidate, CandidateState.COMPLETED.value)
                if self.metrics: await self.metrics.record_candidate_tested(host)
                return

            # FP Analysis
            stage = "fp_analysis"
            await self._set_state(candidate, CandidateState.FP_ANALYSIS.value)
            real = []
            for d in detections:
                try:
                    fp = analyze_fp(d, None, baseline)
                    if fp.is_fp:
                        self._fp_count += 1
                        disp.fp_rejected(candidate.param_name, fp.fp_type,
                                         fp.explanation, fp.recommended_action)
                        trace.append(f"FP rejected: {fp.fp_type}")
                        if self.metrics: await self.metrics.record_fp_suppressed(fp.fp_type)
                    else:
                        real.append(d)
                except Exception as exc:
                    logger.warning(f"FP error: {exc}")
                    real.append(d)

            if not real:
                await self._set_state(candidate, CandidateState.COMPLETED.value)
                if self.metrics: await self.metrics.record_candidate_tested(host)
                return

            best = max(real, key=lambda d: d.confidence)

            # Confirmation
            stage = "confirmation"
            await self._set_state(candidate, CandidateState.CONFIRMING.value)
            disp.confirmation_start(candidate.param_name, best.status, best.confidence)
            trace.append(f"Confirming: {best.status} conf={best.confidence:.2f}")

            try:
                conf = await confirm_finding(http, candidate, baseline, best,
                                             attempts=cfg["confirmation_attempts"],
                                             strict=cfg["strict_confirmation"])
            except Exception as exc:
                logger.error(f"Confirmation error: {exc}")
                self._fail_conf += 1
                await self._set_state(candidate, CandidateState.ERROR.value)
                return

            for m in conf.methods_passed: disp.confirmation_method(m, True)
            for m in conf.methods_failed: disp.confirmation_method(m, False)
            disp.confirmation_complete(conf.methods_passed, conf.methods_failed,
                                       conf.promoted_status, conf.promoted_confidence)

            if baseline.stability_score < 0.5:
                if conf.promoted_status == "confirmed": conf.promoted_status = "high_confidence"
                conf.promoted_confidence *= 0.85

            if conf.promoted_status in ("potential","needs_manual_review"):
                if not conf.methods_passed: self._fail_conf += 1

            stage = "storing"
            trace.append(f"Final: {conf.promoted_status} conf={conf.promoted_confidence:.2f}")
            await self._store_finding(candidate, best, conf, scan)
            disp.detector_trace(trace)

            state_map = {
                "confirmed":          CandidateState.CONFIRMED.value,
                "high_confidence":    CandidateState.CONFIRMED.value,
                "potential":          CandidateState.POTENTIAL.value,
                "needs_manual_review":CandidateState.MANUAL_REVIEW.value,
            }
            await self._set_state(candidate, state_map.get(conf.promoted_status, CandidateState.COMPLETED.value))

            if self.metrics:
                await self.metrics.record_confirmation("direct_replay" in conf.methods_passed)
                await self.metrics.record_finding(FindingMetric(
                    status=conf.promoted_status,
                    vuln_type=best.vuln_type or "path_traversal",
                    host=host, param=candidate.param_name,
                    confidence=conf.promoted_confidence,
                    payload=best.payload,
                    requests_to_find=0, elapsed_to_find=0.0,
                ))

        except asyncio.CancelledError:
            await self._set_state(candidate, CandidateState.ERROR.value)
        except Exception as exc:
            tb = traceback.format_exc()
            logger.error(f"UNHANDLED [{stage}] {candidate.param_name}@{candidate.url}: {exc}")
            disp.candidate_error(candidate.url, candidate.param_name,
                                 stage, type(exc).__name__, str(exc), tb)
            await self._set_state(candidate, CandidateState.ERROR.value)
        finally:
            if self.metrics: await self.metrics.record_candidate_tested(host)

    async def _set_state(self, candidate, state):
        candidate.state = state; candidate.updated_at = datetime.datetime.utcnow()
        try:
            async with get_session() as s: await s.merge(candidate)
        except Exception as e: logger.debug(f"State save failed: {e}")

    async def _store_finding(self, candidate, detection, conf, scan):
        endpoint  = urlparse(candidate.url).path
        vuln_type = detection.vuln_type or "path_traversal"
        async with get_session() as session:
            fr = FindingRepository(session)
            if await fr.exists(scan.id, endpoint, candidate.method,
                               candidate.param_name, candidate.param_location, vuln_type):
                return
            ev = dict(detection.evidence)
            ev.update({
                "methods_passed":    conf.methods_passed,
                "methods_failed":    conf.methods_failed,
                "reproducibility":   conf.ratio,
                "signal_count":      detection.signal_count,
                "signal_types":      [s.signal_type for s in (detection.signals or [])],
                "why_confirmed":     detection.why_confirmed,
                "why_rejected":      detection.why_rejected,
                "file_content_quality": detection.file_content_quality,
                "observations_total":   self._obs_count,
                "fp_rejected_total":    self._fp_count,
            })
            sev = _severity(vuln_type, conf.promoted_confidence)
            f   = Finding(
                id=str(uuid.uuid4()), scan_id=scan.id, candidate_id=candidate.id,
                vulnerability_type=vuln_type,
                detection_method=detection.detection_reason or "multi-signal",
                status=conf.promoted_status, severity=sev,
                confidence=conf.promoted_confidence,
                target_url=candidate.url, endpoint=endpoint,
                http_method=candidate.method, param_name=candidate.param_name,
                param_location=candidate.param_location,
                original_value=candidate.original_value,
                test_payload=detection.payload,
                transformation_chain=[detection.transformation or "plain"],
                injected_value=detection.injected_value, evidence=ev,
                confirmation_attempts=conf.attempts,
                successful_confirmations=conf.successes,
                reproducibility_ratio=conf.ratio,
                waf_detected=candidate.waf_detected,
                platform_inference=candidate.platform_inference,
                created_at=datetime.datetime.utcnow(),
            )
            await fr.create(f)

        sev_l = f"[{sev.upper()}]"
        logger.info(f"FINDING {sev_l} {conf.promoted_status}: {vuln_type} "
                    f"[{candidate.param_location}] {candidate.param_name!r} "
                    f"conf={conf.promoted_confidence:.2f} fq={detection.file_content_quality:.2f}")
        get_display().finding_confirmed(
            conf.promoted_status, sev, vuln_type,
            candidate.param_name, candidate.param_location, candidate.url,
            detection.payload, conf.promoted_confidence,
            conf.methods_passed, detection.signal_count,
        )

    async def _finalize_scan(self, scan, budget):
        async with get_session() as session:
            sr = ScanRepository(session)
            s  = await sr.get(scan.id)
            if s and s.state not in (ScanState.CANCELLED.value, ScanState.FAILED.value):
                s.state          = ScanState.COMPLETED.value
                s.total_requests = str(budget.total_used())
                await sr.update_state(s, ScanState.COMPLETED.value)

    def _print_final_summary(self, budget, scan_id: str):
        """Print the professional final summary box required by the v4 spec."""
        m    = self.metrics
        snap = m.snapshot() if m else {}
        p    = snap.get("progress", {})
        r    = snap.get("requests", {})
        f    = snap.get("findings", {}).get("by_status", {})

        W = 52
        line  = "=" * W
        def row(label, value, width=W):
            label_s = f"{label}"
            value_s = str(value)
            pad = width - 2 - len(label_s) - len(value_s)
            return f"  {label_s}{' '*max(1,pad)}{value_s}"

        print(f"\n{line}")
        print(f"  PATHSIFT {VERSION} SCAN SUMMARY")
        print(line)
        print(row("URLs parsed",               f"{p.get('urls_total',0):,}"))
        print(row("Parameters discovered",     f"{p.get('candidates_discovered',0):,}"))
        print(row("Eligible candidates",        f"{p.get('candidates_tested',0):,}"))
        print(row("Payloads executed",          f"{p.get('payloads_executed',0):,}"))
        print(row("HTTP requests",              f"{r.get('total', budget.total_used()):,}"))
        print(line)
        print(row("Confirmed",                  f.get("confirmed",0)))
        print(row("High Confidence",            f.get("high_confidence",0)))
        print(row("Potential",                  f.get("potential",0)))
        print(row("Manual Review",              f.get("needs_manual_review",0)))
        print(row("Observations (pre-FP)",      self._obs_count))
        print(row("FP rejected",                self._fp_count))
        print(line)
        print(row("WAF events",                 snap.get("waf",{}).get("blocks",0)))
        print(row("429 responses",              r.get("rate_limited",0)))
        print(row("Timeouts",                   r.get("timeouts",0)))
        print(line)
        elapsed = m.elapsed_seconds() if m else 0
        mins, secs = divmod(int(elapsed), 60)
        print(row("Duration",                   f"{mins}m {secs}s"))
        print(row("Average RPS",                f"{r.get('per_second',0):.1f}"))
        print(row("Average latency",            f"{r.get('avg_latency_ms',0):.0f}ms"))
        print(f"{line}\n")

        # Per-finding box for confirmed results
        confirmed_list = snap.get("findings",{}).get("by_status",{})
        if confirmed_list.get("confirmed",0) > 0 and m:
            for fm in [x for x in m.findings if x.status == "confirmed"][:3]:
                print(line)
                print("  CONFIRMED FINDING")
                print(line)
                print(row("Parameter",    fm.param))
                print(row("Vulnerability","LFI / Path Traversal"))
                print(row("Raw Payload",  fm.payload[:40]))
                print(row("Confidence",   f"{fm.confidence:.0%}"))
                print(row("Host",         fm.host))
                print("  Manual verification: See report for reproduction URL")
                print(f"{line}\n")

    def get_analytics(self) -> dict:
        return self.metrics.snapshot() if self.metrics else {}

    def _format_analytics(self) -> str:
        return ""


async def get_scan_status(scan_id: str) -> dict:
    async with get_session() as session:
        scan       = await ScanRepository(session).get(scan_id)
        if not scan: return {"error": f"Scan {scan_id} not found"}
        candidates = await CandidateRepository(session).list_for_scan(scan_id)
        findings   = await FindingRepository(session).list_for_scan(scan_id)
    sc: dict = {}
    for c in candidates: sc[c.state] = sc.get(c.state,0)+1
    fs: dict = {}
    for f in findings:   fs[f.status] = fs.get(f.status,0)+1
    return {"scan_id":scan_id,"state":scan.state,"created_at":str(scan.created_at),
            "total_candidates":len(candidates),"requests_used":scan.total_requests or "0",
            "candidate_states":sc,"findings":fs,"total_findings":len(findings)}
