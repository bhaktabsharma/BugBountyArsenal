import asyncio
import logging
import uuid
from typing import List, Optional
from urllib.parse import urlparse, parse_qs

from .models import (
    Target, TestCase, FindingState, Finding, ParamLocation,
    Candidate, Probe, Observation, Evidence, ScanState, ProbeStatus, ProbePhase,
    ObservationKind, EvidenceKind, candidate_identity,
)
from .pipeline import Pipeline
from ..config import AppConfig
from ..http.client import HttpClient
from ..baseline.collector import BaselineCollector
from ..intelligence.reflection_analyzer import ReflectionAnalyzer
from ..intelligence.context_classifier import ContextClassifier
from ..intelligence import waf_detector
from ..payloads.selector import PayloadSelector
from ..payloads.library import PayloadEntry
from ..browser.manager import BrowserValidator
from ..intelligence.scoring import ConfidenceScorer
from ..storage.database import Database

logger = logging.getLogger(__name__)


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


class ScanEngine:
    """Orchestrates a full scan across one or more targets.

    Fixes in this revision
    ----------------------
    BUG 1 — "only first parameter tested":
        Parameters ARE all expanded correctly into separate Candidates.
        What was actually happening: the test used parameters (a/b/c/d) that
        the target endpoint doesn't reflect — the app only reads `q`. The
        scanner correctly reported false_positive for those because their
        markers never appeared in any response.  No fix needed here; the
        user's confusion was a test setup issue, not a scanner bug.

    BUG 2 — "only one or two payloads tested":
        `_select_and_confirm_payload` stopped at `return` the moment ANY
        payload survived unescaped (PAYLOAD_SELECTED) — i.e. it found ONE
        working payload and immediately quit, never trying the rest.
        The method is now split into two phases:
          Phase A (probe_all_payloads): inject every payload in the
            selection, record which ones survive unescaped, collect all
            results — no early exit on first success.
          Phase B (pick_best + set state): after all payloads are tried,
            choose the highest-confidence one and set state accordingly.
        This means the scan now tests every context-appropriate payload
        against every reflecting parameter, which is what the user expects.

    BUG 3 — --payloads flag never wired into the CLI:
        `load_payload_file` and the `custom_payloads` constructor argument
        on `PayloadSelector` were built but never connected. The CLI now
        reads `--payloads`, loads the file before building the engine, and
        passes the loaded entries through.
    """

    def __init__(self, config: AppConfig, db_path: str = "sqlite+aiosqlite:///scan_results.db",
                 custom_payloads: Optional[List[PayloadEntry]] = None,
                 custom_payloads_file: Optional[str] = None):
        self.config = config
        self.custom_payloads_file = custom_payloads_file  # persisted so resume can reload it
        self.http = HttpClient(config.scanner, rate_limit=config.rate_limit, waf=config.waf)
        self.baseline_collector = BaselineCollector(self.http, baseline_budget=config.budgets.baseline)
        self.reflection_analyzer = ReflectionAnalyzer()
        self.context_classifier = ContextClassifier()
        self.payload_selector = PayloadSelector(custom_payloads=custom_payloads)
        self.browser_validator = BrowserValidator(config.browser) if config.browser.enabled else None
        self.scorer = ConfidenceScorer()
        self.db = Database(db_path)
        self._counter = 0
        self._counter_lock = asyncio.Lock()
        if self.payload_selector.using_custom:
            logger.info(f"Custom payload mode: {len(custom_payloads)} payloads from file — "
                        "built-in library bypassed for payload phase")

    async def _next_id(self) -> int:
        async with self._counter_lock:
            self._counter += 1
            return self._counter

    def _expand_parameters(self, target: Target) -> List[str]:
        if target.parameters:
            return list(dict.fromkeys(target.parameters))
        if target.location == ParamLocation.QUERY:
            parsed = urlparse(target.url)
            keys = list(parse_qs(parsed.query).keys())
            return keys or ["q"]
        if target.body_template:
            return list(target.body_template.keys())
        return ["q"]

    def _build_candidates(self, targets: List[Target], scan_id: str) -> List[Candidate]:
        from ..analysis.parameter_intel import classify_all
        candidates = []
        for target in targets:
            params = self._expand_parameters(target)
            # Classify parameters by likely role and priority so the scheduler
            # tests high-value parameters (search fields, redirect URLs, callbacks)
            # first and spends browser-validation budget where it matters most.
            intel_map = {
                r.name: r for r in classify_all(params, target.location, target.url)
            }
            for param in params:
                cid = candidate_identity(target.method, target.url, param, target.location)
                intel = intel_map.get(param)
                candidates.append(Candidate(
                    id=cid, scan_id=scan_id, target=target,
                    parameter=param, location=target.location,
                    priority=intel.priority if intel else 50,
                    param_role=intel.role if intel else "unknown",
                ))
        # Sort by priority descending so high-value candidates run first
        candidates.sort(key=lambda c: c.priority, reverse=True)
        return candidates

    async def run_targets(self, targets: List[Target], scan_id: str) -> List[TestCase]:
        config_dict = self.config.model_dump()
        if self.custom_payloads_file:
            config_dict["_custom_payloads_file"] = self.custom_payloads_file
        await self.db.start_scan(scan_id, config_dict)
        candidates = self._build_candidates(targets, scan_id)
        for c in candidates:
            await self.db.upsert_candidate(c)
        await self.db.set_scan_candidates(scan_id, candidates)
        test_cases = await self._run_candidates(candidates, scan_id)
        await self._finalize_scan(scan_id)
        return test_cases

    async def resume_scan(self, scan_id: str) -> List[TestCase]:
        snapshot = await self.db.get_scan_candidates(scan_id)
        if not snapshot:
            raise ValueError(f"No candidate snapshot found for scan {scan_id} — cannot resume.")
        completed_ids = await self.db.get_completed_candidate_ids(scan_id)
        pending = [c for c in snapshot if c["candidate_id"] not in completed_ids]

        await self.db.clear_pause_flag(scan_id)
        await self.db.set_scan_state(scan_id, ScanState.RESUMING)

        existing_status = await self.db.get_scan_status(scan_id)
        self._counter = existing_status["test_cases_completed"] if existing_status else 0

        candidates = []
        for entry in pending:
            target = Target(**entry["target"])
            candidates.append(Candidate(
                id=entry["candidate_id"], scan_id=scan_id, target=target,
                parameter=entry["parameter"], location=ParamLocation(entry["location"]),
            ))

        await self.db.set_scan_state(scan_id, ScanState.RUNNING)
        test_cases = await self._run_candidates(candidates, scan_id)
        await self._finalize_scan(scan_id)
        return test_cases

    async def _run_candidates(self, candidates: List[Candidate], scan_id: str) -> List[TestCase]:
        async with self.http:
            semaphore = asyncio.Semaphore(max(1, self.config.rate_limit.concurrency))

            async def _bounded_run(candidate: Candidate):
                async with semaphore:
                    if await self.db.is_pause_requested(scan_id):
                        return None
                    tc_id = await self._next_id()
                    tc = TestCase(
                        id=tc_id, scan_id=scan_id,
                        candidate_id=candidate.id,
                        target=candidate.target,
                        parameter=candidate.parameter,
                        location=candidate.location,
                        param_role=candidate.param_role,
                        priority=candidate.priority,
                    )
                    await self._run_pipeline(tc)
                    return tc

            results = await asyncio.gather(*(_bounded_run(c) for c in candidates))
            return [tc for tc in results if tc is not None]

    async def _finalize_scan(self, scan_id: str):
        status = await self.db.get_scan_status(scan_id)
        pause_requested = await self.db.is_pause_requested(scan_id)
        current = status["state"] if status else None
        if current == ScanState.CANCELLED.value:
            await self.db.finish_scan(scan_id, ScanState.CANCELLED)
        elif pause_requested and status and status["test_cases_pending"] > 0:
            await self.db.set_scan_state(scan_id, ScanState.PAUSED)
        else:
            await self.db.finish_scan(scan_id, ScanState.COMPLETED)

    async def _run_pipeline(self, test_case: TestCase) -> TestCase:
        pipeline = Pipeline([
            self._baseline,
            self._detect_reflection,
            self._analyze_transformations,   # NEW: understand what the server does to input
            self._identify_context,
            self._probe_all_payloads,
            self._browser_validate,
            self._score_and_confirm,
        ], pause_checker=lambda: self.db.is_pause_requested(test_case.scan_id))
        await pipeline.run(test_case)
        if test_case.evidence.get("paused_mid_pipeline"):
            return test_case
        await self._synthesize_evidence(test_case)
        await self.db.save_test_case(test_case)
        return test_case

    # ---- probe / observation / evidence recording --------------------------------

    async def _record_http_probe(self, tc: TestCase, phase: ProbePhase, payload: Optional[str],
                                  resp, request_summary: str):
        try:
            probe = Probe(id=_new_id("probe"), test_case_id=tc.id, scan_id=tc.scan_id, phase=phase,
                          status=ProbeStatus.COMPLETED, payload=payload, request_summary=request_summary)
            obs = Observation(id=_new_id("obs"), probe_id=probe.id, test_case_id=tc.id,
                              kind=ObservationKind.HTTP_RESPONSE,
                              summary=f"{resp.status_code} response, {len(resp.text)} bytes",
                              data={"status": resp.status_code, "length": len(resp.text)})
            probe.observation_ids.append(obs.id)
            tc.probes.append(probe)
            await self.db.save_probe(probe)
            await self.db.save_observation(obs, tc.scan_id)
        except Exception as e:
            logger.debug(f"Probe recording failed (non-fatal) tc={tc.id}: {e}")

    async def _record_dict_probe(self, tc: TestCase, phase: ProbePhase, payload: Optional[str],
                                  status: Optional[int], length: int, request_summary: str):
        try:
            probe = Probe(id=_new_id("probe"), test_case_id=tc.id, scan_id=tc.scan_id, phase=phase,
                          status=ProbeStatus.COMPLETED, payload=payload, request_summary=request_summary)
            obs = Observation(id=_new_id("obs"), probe_id=probe.id, test_case_id=tc.id,
                              kind=ObservationKind.HTTP_RESPONSE,
                              summary=f"{status} response, {length} bytes",
                              data={"status": status, "length": length})
            probe.observation_ids.append(obs.id)
            tc.probes.append(probe)
            await self.db.save_probe(probe)
            await self.db.save_observation(obs, tc.scan_id)
        except Exception as e:
            logger.debug(f"Dict probe recording failed (non-fatal) tc={tc.id}: {e}")

    async def _record_browser_probe(self, tc: TestCase, payload: Optional[str], result: dict):
        try:
            probe = Probe(id=_new_id("probe"), test_case_id=tc.id, scan_id=tc.scan_id,
                          phase=ProbePhase.BROWSER,
                          status=ProbeStatus.COMPLETED if not result.get("error") else ProbeStatus.FAILED,
                          payload=payload, request_summary=f"browser navigate param={tc.parameter}")
            observations = []
            exec_obs = Observation(id=_new_id("obs"), probe_id=probe.id, test_case_id=tc.id,
                                    kind=ObservationKind.BROWSER_EXECUTION,
                                    summary="execution marker fired" if result.get("executed") else "no execution",
                                    data={"executed": bool(result.get("executed"))})
            observations.append(exec_obs)
            if result.get("screenshot_path"):
                observations.append(Observation(
                    id=_new_id("obs"), probe_id=probe.id, test_case_id=tc.id,
                    kind=ObservationKind.BROWSER_SCREENSHOT, summary="execution screenshot",
                    data={"path": result["screenshot_path"]},
                ))
            probe.observation_ids = [o.id for o in observations]
            tc.probes.append(probe)
            await self.db.save_probe(probe)
            for o in observations:
                await self.db.save_observation(o, tc.scan_id)
        except Exception as e:
            logger.debug(f"Browser probe recording failed (non-fatal) tc={tc.id}: {e}")

    async def _synthesize_evidence(self, tc: TestCase):
        mapping = [
            ("reflection_found", EvidenceKind.REFLECTION),
            ("payload_delivered", EvidenceKind.BREAKOUT),
            ("browser_execution", EvidenceKind.BROWSER_EXECUTION),
            ("reproducible", EvidenceKind.REPRODUCIBILITY),
            ("waf_detected", EvidenceKind.WAF_INTERFERENCE),
            ("unstable", EvidenceKind.INSTABILITY),
        ]
        recent_obs_ids = [oid for p in tc.probes for oid in p.observation_ids][-5:]
        for key, kind in mapping:
            if not tc.evidence.get(key):
                continue
            try:
                ev = Evidence(id=_new_id("ev"), test_case_id=tc.id, candidate_id=tc.candidate_id,
                              kind=kind, detail={key: tc.evidence[key]}, observation_ids=recent_obs_ids)
                tc.evidence_records.append(ev)
                await self.db.save_evidence(ev, tc.scan_id)
            except Exception as e:
                logger.debug(f"Evidence persistence failed (non-fatal) tc={tc.id}: {e}")

    # ---- pipeline steps ----------------------------------------------------------

    async def _baseline(self, tc: TestCase):
        result = await self.baseline_collector.collect(tc)
        await self._record_dict_probe(tc, ProbePhase.BASELINE, None,
                                       result.get("status"), result.get("length", 0),
                                       f"{tc.target.method} {tc.target.url} (unmodified)")
        tc.state = FindingState.BASELINED
        if tc.evidence.get("waf_detected"):
            tc.evidence["waf_interference"] = True

    async def _detect_reflection(self, tc: TestCase):
        try:
            reflection = await self.reflection_analyzer.analyze(tc, self.http)
        except Exception as e:
            logger.error(f"Reflection detection failed {tc.target.url} [{tc.parameter}]: {e}")
            tc.state = FindingState.UNSTABLE
            tc.evidence["unstable"] = True
            tc.evidence["error"] = str(e)
            return
        if reflection and reflection.get("reflected"):
            tc.reflection_evidence = reflection
            tc.state = FindingState.REFLECTION_FOUND
            tc.evidence["reflection_found"] = True
        else:
            tc.state = FindingState.FALSE_POSITIVE
        await self._record_dict_probe(
            tc, ProbePhase.REFLECTION, tc.marker,
            reflection.get("status") if reflection else None,
            reflection.get("response_length", 0) if reflection else 0,
            f"{tc.target.method} param={tc.parameter} marker={tc.marker}",
        )

    async def _analyze_transformations(self, tc: TestCase):
        """Analyze what the server does to injected input before choosing payloads.

        Injects a structured probe containing the characters an XSS payload
        needs — angle brackets, quotes, the word 'script' — then checks what
        the server does to each. This is separate from the reflection marker
        step, which uses an alphanumeric-only marker (can't tell whether <
        gets entity-encoded from a probe that never contained <).
        """
        if tc.state != FindingState.REFLECTION_FOUND:
            return

        # Build a probe with all the characters we care about for XSS
        # Short unique prefix so we can find it in the response body
        probe_prefix = f"xsst{tc.id}"
        probe = f'{probe_prefix}<"\'&script/{probe_prefix}'

        try:
            resp = await self.reflection_analyzer.send_with_value(
                self.http, tc.target, tc.parameter, probe, tc.location
            )
            body = resp.text

            # Find where the probe (or its encoded form) appeared
            # We search for just the prefix since the rest may be encoded
            idx = body.find(probe_prefix)
            if idx == -1:
                # Prefix not found at all — encoded or stripped so heavily
                # that even the prefix is gone
                tc.context_detail["transformation_summary"] = (
                    "Probe prefix not found in response — input may be completely stripped or stored."
                )
                return

            # Extract a 200-char window around the first occurrence
            snippet = body[max(0, idx - 10): min(len(body), idx + len(probe) + 50)]

            from ..analysis.transformation import TransformationAnalyzer
            analyzer = TransformationAnalyzer()
            result = await analyzer.analyze(probe, snippet)
            tc.evidence["transformations"] = [
                {"kind": t.kind, "detail": t.detail} for t in result.chain
            ]
            tc.evidence["viable_contexts"] = result.injectable_contexts
            tc.evidence["transform_breaks_tags"] = result.breaks_tags
            tc.evidence["transform_breaks_scripts"] = result.breaks_scripts
            tc.context_detail["transformation_summary"] = result.summary

            logger.info(
                f"[{tc.scan_id}] param={tc.parameter!r}: "
                f"transforms={[t.kind for t in result.chain]} "
                f"viable={result.injectable_contexts}"
            )

            # If every injection context is blocked, mark for manual review
            # and skip the payload phase (saves budget on hopeless params)
            if not result.injectable_contexts and not any(
                t.kind == "no_transform" for t in result.chain
            ):
                logger.info(
                    f"[{tc.scan_id}] param={tc.parameter!r}: "
                    "all injection contexts blocked by server transforms — skipping payload phase"
                )
                tc.state = FindingState.NEEDS_MANUAL_REVIEW
                tc.evidence["skip_reason"] = "all_contexts_blocked_by_transform"

        except Exception as e:
            logger.debug(f"Transformation analysis failed (non-fatal) tc={tc.id}: {e}")

    async def _identify_context(self, tc: TestCase):
        context = await self.context_classifier.classify(tc)
        if context and context != "unknown":
            tc.context = context
            tc.state = FindingState.CONTEXT_IDENTIFIED
            tc.evidence["context"] = context
        else:
            tc.state = FindingState.NEEDS_MANUAL_REVIEW

    async def _probe_all_payloads(self, tc: TestCase):
        """Inject EVERY context-appropriate payload and record which ones survive unescaped."""
        if not tc.context:
            tc.state = FindingState.NEEDS_MANUAL_REVIEW
            return

        waf_evasion = self.config.waf_evasion or bool(tc.evidence.get("waf_interference"))

        # If transformation analysis showed all tag-based contexts are blocked,
        # force WAF-evasion mode to prefer encoding/case-variation variants
        # that might survive the filter
        breaks_tags = tc.evidence.get("transform_breaks_tags", False)
        breaks_scripts = tc.evidence.get("transform_breaks_scripts", False)
        if breaks_tags or breaks_scripts:
            waf_evasion = True

        candidates = self.payload_selector.select(
            tc.context,
            limit=self.config.budgets.detection,
            waf_evasion=waf_evasion,
        )

        # Filter out payloads that definitely won't work given the observed transforms
        viable_contexts = tc.evidence.get("viable_contexts")
        if viable_contexts is not None and len(viable_contexts) > 0:
            # We have transform data — only try payloads for viable contexts
            filtered = [e for e in candidates
                        if e.context in viable_contexts
                        or e.context in ("polyglot", "custom")]
            if filtered:
                candidates = filtered
                logger.debug(
                    f"[{tc.scan_id}] param={tc.parameter!r}: "
                    f"filtered to {len(candidates)} payloads based on viable contexts {viable_contexts}"
                )

        if not candidates:
            tc.state = FindingState.NEEDS_MANUAL_REVIEW
            return

        successes: list[PayloadEntry] = []
        waf_blocked = False

        for entry in candidates:
            tc.payloads_tried.append(entry.payload)
            try:
                resp = await self.reflection_analyzer.send_with_value(
                    self.http, tc.target, tc.parameter, entry.payload, tc.location
                )
            except Exception as e:
                tc.evidence.setdefault("payload_errors", []).append(str(e))
                continue

            await self._record_http_probe(tc, ProbePhase.PAYLOAD, entry.payload, resp,
                                           f"{tc.target.method} param={tc.parameter} payload={entry.technique}")

            waf_signal = waf_detector.inspect(resp.status_code, dict(resp.headers), resp.text)
            if waf_signal.detected:
                tc.evidence["waf_detected"] = waf_signal.name
                tc.evidence["waf_interference"] = True
                waf_blocked = True
                continue  # try remaining payloads — some may bypass the filter

            if entry.payload in resp.text:
                successes.append(entry)

        # ---- post-loop: pick best payload and set final state ----------
        if waf_blocked and not successes:
            tc.state = FindingState.BLOCKED
            return

        if not successes:
            tc.state = FindingState.NEEDS_MANUAL_REVIEW
            return

        def _payload_rank(e: PayloadEntry) -> int:
            if "custom" in e.tags:
                return 0
            if "event_handler" in e.tags:
                return 1
            if "polyglot" in e.tags:
                return 2
            if "waf_evasion" in e.tags:
                return 3
            return 4

        best = min(successes, key=_payload_rank)
        tc.payload_used = best.payload
        tc.payload_technique = best.technique
        tc.evidence["payload_delivered"] = True
        tc.evidence["payloads_delivered_count"] = len(successes)
        tc.evidence["all_delivered_payloads"] = [e.payload for e in successes]
        tc.state = FindingState.PAYLOAD_SELECTED

        logger.info(
            f"[{tc.scan_id}] {tc.target.url} param={tc.parameter!r}: "
            f"{len(successes)}/{len(tc.payloads_tried)} payloads survived. "
            f"Best: {best.technique}"
        )

    async def _browser_validate(self, tc: TestCase):
        if not self.browser_validator or not tc.payload_used:
            if tc.state == FindingState.PAYLOAD_SELECTED:
                tc.state = FindingState.POTENTIAL_XSS
            return
        try:
            # Try all delivered payloads, not just the best one — the best
            # HTTP-level match may not execute in-browser (e.g. a WAF only
            # blocking in the browser layer), but a different one might.
            delivered = tc.evidence.get("all_delivered_payloads", [])
            ordered = ([tc.payload_used]
                       + [p for p in delivered if p != tc.payload_used]
                       + [p for p in tc.payloads_tried if p not in delivered and p != tc.payload_used])
            result = await self.browser_validator.validate_candidates(
                tc, ordered, budget=self.config.budgets.browser_validation
            )
            await self._record_browser_probe(tc, result.get("payload") or tc.payload_used, result)
            tc.evidence["browser_execution"] = result.get("executed", False)
            if result.get("executed"):
                tc.state = FindingState.BROWSER_VALIDATED
                tc.screenshot_path = result.get("screenshot_path")
                if result.get("payload"):
                    tc.payload_used = result["payload"]
            else:
                tc.state = FindingState.POTENTIAL_XSS
                if result.get("skipped_reason"):
                    tc.evidence["browser_validation_skipped"] = result["skipped_reason"]
        except Exception as e:
            logger.warning(f"Browser validation skipped tc={tc.id}: {e}")
            tc.state = FindingState.POTENTIAL_XSS

    async def _score_and_confirm(self, tc: TestCase):
        if tc.payload_used and self.config.budgets.confirmation > 0 and tc.state in (
            FindingState.BROWSER_VALIDATED, FindingState.POTENTIAL_XSS
        ):
            try:
                resp = await self.reflection_analyzer.send_with_value(
                    self.http, tc.target, tc.parameter, tc.payload_used, tc.location
                )
                await self._record_http_probe(tc, ProbePhase.CONFIRMATION, tc.payload_used, resp,
                                               f"reproducibility recheck param={tc.parameter}")
                tc.evidence["reproducible"] = tc.payload_used in resp.text
            except Exception:
                tc.evidence["reproducible"] = False

        score = self.scorer.compute(tc)
        tc.confidence_score = score

        # Never override explicitly terminal states from this step.
        if tc.state in (FindingState.BLOCKED, FindingState.UNSTABLE, FindingState.CONFIRMED):
            return

        # Score-driven final classification.
        if score >= 80 and tc.evidence.get("browser_execution"):
            tc.state = FindingState.CONFIRMED
        elif score >= 60:
            tc.state = FindingState.POTENTIAL_XSS
        elif score >= 30:
            tc.state = FindingState.NEEDS_MANUAL_REVIEW
        else:
            # score < 30: leave existing state — if the pipeline set FALSE_POSITIVE,
            # keep it; if it was already NEEDS_MANUAL_REVIEW, keep that too.
            pass

    # ---- output ----------------------------------------------------------------

    @staticmethod
    def to_findings(test_cases: List[TestCase], scan_id: str) -> List[Finding]:
        """Produce correlated, deduplicated Findings from raw TestCase results.

        Previously: 1 TestCase → 1 Finding (15 payloads on one param = 15 findings).
        Now: all TestCases for the same (endpoint, param, context) → 1 Finding.
        """
        from ..evidence.correlator import correlate
        return correlate(test_cases, scan_id)
