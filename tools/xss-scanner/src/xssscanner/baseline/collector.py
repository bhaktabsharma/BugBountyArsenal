import logging
logger = logging.getLogger(__name__)
from ..core.models import TestCase
from ..http.client import HttpClient
from ..intelligence import waf_detector
from ..analysis.csp import analyze as analyze_csp
from ..analysis.framework import detect as detect_framework
from ..detection.dom import analyze_static as dom_analyze_static


class BaselineCollector:
    """Captures the normal (un-injected) response for a target so later
    steps can diff against it.

    v0.2.0: now actually uses `budgets.baseline` (previously defined in
    config and completely ignored) to retry a flaky baseline request
    instead of giving up after one attempt, and runs the WAF fingerprint
    check so a blocked baseline is flagged immediately rather than treated
    as a normal 200.

    v0.4.0: also runs CSP analysis on the baseline response headers so the
    confidence scorer and reporter have accurate exploitability context.
    """

    def __init__(self, http: HttpClient, baseline_budget: int = 3):
        self.http = http
        self.baseline_budget = max(1, baseline_budget)

    async def collect(self, test_case: TestCase) -> dict:
        target = test_case.target
        last_exc = None
        for attempt in range(self.baseline_budget):
            try:
                resp = await self.http.request(target.method, target.url, headers=target.headers,
                                                 cookies=target.cookies)
                resp_headers = dict(resp.headers)
                test_case.evidence["baseline_status"] = resp.status_code
                test_case.evidence["baseline_length"] = len(resp.text)
                test_case.evidence["baseline_headers"] = resp_headers

                # WAF detection (signature-only on baseline to avoid false-firing
                # on legitimate 403 auth pages)
                waf_signal = waf_detector.inspect(resp.status_code, resp_headers, resp.text,
                                                    require_signature=True)
                if waf_signal.detected:
                    test_case.evidence["waf_detected"] = waf_signal.name
                    test_case.evidence["waf_reason"] = waf_signal.reason

                # CSP analysis
                csp = analyze_csp(resp_headers)
                test_case.evidence["csp_present"] = csp.present
                if csp.present:
                    test_case.evidence["csp_issues"] = csp.issues
                    test_case.evidence["csp_strengths"] = csp.strengths
                    test_case.evidence["csp_note"] = csp.exploitability_note
                    test_case.evidence["csp_score_modifier"] = csp.score_modifier
                    test_case.context_detail["csp_raw"] = csp.raw_header

                # Framework / technology detection
                tech = detect_framework(resp_headers, resp.text)
                if tech.technologies:
                    test_case.evidence["technologies"] = [
                        {"name": t.name, "category": t.category, "confidence": t.confidence}
                        for t in tech.technologies
                    ]
                    test_case.evidence["tech_summary"] = tech.summary()
                    # Auto-escaping frameworks make XSS much harder —
                    # flag it so scoring and reports surface it clearly
                    if tech.has_auto_escaping:
                        test_case.evidence["framework_auto_escapes"] = True
                    if tech.has_dom_sinks:
                        test_case.evidence["framework_has_dom_sinks"] = True

                # DOM XSS static analysis — scan for source/sink patterns
                dom_result = dom_analyze_static(target.url, resp.text)
                if dom_result.sources_found or dom_result.sinks_found:
                    test_case.evidence["dom_sources"] = [
                        {"name": s.name, "line": s.line_number} for s in dom_result.sources_found
                    ]
                    test_case.evidence["dom_sinks"] = [
                        {"name": s.name, "risk": s.risk, "line": s.line_number}
                        for s in dom_result.sinks_found
                    ]
                    if dom_result.flows:
                        test_case.evidence["dom_flows"] = [
                            {"source": f.source.name, "sink": f.sink.name,
                             "confidence": f.confidence, "risk": f.sink.risk}
                            for f in dom_result.flows
                        ]
                        test_case.evidence["dom_risk"] = dom_result.risk_level
                        logger.debug(
                            f"DOM static analysis: {len(dom_result.flows)} potential flows "
                            f"in {target.url}"
                        )

                return {"status": resp.status_code, "length": len(resp.text)}
            except Exception as e:
                last_exc = e
                continue
        test_case.evidence["baseline_error"] = str(last_exc) if last_exc else "unknown error"
        return {"status": None, "length": 0}
