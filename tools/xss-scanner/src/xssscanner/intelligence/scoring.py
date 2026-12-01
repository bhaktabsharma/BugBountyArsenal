from ..core.models import TestCase


class ConfidenceScorer:
    """Weighted, explainable 0-100 confidence score.

    v0.2.0 fix: `waf_interference` (-20) and `unstable` (-25) were declared
    in WEIGHTS but `compute()` never actually read those evidence keys, so
    a WAF-blocked or flaky test case scored identically to a clean one.
    Both penalties are now applied, and `payload_delivered` checks the
    actual breakout-confirmation evidence set by the engine rather than
    just whether *a* payload string was assigned to the test case.

    v0.4.0: incorporates CSP score modifier (from baseline CSP analysis)
    and transformation chain (if all contexts are blocked, caps score).
    Also adds param_role bonus — high-value parameters (redirects, callbacks)
    get a small signal boost to surface them earlier in sorting.
    """

    WEIGHTS = {
        "reflection_found": 10,
        "context_breakable": 15,
        "payload_delivered": 20,
        "browser_executed": 30,
        "reproducible": 15,
        "waf_interference": -20,
        "unstable": -25,
        "high_value_param": 5,   # callback, redirect_url, content_field
    }

    def compute(self, tc: TestCase) -> int:
        score = 0
        ev = tc.evidence

        if ev.get("reflection_found"):
            score += self.WEIGHTS["reflection_found"]
        if tc.context and tc.context != "unknown":
            score += self.WEIGHTS["context_breakable"]
        if ev.get("payload_delivered"):
            score += self.WEIGHTS["payload_delivered"]
        if ev.get("browser_execution"):
            score += self.WEIGHTS["browser_executed"]
        if ev.get("reproducible"):
            score += self.WEIGHTS["reproducible"]
        if ev.get("waf_detected") or ev.get("waf_interference"):
            score += self.WEIGHTS["waf_interference"]
        if ev.get("unstable"):
            score += self.WEIGHTS["unstable"]

        # Param role bonus — high-value parameters are more likely to be
        # real sinks, so a payload delivery there is a stronger signal.
        if hasattr(tc, "candidate_id") and getattr(tc, "param_role", None) in (
            "redirect_url", "callback", "content_field", "search_query"
        ):
            score += self.WEIGHTS["high_value_param"]

        # CSP modifier (negative when a strict CSP limits inline execution)
        csp_modifier = ev.get("csp_score_modifier", 0)
        score += csp_modifier

        # Transformation penalty: if all contexts were blocked by server-side
        # encoding, cap the score below the "potential XSS" threshold.
        viable = ev.get("viable_contexts")
        if viable is not None and len(viable) == 0:
            score = min(score, 25)  # cap below the 30 "needs manual review" threshold

        return max(0, min(100, score))

    def explain(self, tc: TestCase) -> list[dict]:
        """Returns the individual evidence -> weight contributions."""
        ev = tc.evidence
        rows = []
        checks = [
            ("reflection_found", ev.get("reflection_found"), self.WEIGHTS["reflection_found"]),
            ("context_breakable", bool(tc.context and tc.context != "unknown"), self.WEIGHTS["context_breakable"]),
            ("payload_delivered", ev.get("payload_delivered"), self.WEIGHTS["payload_delivered"]),
            ("browser_executed", ev.get("browser_execution"), self.WEIGHTS["browser_executed"]),
            ("reproducible", ev.get("reproducible"), self.WEIGHTS["reproducible"]),
            ("waf_interference", ev.get("waf_detected") or ev.get("waf_interference"), self.WEIGHTS["waf_interference"]),
            ("unstable", ev.get("unstable"), self.WEIGHTS["unstable"]),
            ("csp_modifier", ev.get("csp_score_modifier"), ev.get("csp_score_modifier", 0)),
        ]
        for label, hit, weight in checks:
            if hit and weight != 0:
                rows.append({"evidence": label, "weight": weight})
        return rows
