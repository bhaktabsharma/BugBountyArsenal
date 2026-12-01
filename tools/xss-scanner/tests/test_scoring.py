from xssscanner.core.models import TestCase, Target
from xssscanner.intelligence.scoring import ConfidenceScorer


def _tc(**evidence) -> TestCase:
    return TestCase(
        id=1, scan_id="test-scan",
        target=Target(url="https://example.test/search?q=x"),
        parameter="q",
        context="html_text",
        evidence=evidence,
    )


def test_clean_reflection_scores_low():
    tc = _tc(reflection_found=True)
    score = ConfidenceScorer().compute(tc)
    assert 0 < score < 40


def test_browser_execution_scores_high():
    tc = _tc(reflection_found=True, payload_delivered=True, browser_execution=True, reproducible=True)
    score = ConfidenceScorer().compute(tc)
    assert score >= 70


def test_waf_interference_penalty_applied():
    """Regression test: WAF_INTERFERENCE (-20) was declared in WEIGHTS but
    never read by compute() in the original implementation."""
    baseline = _tc(reflection_found=True, payload_delivered=True)
    penalized = _tc(reflection_found=True, payload_delivered=True, waf_detected="Cloudflare")

    scorer = ConfidenceScorer()
    assert scorer.compute(penalized) < scorer.compute(baseline)


def test_unstable_penalty_applied():
    """Regression test: UNSTABLE (-25) was declared in WEIGHTS but never
    read by compute() in the original implementation."""
    baseline = _tc(reflection_found=True)
    penalized = _tc(reflection_found=True, unstable=True)

    scorer = ConfidenceScorer()
    assert scorer.compute(penalized) < scorer.compute(baseline)


def test_score_is_clamped_0_100():
    tc = _tc(reflection_found=True, payload_delivered=True, browser_execution=True,
              reproducible=True, waf_detected="X", unstable=True)
    score = ConfidenceScorer().compute(tc)
    assert 0 <= score <= 100


def test_explain_only_returns_hit_evidence():
    tc = _tc(reflection_found=True, unstable=True)
    rows = ConfidenceScorer().explain(tc)
    labels = {r["evidence"] for r in rows}
    assert "reflection_found" in labels
    assert "unstable" in labels
    assert "browser_executed" not in labels
