"""Tests for the new analysis modules added in v0.4.0."""
import pytest
from xssscanner.analysis.parameter_intel import classify, classify_all
from xssscanner.analysis.transformation import TransformationAnalyzer
from xssscanner.analysis.csp import analyze as analyze_csp
from xssscanner.evidence.correlator import correlate
from xssscanner.core.models import Target, TestCase, FindingState, ParamLocation


# ---- Parameter Intelligence ---------------------------------------------

def test_search_param_classified_high_priority():
    result = classify("q", ParamLocation.QUERY, "https://example.test/search?q=1")
    assert result.role == "search_query"
    assert result.priority > 70


def test_redirect_param_classified_highest_priority():
    result = classify("return_url", ParamLocation.QUERY)
    assert result.role == "redirect_url"
    assert result.priority >= 85


def test_callback_param_classified_critical():
    result = classify("callback", ParamLocation.QUERY)
    assert result.role == "callback"
    assert result.priority >= 90


def test_pagination_param_classified_low_priority():
    result = classify("page", ParamLocation.QUERY)
    assert result.role == "pagination"
    assert result.priority <= 20


def test_unknown_param_uses_default():
    result = classify("xyz_custom_field_12345", ParamLocation.QUERY)
    assert result.role == "unknown"
    assert result.priority == 50


def test_classify_all_returns_sorted_by_priority():
    params = ["page", "q", "callback", "id"]
    results = classify_all(params, ParamLocation.QUERY, "https://example.test/search")
    priorities = [r.priority for r in results]
    assert priorities == sorted(priorities, reverse=True)


def test_endpoint_path_boosts_search_priority():
    without_path = classify("q", ParamLocation.QUERY, "https://example.test/misc?q=1")
    with_path = classify("q", ParamLocation.QUERY, "https://example.test/search/results?q=1")
    assert with_path.priority >= without_path.priority


def test_static_asset_path_suppresses_priority():
    result = classify("v", ParamLocation.QUERY, "https://example.test/static/app.js?v=123")
    assert result.priority < 30


# ---- Transformation Analyzer --------------------------------------------

@pytest.mark.asyncio
async def test_no_transform_detected_on_verbatim_reflection():
    ta = TransformationAnalyzer()
    marker = "xssmTEST1234"
    result = await ta.analyze(marker, f"<p>You searched for: {marker}</p>")
    assert any(t.kind == "no_transform" for t in result.chain)
    assert "html_text" in result.injectable_contexts


@pytest.mark.asyncio
async def test_html_entity_encoding_detected():
    ta = TransformationAnalyzer()
    marker = "<testmarker>"
    observed = "&lt;testmarker&gt;"
    result = await ta.analyze(marker, observed)
    kinds = [t.kind for t in result.chain]
    assert "html_entity_encode" in kinds


@pytest.mark.asyncio
async def test_html_entity_encoding_marks_tag_contexts_as_blocked():
    ta = TransformationAnalyzer()
    marker = '<xss"'
    observed = '&lt;xss&quot;'
    result = await ta.analyze(marker, observed)
    # Both < and " are encoded — no JS string context either
    assert "html_text" not in result.injectable_contexts


@pytest.mark.asyncio
async def test_truncation_detected():
    ta = TransformationAnalyzer()
    marker = "abcdefghijklmnopqrstuvwxyz"
    observed = "abcdefghij"  # truncated at 10
    result = await ta.analyze(marker, observed)
    assert result.truncated is True
    assert result.truncation_limit is not None and result.truncation_limit <= 10


@pytest.mark.asyncio
async def test_script_stripping_detected():
    ta = TransformationAnalyzer()
    marker = "<script>alert</script>"
    observed = "alert"  # script tags stripped
    result = await ta.analyze(marker, observed)
    kinds = [t.kind for t in result.chain]
    assert "strip_script" in kinds or "strip_tag" in kinds


# ---- CSP Analyzer -------------------------------------------------------

def test_no_csp_header():
    result = analyze_csp({})
    assert result.present is False
    assert result.score_modifier == 0


def test_unsafe_inline_detected():
    headers = {"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"}
    result = analyze_csp(headers)
    assert result.present is True
    assert any("unsafe-inline" in issue for issue in result.issues)
    assert result.score_modifier == 0   # unsafe-inline = no meaningful protection


def test_strict_csp_recognized():
    headers = {"Content-Security-Policy":
               "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; "
               "object-src 'none'; base-uri 'none'"}
    result = analyze_csp(headers)
    assert result.present is True
    assert result.score_modifier < 0   # strict policy reduces confidence
    assert any("nonce" in s for s in result.strengths)


def test_csp_case_insensitive_header_lookup():
    headers = {"content-security-policy": "script-src 'self'"}
    result = analyze_csp(headers)
    assert result.present is True


def test_missing_object_src_flagged():
    headers = {"Content-Security-Policy": "default-src 'self'; script-src 'nonce-abc'"}
    result = analyze_csp(headers)
    assert any("object-src" in issue for issue in result.issues)


def test_base_uri_missing_flagged():
    headers = {"Content-Security-Policy": "script-src 'nonce-abc'"}
    result = analyze_csp(headers)
    assert any("base-uri" in issue for issue in result.issues)


# ---- Finding Correlator -------------------------------------------------

def _make_tc(i: int, param: str = "q", state: str = "potential_xss",
              context: str = "html_text", score: int = 60, payload: str = "<svg>") -> TestCase:
    tc = TestCase(
        id=i, scan_id="test-scan",
        target=Target(url="https://example.test/search?q=test"),
        parameter=param, location=ParamLocation.QUERY,
        state=FindingState(state), context=context,
        confidence_score=score, payload_used=payload,
        payloads_tried=[payload, "<img onerror=alert(1)>"],
        evidence={"reflection_found": True, "payload_delivered": True,
                  "all_delivered_payloads": [payload]},
    )
    return tc


def test_two_tests_same_param_produce_one_finding():
    tc1 = _make_tc(1, payload="<svg>", score=60)
    tc2 = _make_tc(2, payload="<img onerror=alert(1)>", score=55)
    tc2.payloads_tried = ["<img onerror=alert(1)>"]  # tc2 only tried this one
    findings = correlate([tc1, tc2], "scan-1")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.confidence == 60  # best tc wins
    assert len(finding.contributing_test_case_ids) == 2
    # tc1 tried: ["<svg>", "<img onerror=alert(1)>"]
    # tc2 tried: ["<img onerror=alert(1)>"]  (duplicate, deduped)
    # union = 2 unique payloads
    all_tried = finding.payloads_tried
    assert "<svg>" in all_tried
    assert "<img onerror=alert(1)>" in all_tried


def test_two_different_params_produce_two_findings():
    tc1 = _make_tc(1, param="q")
    tc2 = _make_tc(2, param="ref")
    findings = correlate([tc1, tc2], "scan-1")
    assert len(findings) == 2


def test_different_contexts_produce_separate_findings():
    """Even the same parameter in different contexts represents a different
    vulnerability location and must not be collapsed."""
    tc1 = _make_tc(1, context="html_text")
    tc2 = _make_tc(2, context="javascript")
    findings = correlate([tc1, tc2], "scan-1")
    assert len(findings) == 2


def test_false_positive_not_included_in_findings():
    tc1 = _make_tc(1, state="false_positive", score=0, payload="")
    tc2 = _make_tc(2, param="ref", state="potential_xss")
    findings = correlate([tc1, tc2], "scan-1")
    assert all(f.parameter != "q" or f.state != "false_positive" for f in findings)
    assert len(findings) == 1


def test_confirmed_finding_sorted_first():
    tc1 = _make_tc(1, state="potential_xss", score=60)
    tc2 = _make_tc(2, param="callback", state="confirmed", score=90)
    findings = correlate([tc1, tc2], "scan-1")
    assert findings[0].confirmed is True


def test_merged_evidence_has_all_payloads():
    tc1 = _make_tc(1, payload="<svg>")
    tc2 = _make_tc(2, payload="<img src=x onerror=alert(1)>")
    tc2.payloads_tried = ["<img src=x onerror=alert(1)>"]
    findings = correlate([tc1, tc2], "scan-1")
    all_tried = findings[0].evidence.get("all_payloads_tried", [])
    assert "<svg>" in all_tried
    assert "<img src=x onerror=alert(1)>" in all_tried
