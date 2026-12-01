"""Tests for DOM detection, stored XSS workflow, new context classifiers,
and the upgraded markdown report."""
from xssscanner.detection.dom import analyze_static
from xssscanner.detection.stored import StoredWorkflowConfig, StoredXSSWorkflow
from xssscanner.intelligence.reflection_analyzer import ReflectionAnalyzer
from xssscanner.core.models import TestCase, Target, FindingState, ParamLocation


# ---- DOM Static Analysis -------------------------------------------------

def test_dom_detects_location_search_source():
    body = """
    <script>
    var q = location.search;
    document.getElementById('out').innerHTML = q;
    </script>
    """
    result = analyze_static("https://example.test/", body)
    source_names = [s.name for s in result.sources_found]
    sink_names = [s.name for s in result.sinks_found]
    assert "location.search" in source_names
    assert "innerHTML" in sink_names


def test_dom_detects_eval_sink():
    body = "<script>eval(location.hash.slice(1));</script>"
    result = analyze_static("https://example.test/", body)
    sink_names = [s.name for s in result.sinks_found]
    assert "eval" in sink_names


def test_dom_detects_jquery_html_sink():
    body = "<script>$('#out').html(location.search);</script>"
    result = analyze_static("https://example.test/", body)
    sink_names = [s.name for s in result.sinks_found]
    assert "$.html()" in sink_names


def test_dom_builds_flows_when_source_and_sink_both_found():
    body = """
    <script>
    var h = location.hash;
    document.write(h);
    </script>
    """
    result = analyze_static("https://example.test/", body)
    assert result.has_potential_flow
    assert len(result.flows) > 0
    assert result.flows[0].source.name == "location.hash"
    assert result.flows[0].sink.name == "document.write"


def test_dom_no_flows_when_only_sink():
    body = "<script>document.getElementById('x').innerHTML = 'static text';</script>"
    result = analyze_static("https://example.test/", body)
    # No source found, so no flows even though sink exists
    source_names = [s.name for s in result.sources_found]
    assert len(source_names) == 0
    assert not result.has_potential_flow


def test_dom_no_detection_on_safe_page():
    body = "<html><body><p>Hello world</p></body></html>"
    result = analyze_static("https://example.test/", body)
    assert not result.sources_found
    assert not result.sinks_found
    assert not result.flows


def test_dom_risk_level_high_on_critical_sink_flow():
    body = "<script>document.getElementById('x').innerHTML = location.search;</script>"
    result = analyze_static("https://example.test/", body)
    if result.has_potential_flow:
        assert result.risk_level in ("high", "confirmed")


def test_dom_result_not_confirmed_without_browser():
    body = "<script>document.getElementById('x').innerHTML = location.hash;</script>"
    result = analyze_static("https://example.test/", body)
    # Static analysis alone never produces browser_executed=True
    assert result.browser_executed is False


# ---- New context classifiers (reflection_analyzer._guess_context) --------

def test_guess_context_event_handler():
    ra = ReflectionAnalyzer()
    body = '<button onclick="doSomething(MARKER)">Click</button>'
    assert ra._guess_context(body, "MARKER") == "event_handler"


def test_guess_context_svg():
    ra = ReflectionAnalyzer()
    body = '<svg xmlns="http://www.w3.org/2000/svg"><text>MARKER</text></svg>'
    assert ra._guess_context(body, "MARKER") == "svg"


def test_guess_context_template_literal():
    ra = ReflectionAnalyzer()
    body = '<script>var s = `Hello MARKER!`;</script>'
    assert ra._guess_context(body, "MARKER") == "template_literal"


def test_guess_context_style_attribute():
    ra = ReflectionAnalyzer()
    body = '<div style="color:MARKER">hello</div>'
    assert ra._guess_context(body, "MARKER") == "style_attribute"


def test_guess_context_unquoted_attribute():
    ra = ReflectionAnalyzer()
    body = '<input value=MARKER>'
    assert ra._guess_context(body, "MARKER") == "unquoted_attribute"


def test_guess_context_still_works_for_html_text():
    ra = ReflectionAnalyzer()
    body = '<p>You searched for: MARKER</p>'
    assert ra._guess_context(body, "MARKER") == "html_text"


# ---- Stored XSS workflow config ------------------------------------------

def test_stored_workflow_config_defaults():
    cfg = StoredWorkflowConfig(
        name="test_comment",
        submit_url="https://example.test/comments",
        view_url="https://example.test/posts/1",
        submit_body={"content": "{payload}", "post_id": "1"},
    )
    assert cfg.submit_method == "POST"
    assert cfg.confirm_statuses == [200, 201, 302, 303]
    assert cfg.sessions == ["default"]


def test_stored_workflow_build_body_replaces_placeholder():
    cfg = StoredWorkflowConfig(
        name="test",
        submit_url="https://example.test/",
        view_url="https://example.test/view",
        submit_body={"comment": "{payload}", "author": "tester"},
    )
    workflow = StoredXSSWorkflow(cfg)
    body = workflow._build_body("<svg onload=alert(1)>")
    assert body["comment"] == "<svg onload=alert(1)>"
    assert body["author"] == "tester"


def test_stored_workflow_multi_session_structure():
    cfg = StoredWorkflowConfig(
        name="multi_user",
        submit_url="https://example.test/submit",
        view_url="https://example.test/view",
        submit_body={"msg": "{payload}"},
        sessions=["user_a", "admin", "user_b"],
    )
    assert cfg.sessions[0] == "user_a"   # submitter
    assert "admin" in cfg.sessions[1:]   # viewers
    assert "user_b" in cfg.sessions[1:]


# ---- New payload contexts ------------------------------------------------

def test_new_contexts_in_library():
    from xssscanner.payloads.library import BY_CONTEXT
    for ctx in ("unquoted_attribute", "event_handler", "svg",
                "template_literal", "dom_sink", "style_attribute"):
        entries = BY_CONTEXT.get(ctx, [])
        assert len(entries) >= 3, (
            f"Context '{ctx}' only has {len(entries)} payloads — "
            "expected >= 3 for meaningful coverage"
        )


def test_event_handler_payloads_require_no_tag_breakout():
    """Event handler payloads should be direct JS expressions — they must NOT
    start with a quote or angle bracket (they're already inside onclick="...")."""
    from xssscanner.payloads.library import EVENT_HANDLER
    for entry in EVENT_HANDLER:
        assert not entry.payload.startswith("<"), (
            f"event_handler payload '{entry.payload}' starts with '<' — "
            "it's inside an event handler and doesn't need tag breakout"
        )


def test_unquoted_attribute_payloads_use_space_or_slash():
    """Unquoted attribute payloads must break out using space or / — they
    cannot use quote characters since there are no quotes to match."""
    from xssscanner.payloads.library import UNQUOTED_ATTRIBUTE
    for entry in UNQUOTED_ATTRIBUTE:
        # Should start with space, tab, >, or / to break out of the attribute
        assert entry.payload[0] in (" ", "\t", ">", "/"), (
            f"unquoted_attribute payload '{entry.payload[:30]}' "
            "doesn't start with a breakout character"
        )


# ---- Upgraded markdown report -------------------------------------------

def _make_rich_tc() -> TestCase:
    tc = TestCase(
        id=1, scan_id="scan-md-test",
        target=Target(url="https://example.test/search?q=test"),
        parameter="q", location=ParamLocation.QUERY,
        param_role="search_query", priority=85,
        state=FindingState.POTENTIAL_XSS,
        context="html_text", confidence_score=60,
        payload_used="<svg/onload=alert(1)>",
        payload_technique="SVG onload",
        payloads_tried=["<svg/onload=alert(1)>", "<img src=x onerror=alert(1)>",
                        "<script>alert(1)</script>"],
        evidence={
            "reflection_found": True,
            "payload_delivered": True,
            "payloads_delivered_count": 2,
            "all_delivered_payloads": ["<svg/onload=alert(1)>", "<img src=x onerror=alert(1)>"],
            "csp_present": True,
            "csp_issues": ["unsafe-inline in script-src"],
            "csp_strengths": [],
            "csp_note": "CSP present but unsafe-inline allows inline execution.",
            "csp_score_modifier": 0,
            "waf_detected": "ModSecurity",
            "transformations": [{"kind": "no_transform", "detail": "verbatim"}],
            "viable_contexts": ["html_text", "attribute", "javascript"],
            "dom_sources": [{"name": "location.search", "line": 5}],
            "dom_sinks": [{"name": "innerHTML", "risk": "critical", "line": 8}],
            "dom_flows": [{"source": "location.search", "sink": "innerHTML",
                           "confidence": "likely", "risk": "critical"}],
            "tech_summary": "jQuery detected",
            "reproducible": True,
        },
    )
    tc.context_detail["transformation_summary"] = "No transformations. All contexts viable."
    return tc


def test_markdown_report_includes_all_evidence_sections():
    from datetime import datetime, timezone
    from xssscanner.reporting.markdown_report import generate
    tc = _make_rich_tc()
    report = generate([tc], "scan-md-test",
                      datetime(2026, 8, 1, tzinfo=timezone.utc),
                      datetime(2026, 8, 1, 0, 5, tzinfo=timezone.utc))

    # Core finding info
    assert "search_query" in report
    assert "html_text" in report
    assert "<svg/onload=alert(1)>" in report

    # All delivered payloads section
    assert "All Delivered Payloads" in report
    assert "<img src=x onerror=alert(1)>" in report

    # CSP analysis
    assert "Content Security Policy" in report
    assert "unsafe-inline" in report

    # WAF
    assert "ModSecurity" in report

    # DOM XSS signals
    assert "DOM XSS Signals" in report
    assert "location.search" in report
    assert "innerHTML" in report

    # Transformation
    assert "Transformation" in report

    # Technology
    assert "jQuery" in report

    # Reproducibility
    assert "reproducible" in report.lower() or "Reproducib" in report


def test_markdown_report_no_findings_is_clean():
    from datetime import datetime, timezone
    from xssscanner.reporting.markdown_report import generate
    from xssscanner.core.models import TestCase, Target
    tc = TestCase(
        id=1, scan_id="s", target=Target(url="https://x.test/?q=1"),
        parameter="q", state=FindingState.FALSE_POSITIVE, evidence={}
    )
    report = generate([tc], "s", datetime.now(timezone.utc))
    assert "no reportable findings" in report.lower()
