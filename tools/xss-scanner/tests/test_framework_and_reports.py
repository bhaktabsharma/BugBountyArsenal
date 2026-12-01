"""Tests for framework/technology detection and upgraded reporting."""
from xssscanner.analysis.framework import detect, TechProfile


# ---- Framework detection -------------------------------------------------

def test_react_detected_from_body():
    profile = detect({}, '<script src="react.production.min.js"></script>')
    assert "React" in profile.names


def test_nextjs_detected_from_body():
    profile = detect({}, '<script id="__NEXT_DATA__" type="application/json">')
    assert "Next.js" in profile.names


def test_jquery_detected_from_body():
    profile = detect({}, '<script src="/static/jquery.min.js"></script>')
    assert "jQuery" in profile.names


def test_angular_detected_from_body():
    profile = detect({}, '<app-root ng-version="15.0.0"></app-root>')
    assert "Angular" in profile.names


def test_vue_detected_from_body():
    profile = detect({}, '<script src="/js/vue.min.js"></script><div v-bind:class="cls">')
    assert "Vue.js" in profile.names


def test_wordpress_detected_from_body():
    profile = detect({}, '<link rel="stylesheet" href="/wp-content/themes/test/style.css">')
    assert "WordPress" in profile.names


def test_wordpress_detected_from_cookie_header():
    profile = detect({"set-cookie": "wordpress_abc=xyz; Path=/"}, "")
    assert "WordPress" in profile.names


def test_aspnet_detected_from_header():
    profile = detect({"x-powered-by": "ASP.NET", "x-aspnet-version": "4.0"}, "")
    assert "ASP.NET" in profile.names


def test_php_detected_from_header():
    profile = detect({"x-powered-by": "PHP/8.1.0"}, "")
    assert "PHP" in profile.names


def test_express_detected_from_header():
    profile = detect({"x-powered-by": "Express"}, "")
    assert "Express.js" in profile.names


def test_cloudflare_detected_from_header():
    profile = detect({"cf-ray": "abc123xyz-CDG"}, "")
    assert "Cloudflare" in profile.names


def test_no_detection_on_empty():
    profile = detect({}, "")
    assert profile.technologies == []
    assert profile.summary() == "No framework fingerprints detected"


def test_has_auto_escaping_django():
    # Test the property logic directly
    from xssscanner.analysis.framework import TechSignal
    p = TechProfile(technologies=[TechSignal("Django", "framework", "high", ["test"])])
    assert p.has_auto_escaping is True


def test_has_dom_sinks_jquery():
    from xssscanner.analysis.framework import TechSignal
    p = TechProfile(technologies=[TechSignal("jQuery", "js_library", "high", ["test"])])
    assert p.has_dom_sinks is True


def test_no_auto_escaping_for_generic_server():
    from xssscanner.analysis.framework import TechSignal
    p = TechProfile(technologies=[TechSignal("Nginx", "server", "high", ["test"])])
    assert p.has_auto_escaping is False


def test_multiple_technologies_detected():
    body = '<script src="jquery.min.js"></script><link href="/wp-content/themes/x.css">'
    profile = detect({}, body)
    assert len(profile.technologies) >= 2
    assert "jQuery" in profile.names
    assert "WordPress" in profile.names


def test_summary_non_empty_on_detection():
    profile = detect({"x-powered-by": "PHP/8.1.0"}, "")
    assert "PHP" in profile.summary()


# ---- Terminal report upgrade ---------------------------------------------

def test_terminal_report_renders_without_error():
    """Smoke test — if the upgraded terminal_report raises on any of the new
    fields (param_role, priority, payloads_delivered_count, etc.) this catches it."""
    from rich.console import Console
    from io import StringIO
    from xssscanner.core.models import TestCase, Target, FindingState, ParamLocation
    from xssscanner.reporting.terminal_report import render

    tc = TestCase(
        id=1, scan_id="test", target=Target(url="https://example.test/x?q=1"),
        parameter="q", location=ParamLocation.QUERY,
        param_role="search_query", priority=85,
        state=FindingState.POTENTIAL_XSS, context="html_text",
        confidence_score=60, payload_used="<svg onload=alert(1)>",
        payloads_tried=["<svg onload=alert(1)>", "<img onerror=alert(1)>"],
        evidence={
            "reflection_found": True,
            "payload_delivered": True,
            "payloads_delivered_count": 2,
            "all_delivered_payloads": ["<svg onload=alert(1)>", "<img onerror=alert(1)>"],
            "waf_detected": "Cloudflare",
            "csp_present": True,
            "csp_issues": ["unsafe-inline in script-src"],
            "csp_note": "CSP is present but unsafe-inline is allowed.",
            "csp_score_modifier": 0,
        },
    )

    buf = StringIO()
    c = Console(file=buf, width=200)
    render([tc], "test-scan", console=c)
    output = buf.getvalue()

    assert "search_query" in output or "q" in output
    assert "potential_xss" in output.lower() or "Potential" in output


def test_terminal_report_handles_no_findings_gracefully():
    from rich.console import Console
    from io import StringIO
    from xssscanner.core.models import TestCase, Target, FindingState
    from xssscanner.reporting.terminal_report import render

    tc = TestCase(
        id=1, scan_id="test", target=Target(url="https://example.test/x?q=1"),
        parameter="q", state=FindingState.FALSE_POSITIVE,
        evidence={},
    )
    buf = StringIO()
    c = Console(file=buf, width=200)
    render([tc], "test-scan", console=c)
    output = buf.getvalue()
    assert "clean" in output.lower() or "noise" in output.lower() or "false_positive" not in output.lower()
