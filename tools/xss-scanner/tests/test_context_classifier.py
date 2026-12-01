import pytest
from xssscanner.core.models import TestCase, Target
from xssscanner.intelligence.context_classifier import ContextClassifier

MARKER = "xssm1marker"


def _tc_with_body(body: str, raw_context: str = "html_text") -> TestCase:
    tc = TestCase(
        id=1, scan_id="test-scan",
        target=Target(url="https://example.test/x?q=y"),
        parameter="q",
        marker=MARKER,
        reflection_evidence={"reflected": True, "raw_context": raw_context},
    )
    tc.context_detail["response_body"] = body
    return tc


@pytest.mark.asyncio
async def test_classifies_html_text():
    body = f"<html><body><p>hello {MARKER} world</p></body></html>"
    ctx = await ContextClassifier().classify(_tc_with_body(body))
    assert ctx == "html_text"


@pytest.mark.asyncio
async def test_classifies_attribute():
    body = f'<html><body><input value="{MARKER}"></body></html>'
    tc = _tc_with_body(body)
    ctx = await ContextClassifier().classify(tc)
    assert ctx == "attribute"
    assert tc.context_detail.get("attribute") == "value"
    assert tc.context_detail.get("tag") == "input"


@pytest.mark.asyncio
async def test_classifies_url_attribute_distinctly_from_generic_attribute():
    body = f'<html><body><a href="{MARKER}">link</a></body></html>'
    ctx = await ContextClassifier().classify(_tc_with_body(body))
    assert ctx == "url"


@pytest.mark.asyncio
async def test_classifies_javascript():
    body = f'<html><body><script>var x = "{MARKER}";</script></body></html>'
    ctx = await ContextClassifier().classify(_tc_with_body(body))
    assert ctx == "javascript"


@pytest.mark.asyncio
async def test_classifies_css():
    body = f"<html><head><style>body {{ color: {MARKER}; }}</style></head></html>"
    ctx = await ContextClassifier().classify(_tc_with_body(body))
    assert ctx == "css"


@pytest.mark.asyncio
async def test_classifies_html_comment():
    body = f"<html><body><!-- {MARKER} --></body></html>"
    ctx = await ContextClassifier().classify(_tc_with_body(body))
    assert ctx == "html_comment"


@pytest.mark.asyncio
async def test_falls_back_to_raw_context_when_body_missing():
    tc = TestCase(
        id=1, scan_id="test-scan",
        target=Target(url="https://example.test/x?q=y"),
        parameter="q",
        marker=MARKER,
        reflection_evidence={"reflected": True, "raw_context": "attribute"},
    )
    ctx = await ContextClassifier().classify(tc)
    assert ctx == "attribute"
