from xssscanner.core.models import Target, ParamLocation
from xssscanner.config import AppConfig
from xssscanner.core.engine import ScanEngine


def _engine() -> ScanEngine:
    return ScanEngine(AppConfig(), db_path="sqlite+aiosqlite:///:memory:")


def test_expand_parameters_covers_every_query_param():
    """Regression test for the core bug fix: a URL with N query parameters
    must expand into N parameters to test, not stop at the first one."""
    target = Target(url="https://example.test/search?q=1&category=2&sort=3")
    params = _engine()._expand_parameters(target)
    assert set(params) == {"q", "category", "sort"}
    assert len(params) == 3


def test_expand_parameters_respects_explicit_list():
    target = Target(url="https://example.test/search?q=1&category=2", parameters=["q"])
    params = _engine()._expand_parameters(target)
    assert params == ["q"]


def test_expand_parameters_dedupes_explicit_list():
    target = Target(url="https://example.test/search", parameters=["q", "q", "id"])
    params = _engine()._expand_parameters(target)
    assert params == ["q", "id"]


def test_expand_parameters_form_uses_body_template_keys():
    target = Target(
        url="https://example.test/submit", method="POST", location=ParamLocation.FORM,
        body_template={"q": "x", "category": "y"},
    )
    params = _engine()._expand_parameters(target)
    assert set(params) == {"q", "category"}


def test_expand_parameters_falls_back_when_no_query_string():
    target = Target(url="https://example.test/search")
    params = _engine()._expand_parameters(target)
    assert params  # non-empty fallback rather than testing nothing
