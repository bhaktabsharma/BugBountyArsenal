"""Regression tests for the three bugs fixed in this revision.

Bug 1 — "only first parameter tested":
    Not actually a scanner bug — all parameters ARE expanded. The test
    below verifies that explicitly to prevent any future regression
    from accidentally re-collapsing the expansion.

Bug 2 — "only one payload tested per parameter":
    _select_and_confirm_payload returned immediately after the first
    payload survived unescaped. The new _probe_all_payloads method
    tries all candidates before picking the best one.

Bug 3 — --payloads flag never wired into the CLI / engine:
    PayloadSelector accepted custom_payloads but the engine constructor
    had it as dead code, and the CLI never loaded any file.
"""
import pytest
from xssscanner.core.engine import ScanEngine
from xssscanner.core.models import Target, ParamLocation
from xssscanner.payloads.selector import PayloadSelector
from xssscanner.payloads.library import PayloadEntry
from xssscanner.payloads.loader import load_payload_file
from xssscanner.config import AppConfig


# ---- Bug 1: parameter expansion -------------------------------------------

def _engine() -> ScanEngine:
    return ScanEngine(AppConfig(), db_path="sqlite+aiosqlite:///:memory:")


def test_multi_param_url_expands_to_one_candidate_per_param():
    """All query parameters in a URL must expand into separate Candidates."""
    target = Target(url="https://example.test/search?q=1&ref=2&page=3")
    params = _engine()._expand_parameters(target)
    assert set(params) == {"q", "ref", "page"}
    assert len(params) == 3


def test_explicit_params_override_url_parse():
    """When --param flags are supplied, only those parameters are tested."""
    target = Target(url="https://example.test/search?q=1&ref=2&page=3",
                    parameters=["q"])
    params = _engine()._expand_parameters(target)
    assert params == ["q"]


def test_form_body_params_expanded_from_body_template():
    target = Target(url="https://example.test/submit", method="POST",
                    location=ParamLocation.FORM, body_template={"comment": "x", "name": "y"})
    params = _engine()._expand_parameters(target)
    assert set(params) == {"comment", "name"}


# ---- Bug 2: all payloads must be tried ------------------------------------

def test_payload_selector_returns_full_list_not_just_first():
    """select() must return more than 1 entry for a context that has
    multiple payloads — previously the caller stopped after the first
    success, but if the selector itself only ever returned 1 that would
    silently reproduce the same symptom."""
    sel = PayloadSelector()
    for context in ("html_text", "attribute", "javascript"):
        entries = sel.select(context, limit=50)
        assert len(entries) > 1, f"context={context!r} only returned {len(entries)} payload(s)"


def test_custom_payload_selector_returns_all_custom_entries():
    """When custom payloads are loaded, ALL of them must be returned,
    not just the first one."""
    entries = [
        PayloadEntry("<script>alert(1)</script>", "custom", "custom:test1", ["custom"]),
        PayloadEntry("<svg onload=alert(1)>", "custom", "custom:test2", ["custom"]),
        PayloadEntry("<img src=x onerror=alert(1)>", "custom", "custom:test3", ["custom"]),
    ]
    sel = PayloadSelector(custom_payloads=entries)
    assert sel.using_custom is True
    result = sel.select("html_text", limit=1)  # limit=1 must NOT truncate custom payloads
    assert len(result) == 3
    assert all(e.payload in [r.payload for r in result] for e in entries)


# ---- Bug 3: custom payload file loading and engine wiring -----------------

def test_load_payload_file_reads_all_non_comment_lines(tmp_path):
    f = tmp_path / "payloads.txt"
    f.write_text(
        "# This is a comment\n"
        "<svg/onload=alert(1)>\n"
        "\n"
        "<img src=x onerror=alert(1)>\n"
        "# Another comment\n"
        "';alert(1);//\n"
    )
    entries = load_payload_file(str(f))
    assert len(entries) == 3
    payloads = [e.payload for e in entries]
    assert "<svg/onload=alert(1)>" in payloads
    assert "<img src=x onerror=alert(1)>" in payloads
    assert "';alert(1);//" in payloads


def test_load_payload_file_skips_blank_lines_and_comments(tmp_path):
    f = tmp_path / "payloads.txt"
    f.write_text("# comment\n\n\n<svg>\n\n")
    entries = load_payload_file(str(f))
    assert len(entries) == 1
    assert entries[0].payload == "<svg>"


def test_load_payload_file_tags_entries_as_custom(tmp_path):
    f = tmp_path / "payloads.txt"
    f.write_text("<svg/onload=alert(1)>\n")
    entries = load_payload_file(str(f))
    assert entries[0].context == "custom"
    assert "custom" in entries[0].tags


def test_load_payload_file_not_found_raises():
    with pytest.raises(FileNotFoundError):
        load_payload_file("/nonexistent/path/payloads.txt")


def test_engine_uses_custom_payloads_when_supplied():
    """The engine's PayloadSelector must actually hold the custom entries
    when custom_payloads is passed to the constructor."""
    custom = [
        PayloadEntry("<x>", "custom", "custom:<x>", ["custom"]),
        PayloadEntry("<y>", "custom", "custom:<y>", ["custom"]),
    ]
    engine = ScanEngine(AppConfig(), db_path="sqlite+aiosqlite:///:memory:",
                        custom_payloads=custom)
    assert engine.payload_selector.using_custom is True
    result = engine.payload_selector.select("html_text", limit=1)
    assert len(result) == 2  # limit ignored for custom payloads


def test_engine_uses_library_when_no_custom_payloads():
    """Without custom payloads the built-in library is used as before."""
    engine = ScanEngine(AppConfig(), db_path="sqlite+aiosqlite:///:memory:")
    assert engine.payload_selector.using_custom is False
    result = engine.payload_selector.select("html_text", limit=5)
    assert len(result) == 5
    assert all("custom" not in e.tags for e in result)
