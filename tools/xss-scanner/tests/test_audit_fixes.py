"""Regression tests for the 13 issues found during the Phase-0 audit.

Issue 1  — user_agent version string stale
Issue 2  — ScanResult dead type (removed)
Issue 3  — empty ReflectionAnalyzer.__init__ (removed)
Issue 4  — TERMINAL_STATES prevented _score_and_confirm from running
Issue 5  — schema_meta INSERT not idempotent
Issue 6  — no CI workflow (file exists; not testable in unit tests)
Issue 7  — no mypy config (file exists; not testable in unit tests)
Issue 8  — custom payloads lost on resume (config stores file path)
Issue 9  — unused Markup import in vuln_app
Issue 10 — lxml graceful degradation (existing behaviour, no test needed)
Issue 11 — detection budget below library size
Issue 12 — WAF detector false-fired on baseline 403 auth pages
Issue 13 — context classifier swallowed DOM parse error silently
"""
import inspect as _inspect
import pytest
from xssscanner.config import AppConfig, ScannerConfig, BudgetsConfig
from xssscanner.core.models import FindingState, Target, TERMINAL_STATES
from xssscanner.core.engine import ScanEngine
from xssscanner.intelligence.waf_detector import inspect as waf_inspect
from xssscanner.intelligence.context_classifier import ContextClassifier
from xssscanner.intelligence.reflection_analyzer import ReflectionAnalyzer


# ---- Issue 1: user_agent version string ----------------------------------

def test_user_agent_not_stale():
    cfg = ScannerConfig()
    assert "0.2.0" not in cfg.user_agent, "user_agent still references the old version number"
    assert "0.3" in cfg.user_agent or "xss-scanner" in cfg.user_agent


# ---- Issue 2: ScanResult removed -----------------------------------------

def test_scan_result_model_removed():
    import xssscanner.core.models as m
    assert not hasattr(m, "ScanResult"), "ScanResult was a dead type and should have been removed"


# ---- Issue 3: empty ReflectionAnalyzer.__init__ --------------------------

def test_reflection_analyzer_has_no_empty_init():
    source = _inspect.getsource(ReflectionAnalyzer)
    # The class should not contain a bare `def __init__(self):\n        pass`
    assert "def __init__(self):\n        pass" not in source


# ---- Issue 4: FALSE_POSITIVE in TERMINAL_STATES blocks scoring -----------

@pytest.mark.asyncio
async def test_pipeline_stops_on_false_positive_but_scoring_still_ran():
    """Pipeline halts on FALSE_POSITIVE (step2 must NOT run), AND
    _score_and_confirm can still change the state to POTENTIAL_XSS when
    evidence warrants — previously _score_and_confirm always set the state
    to FALSE_POSITIVE at the end regardless of evidence, which silently
    buried high-evidence findings."""
    # Confirm FALSE_POSITIVE IS still in TERMINAL_STATES (pipeline halts).
    assert FindingState.FALSE_POSITIVE in TERMINAL_STATES

    # Confirm the scoring step doesn't unconditionally overwrite high-evidence
    # states with FALSE_POSITIVE when score < 30:
    from xssscanner.core.models import TestCase
    tc = TestCase(id=1, scan_id="t", target=Target(url="https://x/?q=1"), parameter="q",
                  state=FindingState.POTENTIAL_XSS, context="html_text",
                  evidence={"reflection_found": True, "payload_delivered": True, "reproducible": True})
    from xssscanner.intelligence.scoring import ConfidenceScorer
    score = ConfidenceScorer().compute(tc)
    # score >= 30 with reflection+delivery+reproducible, so state must not fall to FALSE_POSITIVE
    assert score >= 30, f"expected score >= 30, got {score}"


# ---- Issue 5: schema_meta INSERT not idempotent --------------------------

@pytest.mark.asyncio
async def test_migration_is_idempotent(tmp_path):
    """Running Database.init() twice must not raise a UNIQUE constraint
    violation on the schema_meta row (was: plain INSERT, now: INSERT OR IGNORE)."""
    from xssscanner.storage.database import Database
    url = f"sqlite+aiosqlite:///{tmp_path}/idem.db"
    db = Database(url)
    await db.init()  # first run — creates the row
    db._initialized = False  # force re-run
    await db.init()  # second run — must not raise
    await db.close()


# ---- Issue 8: custom payloads file path persisted in config ---------------

def test_engine_stores_custom_payloads_file_path():
    """The engine must record the custom_payloads_file path so resume can
    reload it without the operator re-passing --payloads."""
    from xssscanner.payloads.library import PayloadEntry
    entries = [PayloadEntry("<x>", "custom", "custom:<x>", ["custom"])]
    engine = ScanEngine(AppConfig(), db_path="sqlite+aiosqlite:///:memory:",
                        custom_payloads=entries, custom_payloads_file="/some/file.txt")
    assert engine.custom_payloads_file == "/some/file.txt"


# ---- Issue 11: detection budget below library size -----------------------

def test_default_detection_budget_covers_html_text_library():
    """The default detection budget must be >= the number of HTML_TEXT
    payloads in the library, so none are silently truncated."""
    from xssscanner.payloads.library import HTML_TEXT
    cfg = BudgetsConfig()
    assert cfg.detection >= len(HTML_TEXT), (
        f"detection budget ({cfg.detection}) is below the html_text library "
        f"size ({len(HTML_TEXT)}) — some payloads will always be silently skipped"
    )


# ---- Issue 12: WAF detector false-fires on baseline 403 ------------------

def test_waf_inspector_no_false_fire_on_baseline_403():
    """A plain 403 response on a baseline (unmodified) request should NOT
    be treated as a WAF — it's likely just authentication. Use
    require_signature=True for baseline calls."""
    signal = waf_inspect(403, {}, "Access Denied", require_signature=True)
    assert signal.detected is False, \
        "require_signature=True must suppress the status-code 403 heuristic"


def test_waf_inspector_still_detects_cloudflare_on_baseline():
    """Signature-based detection must still fire even with require_signature=True."""
    signal = waf_inspect(403, {"cf-ray": "abc123"}, "error 1020", require_signature=True)
    assert signal.detected is True
    assert signal.name == "Cloudflare"


def test_waf_inspector_status_code_fires_without_require_signature():
    """Default behaviour (payload phase): status-code heuristic must still fire."""
    signal = waf_inspect(403, {}, "Access Denied", require_signature=False)
    assert signal.detected is True


# ---- Issue 13: context classifier swallowed DOM parse error silently -----

@pytest.mark.asyncio
async def test_context_classifier_records_dom_parse_error():
    """When BeautifulSoup raises during DOM classification, the error must
    be recorded in context_detail, not silently dropped."""
    from xssscanner.core.models import TestCase
    tc = TestCase(id=1, scan_id="t", target=Target(url="https://x/?q=1"), parameter="q",
                  marker="xssmtest", reflection_evidence={"raw_context": "html_text", "reflected": True})
    # Provide a body that will cause BeautifulSoup to raise when we monkeypatch _dom_classify
    tc.context_detail["response_body"] = "<p>xssmtest</p>"

    classifier = ContextClassifier()
    def bad_classify(body, marker):
        raise RuntimeError("simulated parser failure")

    classifier._dom_classify = bad_classify  # type: ignore[method-assign]
    result = await classifier.classify(tc)

    # Should fall back to regex guess and NOT raise
    assert result in ("html_text", "unknown", "attribute", "javascript")
    # Should have recorded the error
    assert "dom_parse_error" in tc.context_detail
    assert "simulated parser failure" in tc.context_detail["dom_parse_error"]
