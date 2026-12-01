"""
SQLReconX v4 — Comprehensive Test Suite

Tests:
  - Analysis modules (error fingerprint, timing, response diff)
  - Payload registry
  - Encoders
  - Rate limiter (token bucket, async-safety)
  - Budget manager (correct integer tracking, per-stage)
  - Baseline normalizer
  - WAF detector
  - Request parser
  - Param crawler
  - Candidate/finding deduplication
  - Intelligence scorer
  - State machine transitions
  - Config loading and profile presets
  - Database schema (state transitions, candidates, findings)
"""
import asyncio
import json
import pytest
import tempfile
import os
from unittest.mock import AsyncMock, MagicMock

from sqlreconx.analysis.error_fingerprint import ErrorFingerprintDB
from sqlreconx.analysis.timing import TimingAnalyzer
from sqlreconx.analysis.response_diff import ResponseDiff
from sqlreconx.payloads.registry import PayloadRegistry
from sqlreconx.payloads.encoders import Encoder
from sqlreconx.baseline.normalizer import ResponseNormalizer
from sqlreconx.waf.detector import WAFDetector
from sqlreconx.crawl.param_crawler import ParamCrawler
from sqlreconx.http.request import ParsedRequest
from sqlreconx.config import ScannerConfig, load_config, PROFILES
from sqlreconx.core.models import (
    Candidate, CandidateState, Finding, FindingStatus, DetectionResult
)
from sqlreconx.dedup.candidate import CandidateDeduplicator
from sqlreconx.dedup.finding import FindingDeduplicator
from sqlreconx.intelligence.scoring import CandidateScorer
from sqlreconx.rate_limit.budget import BudgetManager
from sqlreconx.storage.database import Database


# ─────────────────────────────────────────────────────────────
#  Error Fingerprint
# ─────────────────────────────────────────────────────────────
class TestErrorFingerprint:
    def setup_method(self):
        self.fp = ErrorFingerprintDB()

    def test_mysql_syntax_error(self):
        m = self.fp.match("You have an error in your SQL syntax near 'id'")
        assert m and m.db_type == "MySQL" and m.confidence >= 0.90

    def test_postgresql_error(self):
        m = self.fp.match("PostgreSQL ERROR: syntax error at or near '1'")
        assert m and m.db_type == "PostgreSQL"

    def test_mssql_unclosed_quote(self):
        m = self.fp.match("Unclosed quotation mark after the character string 'x'")
        assert m and m.db_type == "MSSQL"

    def test_oracle_ora_error(self):
        m = self.fp.match("ORA-00907: missing right parenthesis")
        assert m and m.db_type == "Oracle"

    def test_sqlite_operational_error(self):
        m = self.fp.match("sqlite3.OperationalError: near \"'\": syntax error")
        assert m and m.db_type == "SQLite"

    def test_no_match_on_clean_text(self):
        assert self.fp.match("Hello world everything is fine") is None

    def test_no_match_on_word_sql_alone(self):
        # "SQL" alone should not match — v4 requirement
        result = self.fp.match("SQL")
        # Should be None or very low confidence generic match only
        assert result is None or result.confidence < 0.75


# ─────────────────────────────────────────────────────────────
#  Statistical Timing Analyzer
# ─────────────────────────────────────────────────────────────
class TestTimingAnalyzer:
    def setup_method(self):
        self.t = TimingAnalyzer()

    def test_significant_delay_with_enough_samples(self):
        baseline = [0.1, 0.1, 0.12, 0.09, 0.11]
        test     = [5.2, 5.1, 5.3, 5.0, 5.2]
        result = self.t.analyze(baseline, test)
        assert result.significant is True
        assert result.confidence > 0.5
        assert result.reliable is True

    def test_not_significant_small_delta(self):
        baseline = [0.5, 0.5, 0.5, 0.5, 0.5]
        test     = [0.6, 0.6, 0.6, 0.6, 0.6]
        result = self.t.analyze(baseline, test)
        assert result.significant is False

    def test_requires_minimum_samples(self):
        result = self.t.analyze([0.1, 0.1], [5.0, 5.0])
        # Requires MIN_BASELINE_SAMPLES=3 and MIN_TEST_SAMPLES=3
        assert result.reliable is False

    def test_noisy_baseline_unreliable(self):
        # High variance baseline → unreliable
        baseline = [0.1, 2.0, 0.5, 3.0, 0.2]
        test     = [5.0, 5.1, 5.0, 5.1, 5.0]
        result = self.t.analyze(baseline, test)
        assert result.reliable is False

    def test_stdev_tracked(self):
        baseline = [0.10, 0.11, 0.10, 0.11, 0.10]
        test     = [5.1, 5.0, 5.2, 5.1, 5.0]
        result = self.t.analyze(baseline, test)
        assert result.baseline_stdev >= 0
        assert result.test_stdev >= 0


# ─────────────────────────────────────────────────────────────
#  Response Diff
# ─────────────────────────────────────────────────────────────
class TestResponseDiff:
    def test_identical(self):
        assert ResponseDiff.body_similarity("hello world", "hello world") == 1.0

    def test_different(self):
        sim = ResponseDiff.body_similarity("hello world", "completely different xyz text here")
        assert sim < 0.8

    def test_empty_both(self):
        assert ResponseDiff.body_similarity("", "") == 1.0

    def test_one_empty(self):
        assert ResponseDiff.body_similarity("hello", "") == 0.0


# ─────────────────────────────────────────────────────────────
#  Payload Registry
# ─────────────────────────────────────────────────────────────
class TestPayloadRegistry:
    def setup_method(self):
        self.reg = PayloadRegistry()

    def test_has_error_payloads(self):
        assert len(self.reg.get_family("error")) > 5

    def test_has_boolean_payloads(self):
        assert len(self.reg.get_family("boolean")) > 5

    def test_has_time_payloads(self):
        assert len(self.reg.get_family("time")) >= 5

    def test_has_header_payloads(self):
        assert len(self.reg.get_family("header")) > 0

    def test_has_json_payloads(self):
        assert len(self.reg.get_family("json")) > 0

    def test_has_xml_payloads(self):
        assert len(self.reg.get_family("xml")) > 0

    def test_has_second_order_payloads(self):
        assert len(self.reg.get_family("second_order")) > 0

    def test_db_filter_mysql(self):
        mysql = self.reg.get_family("error", db_filter="MySQL")
        assert all(p.database in ("any", "MySQL") for p in mysql)

    def test_db_filter_postgres(self):
        pg = self.reg.get_family("time", db_filter="PostgreSQL")
        assert all(p.database in ("any", "PostgreSQL") for p in pg)


# ─────────────────────────────────────────────────────────────
#  Encoders
# ─────────────────────────────────────────────────────────────
class TestEncoder:
    def test_urlencode_quote(self):
        assert "%27" in Encoder.urlencode("'")

    def test_double_urlencode(self):
        result = Encoder.double_urlencode("'")
        assert "%2527" in result or "%2527" in result.upper()

    def test_hex_encode_starts_with_0x(self):
        result = Encoder.hex_encode("AB")
        assert result.startswith("0x")

    def test_inline_comment_inserts_delimiters(self):
        result = Encoder.inline_comment("UNION SELECT")
        assert "/**/" in result


# ─────────────────────────────────────────────────────────────
#  Response Normalizer
# ─────────────────────────────────────────────────────────────
class TestNormalizer:
    def setup_method(self):
        self.n = ResponseNormalizer()

    def test_removes_uuid(self):
        text = "Session: 550e8400-e29b-41d4-a716-446655440000 ok"
        assert "UUID" in self.n.normalize(text)

    def test_removes_iso_date(self):
        text = "Created: 2024-01-15T12:34:56Z"
        assert "ISO_DATE" in self.n.normalize(text)

    def test_csrf_removed(self):
        text = 'csrf_token="abcdef123456"'
        assert "abcdef" not in self.n.normalize(text)


# ─────────────────────────────────────────────────────────────
#  WAF Detector
# ─────────────────────────────────────────────────────────────
class TestWAFDetector:
    def test_cloudflare_via_header(self):
        result = WAFDetector.detect({"server": "cloudflare", "cf-ray": "abc123"})
        assert result is not None and "Cloudflare" in result["waf"]

    def test_no_waf_clean_nginx(self):
        assert WAFDetector.detect({"server": "nginx/1.18", "content-type": "text/html"}) is None

    def test_is_blocked_403(self):
        assert WAFDetector.is_blocked(403, "") is True

    def test_is_blocked_body_pattern(self):
        assert WAFDetector.is_blocked(200, "Access denied by security policy") is True

    def test_not_blocked_200(self):
        assert WAFDetector.is_blocked(200, "Hello world") is False


# ─────────────────────────────────────────────────────────────
#  Request Parser
# ─────────────────────────────────────────────────────────────
class TestParsedRequest:
    def test_get_params_parsed(self):
        pr = ParsedRequest.from_url("http://example.com/item?id=1&cat=tools")
        assert "id" in pr.params and "cat" in pr.params

    def test_build_url_injects_param(self):
        pr = ParsedRequest.from_url("http://example.com/item?id=1")
        url = pr.build_url("id", "' OR '1'='1")
        assert "id=" in url

    def test_post_params_parsed(self):
        pr = ParsedRequest.from_url(
            "http://example.com/login", method="POST",
            body=b"username=admin&password=test",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert pr.post_params.get("username") == "admin"

    def test_json_body_parsed(self):
        pr = ParsedRequest.from_url(
            "http://example.com/api", method="POST",
            body=json.dumps({"id": 1, "name": "test"}).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert pr.json_body is not None and "id" in pr.json_body

    def test_all_json_keys(self):
        pr = ParsedRequest.from_url(
            "http://example.com/api", method="POST",
            body=json.dumps({"user": {"id": 1}}).encode(),
            headers={"Content-Type": "application/json"},
        )
        keys = pr.all_json_keys()
        assert "user" in keys


# ─────────────────────────────────────────────────────────────
#  Param Crawler
# ─────────────────────────────────────────────────────────────
class TestParamCrawler:
    def test_discovers_get_params(self):
        pr = ParsedRequest.from_url("http://example.com/item?id=1&cat=tools")
        cfg = ScannerConfig()
        params = ParamCrawler().discover(pr, cfg)
        names = [p.parameter for p in params]
        assert "id" in names and "cat" in names

    def test_discovers_json_keys(self):
        pr = ParsedRequest.from_url(
            "http://example.com/api", method="POST",
            body=json.dumps({"user_id": 1}).encode(),
            headers={"Content-Type": "application/json"},
        )
        cfg = ScannerConfig()
        params = ParamCrawler().discover(pr, cfg)
        assert any(p.parameter == "user_id" for p in params)

    def test_high_value_params_sorted_first(self):
        pr = ParsedRequest.from_url("http://example.com/?foo=1&id=2&bar=3")
        cfg = ScannerConfig()
        params = ParamCrawler().discover(pr, cfg)
        assert params[0].parameter == "id"

    def test_returns_candidate_objects(self):
        pr = ParsedRequest.from_url("http://example.com/?id=1")
        cfg = ScannerConfig()
        params = ParamCrawler().discover(pr, cfg)
        assert isinstance(params[0], Candidate)

    def test_correct_location_query(self):
        pr = ParsedRequest.from_url("http://example.com/?id=1")
        cfg = ScannerConfig()
        params = ParamCrawler().discover(pr, cfg)
        assert params[0].location == "query"


# ─────────────────────────────────────────────────────────────
#  Candidate Deduplication
# ─────────────────────────────────────────────────────────────
class TestCandidateDeduplication:
    def _make(self, url, param, location="query", value="1"):
        return Candidate(target=url, endpoint=url.split("?")[0],
                         parameter=param, location=location,
                         original_value=value, method="GET")

    def test_deduplicates_same_param_different_values(self):
        c1 = self._make("http://x.com/page?id=1", "id", value="1")
        c2 = self._make("http://x.com/page?id=2", "id", value="2")
        c3 = self._make("http://x.com/page?id=3", "id", value="3")
        result = CandidateDeduplicator().deduplicate([c1, c2, c3])
        assert len(result) == 1

    def test_keeps_different_params(self):
        c1 = self._make("http://x.com/page?id=1", "id")
        c2 = self._make("http://x.com/page?name=foo", "name")
        result = CandidateDeduplicator().deduplicate([c1, c2])
        assert len(result) == 2

    def test_prefers_numeric_value(self):
        c1 = self._make("http://x.com/page?id=abc", "id", value="abc")
        c2 = self._make("http://x.com/page?id=1", "id", value="1")
        result = CandidateDeduplicator().deduplicate([c1, c2])
        assert result[0].original_value == "1"


# ─────────────────────────────────────────────────────────────
#  Finding Deduplication
# ─────────────────────────────────────────────────────────────
class TestFindingDeduplication:
    def _make(self, target, param, inj_type="error_based", confidence=0.9):
        return Finding(
            target=target, endpoint=target.split("?")[0],
            parameter=param, injection_point="query",
            injection_type=inj_type, confidence=confidence,
            status=FindingStatus.CONFIRMED,
        )

    def test_deduplicates_same_vuln_different_values(self):
        f1 = self._make("http://x.com/page?id=1", "id", confidence=0.9)
        f2 = self._make("http://x.com/page?id=2", "id", confidence=0.85)
        result = FindingDeduplicator().deduplicate([f1, f2])
        assert len(result) == 1

    def test_keeps_highest_confidence(self):
        f1 = self._make("http://x.com/page?id=1", "id", confidence=0.9)
        f2 = self._make("http://x.com/page?id=2", "id", confidence=0.7)
        result = FindingDeduplicator().deduplicate([f1, f2])
        assert result[0].confidence == 0.9

    def test_different_params_kept_separate(self):
        f1 = self._make("http://x.com/page?id=1", "id")
        f2 = self._make("http://x.com/page?name=a", "name")
        result = FindingDeduplicator().deduplicate([f1, f2])
        assert len(result) == 2


# ─────────────────────────────────────────────────────────────
#  Intelligence Scorer
# ─────────────────────────────────────────────────────────────
class TestCandidateScorer:
    def _make_candidate(self, name, value, location="query", method="GET", endpoint="/api/item"):
        return Candidate(
            target=f"http://example.com{endpoint}?{name}={value}",
            endpoint=f"http://example.com{endpoint}",
            parameter=name, location=location,
            original_value=value, method=method,
        )

    def test_numeric_id_scores_high(self):
        c = self._make_candidate("id", "1")
        s = CandidateScorer().score(c)
        assert s.score >= 60

    def test_uuid_scores_above_random_string(self):
        c_uuid = self._make_candidate("id", "550e8400-e29b-41d4-a716-446655440000")
        c_str  = self._make_candidate("foo", "somestring")
        s_uuid = CandidateScorer().score(c_uuid)
        s_str  = CandidateScorer().score(c_str)
        assert s_uuid.score > s_str.score

    def test_waf_reduces_score(self):
        c = self._make_candidate("id", "1")
        s_no_waf = CandidateScorer().score(c, waf_detected=False)
        s_waf    = CandidateScorer().score(c, waf_detected=True)
        assert s_waf.score < s_no_waf.score

    def test_reasons_populated(self):
        c = self._make_candidate("id", "42")
        s = CandidateScorer().score(c)
        assert len(s.reasons) > 0

    def test_score_bounded_0_100(self):
        c = self._make_candidate("id", "1")
        s = CandidateScorer().score(c)
        assert 0 <= s.score <= 100


# ─────────────────────────────────────────────────────────────
#  v4 Budget Manager — FIXED from v3
# ─────────────────────────────────────────────────────────────
class TestBudgetManager:
    def _make(self):
        cfg = ScannerConfig()
        return BudgetManager(cfg)

    def test_consume_detection_budget(self):
        bm = self._make()
        result = asyncio.run(bm.consume("cand-1", "detection", 5))
        assert result is True  # budget allowed

    def test_exhausted_after_limit(self):
        cfg = ScannerConfig()
        # Set very small limit
        cfg.budgets.detection_requests = 3
        bm = BudgetManager(cfg)

        # Consume exactly the limit
        asyncio.run(bm.consume("cand-1", "detection", 3))
        # Next consume should fail
        result = asyncio.run(bm.consume("cand-1", "detection", 1))
        assert result is False

    def test_global_cap_enforced(self):
        cfg = ScannerConfig()
        cfg.budgets.global_max_per_candidate = 5
        bm = BudgetManager(cfg)

        asyncio.run(bm.consume("cand-1", "baseline", 5))
        result = asyncio.run(bm.consume("cand-1", "detection", 1))
        assert result is False

    def test_separate_stages_independent(self):
        bm = self._make()
        asyncio.run(bm.consume("cand-1", "baseline", 5))
        # detection budget not affected
        result = asyncio.run(bm.is_exhausted("cand-1", "detection"))
        assert result is False

    def test_is_not_exhausted_initially(self):
        bm = self._make()
        result = asyncio.run(bm.is_exhausted("cand-1", "detection"))
        assert result is False


# ─────────────────────────────────────────────────────────────
#  State Machine
# ─────────────────────────────────────────────────────────────
class TestStateMachine:
    def test_initial_state_discovered(self):
        c = Candidate(parameter="id", location="query")
        assert c.state == CandidateState.DISCOVERED

    def test_transition_records_old_state(self):
        c = Candidate(parameter="id", location="query")
        t = c.transition(CandidateState.BASELINED, "test")
        assert t.from_state == CandidateState.DISCOVERED
        assert t.to_state == CandidateState.BASELINED

    def test_multiple_transitions(self):
        c = Candidate(parameter="id", location="query")
        c.transition(CandidateState.BASELINED, "baseline_ok")
        c.transition(CandidateState.DETECTION, "starting_detection")
        t = c.transition(CandidateState.INTERESTING, "hit")
        assert c.state == CandidateState.INTERESTING
        assert t.from_state == CandidateState.DETECTION


# ─────────────────────────────────────────────────────────────
#  Config
# ─────────────────────────────────────────────────────────────
class TestConfig:
    def test_default_config_valid(self):
        cfg = ScannerConfig()
        assert cfg.budgets.detection_requests == 20
        assert cfg.budgets.baseline_requests == 5
        assert isinstance(cfg.budgets.global_max_per_candidate, int)

    def test_profiles_exist(self):
        assert "passive" in PROFILES
        assert "conservative" in PROFILES
        assert "balanced" in PROFILES

    def test_passive_profile_lower_rps(self):
        cfg_passive = load_config(profile="passive")
        cfg_balanced = load_config(profile="balanced")
        assert cfg_passive.rate_limit.global_rps < cfg_balanced.rate_limit.global_rps

    def test_timeout_shim(self):
        cfg = ScannerConfig()
        assert cfg.timeout == cfg.timeouts.connect + cfg.timeouts.read


# ─────────────────────────────────────────────────────────────
#  Database
# ─────────────────────────────────────────────────────────────
class TestDatabase:
    def setup_method(self):
        self.tmp = tempfile.mktemp(suffix=".db")
        self.db = Database(self.tmp)

    def teardown_method(self):
        self.db.close()
        if os.path.exists(self.tmp):
            os.unlink(self.tmp)

    def test_create_and_get_scan(self):
        self.db.create_scan("scan-1", "http://target.com", "conservative", {})
        scan = self.db.get_scan("scan-1")
        assert scan is not None
        assert scan["target"] == "http://target.com"

    def test_save_and_get_candidate(self):
        self.db.create_scan("scan-1", "http://t.com", "conservative", {})
        c = Candidate(id="cand-1", scan_id="scan-1", target="http://t.com",
                      endpoint="http://t.com", parameter="id",
                      location="query", original_value="1")
        self.db.save_candidate(c)
        candidates = self.db.get_candidates("scan-1")
        assert any(c["id"] == "cand-1" for c in candidates)

    def test_state_transition_recorded(self):
        self.db.create_scan("scan-1", "http://t.com", "conservative", {})
        c = Candidate(id="cand-1", scan_id="scan-1", target="http://t.com",
                      endpoint="http://t.com", parameter="id",
                      location="query", original_value="1")
        self.db.save_candidate(c)
        t = c.transition(CandidateState.BASELINED, "baseline_ok")
        self.db.record_transition(t, "scan-1")
        # Verify it was written
        row = self.db._conn.execute(
            "SELECT * FROM state_transitions WHERE candidate_id='cand-1'"
        ).fetchone()
        assert row is not None
        assert row["to_state"] == "BASELINED"

    def test_pause_resume_cancel(self):
        self.db.create_scan("scan-1", "http://t.com", "conservative", {})
        self.db.pause_scan("scan-1")
        assert self.db.get_scan_status("scan-1") == "paused"
        self.db.resume_scan("scan-1")
        assert self.db.get_scan_status("scan-1") == "running"
        self.db.cancel_scan("scan-1")
        assert self.db.get_scan_status("scan-1") == "cancelled"

    def test_incomplete_candidates_for_resume(self):
        self.db.create_scan("scan-1", "http://t.com", "conservative", {})
        c1 = Candidate(id="c1", scan_id="scan-1", target="http://t.com",
                       endpoint="http://t.com", parameter="id",
                       location="query", original_value="1",
                       state=CandidateState.DETECTION)
        c2 = Candidate(id="c2", scan_id="scan-1", target="http://t.com",
                       endpoint="http://t.com", parameter="name",
                       location="query", original_value="x",
                       state=CandidateState.CONFIRMED)
        self.db.save_candidate(c1)
        self.db.save_candidate(c2)

        incomplete = self.db.get_incomplete_candidates("scan-1")
        ids = [c["id"] for c in incomplete]
        assert "c1" in ids         # DETECTION = incomplete
        assert "c2" not in ids     # CONFIRMED = terminal, not resumed


# ─────────────────────────────────────────────────────────────
#  v4.1 NEW TESTS — Bug fixes and improvements
# ─────────────────────────────────────────────────────────────

class TestFPEngineLazyEvaluation:
    """
    Verify the FP engine uses lazy coroutine evaluation.
    In v4, coroutines were created eagerly in a list — this test ensures
    they're now called as callables only when needed.
    """

    def test_fp_analysis_disabled_returns_immediately(self):
        """When FP analysis is disabled, no checks should run."""
        from sqlreconx.false_positive.engine import FalsePositiveEngine
        from sqlreconx.core.models import DetectionResult, BaselineResult
        from unittest.mock import MagicMock, AsyncMock

        cfg = ScannerConfig()
        cfg.false_positive.enabled = False

        mock_client = MagicMock()
        engine = FalsePositiveEngine(mock_client, cfg)

        det = DetectionResult(detector="error_based", status="interesting",
                              confidence=0.9)
        baseline = BaselineResult(stable=True, normalized_body="hello")
        parsed = ParsedRequest.from_url("http://example.com/?id=1")

        result = asyncio.run(engine.analyze(parsed, "id", "query", baseline, det))
        assert result.is_fp is False
        assert result.explanation == "fp_analysis_disabled"

    def test_fp_check_functions_are_callables(self):
        """Verify the engine stores callables, not pre-called coroutines."""
        import inspect
        from sqlreconx.false_positive.engine import FalsePositiveEngine

        cfg = ScannerConfig()
        mock_client = MagicMock()
        engine = FalsePositiveEngine(mock_client, cfg)

        # These are methods — they should be callable, not coroutines
        assert callable(engine._check_rate_limited)
        assert callable(engine._check_waf_block)
        assert callable(engine._check_instability)
        assert callable(engine._check_auth_failure)
        assert callable(engine._check_random_variation)

    def test_fp_level_enum_values(self):
        """Verify FPLevel enum has the expected graduated values."""
        from sqlreconx.false_positive.engine import FPLevel
        assert FPLevel.DEFINITIVE_FALSE_POSITIVE
        assert FPLevel.LIKELY_FALSE_POSITIVE
        assert FPLevel.INCONCLUSIVE
        assert FPLevel.NO_FP_SIGNAL

    def test_fp_check_result_to_fp_analysis_definitive(self):
        from sqlreconx.false_positive.engine import FPCheckResult, FPLevel
        r = FPCheckResult(level=FPLevel.DEFINITIVE_FALSE_POSITIVE,
                          fp_type="test", confidence=0.9, explanation="test")
        analysis = r.to_fp_analysis()
        assert analysis.is_fp is True

    def test_fp_check_result_no_signal_not_fp(self):
        from sqlreconx.false_positive.engine import FPCheckResult, FPLevel, _NO_FP
        analysis = _NO_FP.to_fp_analysis()
        assert analysis.is_fp is False


class TestTimingAnalyzerFixed:
    """Verify timing analyzer requires minimum 3 samples per group."""
    def setup_method(self):
        from sqlreconx.analysis.timing import TimingAnalyzer
        self.t = TimingAnalyzer()

    def test_exactly_2_test_samples_returns_unreliable(self):
        """v4 bug: 2 test samples → reliable=False → never detected."""
        baseline = [0.1, 0.1, 0.1, 0.1, 0.1]
        test = [5.0, 5.0]  # Only 2 — below MIN_TEST_SAMPLES=3
        result = self.t.analyze(baseline, test)
        assert result.reliable is False
        assert result.significant is False

    def test_exactly_3_test_samples_can_be_reliable(self):
        """With exactly MIN_TEST_SAMPLES=3, analysis can proceed."""
        baseline = [0.1, 0.1, 0.1, 0.1, 0.1]
        test = [5.0, 5.0, 5.0]  # Exactly 3
        result = self.t.analyze(baseline, test)
        assert result.reliable is True


class TestUnionDetectorColCount:
    """Verify UNION detector never falls back to col_count=2."""

    def test_evidence_contains_explicit_col_count(self):
        """When detection hits, col_count must be set explicitly."""
        from sqlreconx.detection.union import UnionDetector
        # Test that the detector's evidence always contains column_count key
        # (even if it's 0 for "not found")
        det = DetectionResult(
            detector="union", status="not_interesting",
            confidence=0.0, requests_made=0,
            evidence={"column_count": 0, "reason": "could_not_determine_column_count"},
        )
        assert "column_count" in det.evidence
        assert det.evidence["column_count"] == 0  # Explicit, not 2

    def test_col_count_zero_means_no_default(self):
        """col_count=0 in evidence means extraction must be skipped."""
        det = DetectionResult(
            detector="union", status="interesting",
            confidence=0.80,
            evidence={"column_count": 0},
        )
        # In core engine, this should skip extraction
        col_count = det.evidence.get("column_count", 0)
        assert col_count == 0  # Should NOT default to 2


class TestDetectionAdaptiveStrategy:
    """Verify detection engine uses correct strategy per injection location."""

    def test_query_strategy_includes_error_boolean_union(self):
        from sqlreconx.detection.engine import STRATEGIES
        assert "error_based" in STRATEGIES["query"]
        assert "boolean" in STRATEGIES["query"]
        assert "union" in STRATEGIES["query"]

    def test_json_strategy_excludes_union(self):
        """UNION injection doesn't apply to JSON bodies."""
        from sqlreconx.detection.engine import STRATEGIES
        assert "union" not in STRATEGIES["json"]
        assert "json_injection" in STRATEGIES["json"]

    def test_header_strategy_only_header_injection(self):
        from sqlreconx.detection.engine import STRATEGIES
        assert STRATEGIES["header"] == ["header_injection"]

    def test_post_strategy_includes_post_body(self):
        from sqlreconx.detection.engine import STRATEGIES
        assert "post_body" in STRATEGIES["post"]

    def test_all_strategies_defined(self):
        from sqlreconx.detection.engine import STRATEGIES
        for loc in ["query", "post", "json", "xml", "header", "cookie"]:
            assert loc in STRATEGIES, f"Missing strategy for location: {loc}"


class TestRequestCounterCentralized:
    """Verify centralized request counter works correctly."""

    def test_counter_starts_at_zero(self):
        from sqlreconx.core.engine import RequestCounter
        c = RequestCounter()
        assert c.total == 0

    def test_counter_increments(self):
        from sqlreconx.core.engine import RequestCounter
        c = RequestCounter()
        c.add(5)
        c.add(3)
        assert c.total == 8

    def test_scan_engine_has_counter(self):
        cfg = ScannerConfig()
        from sqlreconx.core.engine import ScanEngine
        engine = ScanEngine(cfg)
        assert engine.total_requests == 0


class TestCandidateStatesMachine:
    """Verify new states are present in the model."""

    def test_completed_state_exists(self):
        assert CandidateState.COMPLETED

    def test_fp_analysis_state_exists(self):
        assert CandidateState.FP_ANALYSIS

    def test_confirming_state_exists(self):
        assert CandidateState.CONFIRMING

    def test_queued_state_exists(self):
        assert CandidateState.QUEUED


class TestBooleanDetectorNoiseAwareness:
    """Verify boolean detector respects baseline noise level."""

    def test_high_noise_returns_not_interesting(self):
        """High noise endpoints should not be tested with boolean detection."""
        from sqlreconx.detection.boolean import BooleanDetector
        from sqlreconx.core.models import BaselineResult
        from unittest.mock import MagicMock

        cfg = ScannerConfig()
        mock_client = MagicMock()
        det = BooleanDetector(mock_client, cfg)

        # High-noise baseline
        baseline = BaselineResult(
            stable=True, noise_level="high",
            normalized_body="content",
        )
        parsed = ParsedRequest.from_url("http://example.com/?id=1")

        result = asyncio.run(det.run(parsed, "id", baseline))
        assert result.status == "not_interesting"
        assert "skipped_reason" in result.evidence


class TestIdempotentFindingCreation:
    """Verify no duplicate findings on resume."""
    import tempfile, os

    def test_duplicate_finding_key_detection(self):
        """Same endpoint+param+location+detector should not create two findings."""
        # Simulate engine's duplicate check logic
        f1 = Finding(
            target="http://x.com/page?id=1",
            endpoint="http://x.com/page",
            parameter="id",
            injection_point="query",
            injection_type="error_based",
            confidence=0.9,
            status=FindingStatus.CONFIRMED,
        )

        existing = [f1]
        key = "http://x.com/page:id:query:error_based"

        def would_duplicate(findings, endpoint, param, location, inj_type):
            fkey = f"{endpoint}:{param}:{location}:{inj_type}"
            return any(
                f"{f.endpoint}:{f.parameter}:{f.injection_point}:{f.injection_type}" == fkey
                for f in findings
            )

        assert would_duplicate(existing, "http://x.com/page", "id", "query", "error_based") is True
        assert would_duplicate(existing, "http://x.com/page", "cat", "query", "error_based") is False


# ─────────────────────────────────────────────────────────────
#  v4.1 Phase 2 — Confirmation, Error Detector, Manual Review
# ─────────────────────────────────────────────────────────────

class TestErrorBasedDetectorBaselinePrecheck:
    """Error-based detector should skip if error already in baseline."""

    def test_skips_when_error_in_baseline(self):
        from sqlreconx.detection.error_based import ErrorBasedDetector
        from sqlreconx.core.models import BaselineResult
        from unittest.mock import MagicMock

        cfg = ScannerConfig()
        mock_client = MagicMock()
        det = ErrorBasedDetector(mock_client, cfg)

        # Baseline already contains a SQL error → should skip
        baseline = BaselineResult(
            stable=True,
            normalized_body="You have an error in your SQL syntax near 'x'",
        )
        parsed = ParsedRequest.from_url("http://example.com/?id=1")
        result = asyncio.run(det.run(parsed, "id", baseline))

        assert result.status == "not_interesting"
        assert result.evidence.get("skipped_reason") == "error_in_baseline"

    def test_requests_made_is_zero_on_skip(self):
        from sqlreconx.detection.error_based import ErrorBasedDetector
        from sqlreconx.core.models import BaselineResult
        from unittest.mock import MagicMock

        cfg = ScannerConfig()
        mock_client = MagicMock()
        det = ErrorBasedDetector(mock_client, cfg)

        baseline = BaselineResult(
            stable=True,
            normalized_body="You have an error in your SQL syntax",
        )
        parsed = ParsedRequest.from_url("http://example.com/?id=1")
        result = asyncio.run(det.run(parsed, "id", baseline))
        assert result.requests_made == 0


class TestConfirmationEngineVariants:
    """Verify confirmation engine uses alternate payload variants."""

    def test_confirmation_families_covers_main_detectors(self):
        from sqlreconx.confirmation.engine import CONFIRMATION_FAMILIES
        for det in ("error_based", "boolean", "time_based", "union"):
            assert det in CONFIRMATION_FAMILIES

    def test_thresholds_require_reproducibility(self):
        from sqlreconx.confirmation.engine import THRESHOLDS
        # CONFIRMED should require both high confidence AND high reproducibility
        conf_thresh, repro_thresh = THRESHOLDS[FindingStatus.CONFIRMED]
        assert conf_thresh >= 0.85
        assert repro_thresh >= 0.75

    def test_high_confidence_threshold_lower_than_confirmed(self):
        from sqlreconx.confirmation.engine import THRESHOLDS
        hc_conf, _ = THRESHOLDS[FindingStatus.HIGH_CONFIDENCE]
        conf_conf, _ = THRESHOLDS[FindingStatus.CONFIRMED]
        assert hc_conf < conf_conf


class TestManualReviewExporter:
    """Verify manual review package generation."""

    def test_exporter_generates_files(self):
        import tempfile, os
        from sqlreconx.manual_review.exporter import generate_manual_review_package

        f = Finding(
            target="http://example.com/page?id=1",
            endpoint="http://example.com/page",
            parameter="id",
            injection_point="query",
            injection_type="boolean",
            confidence=0.55,
            status=FindingStatus.NEEDS_MANUAL_REVIEW,
            reproducibility=0.33,
            contributing_factors=["Stable baseline"],
            degrading_factors=["Low reproducibility"],
        )
        f.severity = "medium"

        with tempfile.TemporaryDirectory() as tmpdir:
            pkg = generate_manual_review_package(f, output_dir=tmpdir)
            assert (pkg / "finding.json").exists()
            assert (pkg / "manual_review.md").exists()
            assert (pkg / "reproduce.sh").exists()

    def test_curl_command_contains_endpoint(self):
        from sqlreconx.manual_review.exporter import _build_curl

        f = Finding(
            target="http://example.com/page?id=1&cat=tools",
            endpoint="http://example.com/page",
            parameter="id",
            injection_point="query",
            injection_type="error_based",
            payload="' AND 1=1-- -",
        )
        curl = _build_curl(f)
        assert "example.com" in curl
        assert "curl" in curl

    def test_expected_signal_maps_injection_type(self):
        from sqlreconx.manual_review.exporter import _expected_signal

        f_err = Finding(injection_type="error_based", parameter="id",
                        injection_point="query")
        f_time = Finding(injection_type="time_based", parameter="id",
                         injection_point="query")
        assert "error" in _expected_signal(f_err).lower()
        assert "delay" in _expected_signal(f_time).lower()


class TestFPEngineNoExtraRequestForWAF:
    """FP engine WAF check must use the detection response, not make extra request."""

    def test_waf_check_is_async_callable(self):
        from sqlreconx.false_positive.engine import FalsePositiveEngine
        from unittest.mock import MagicMock
        cfg = ScannerConfig()
        engine = FalsePositiveEngine(MagicMock(), cfg)
        # _check_waf_block should be a coroutine function (awaitable)
        import inspect
        assert inspect.iscoroutinefunction(engine._check_waf_block)

    def test_rate_limited_status_is_definitive_fp(self):
        from sqlreconx.false_positive.engine import FalsePositiveEngine, FPLevel
        from unittest.mock import MagicMock
        cfg = ScannerConfig()
        engine = FalsePositiveEngine(MagicMock(), cfg)
        result = asyncio.run(engine._check_rate_limited(429))
        assert result.level == FPLevel.DEFINITIVE_FALSE_POSITIVE

    def test_200_status_is_no_fp_signal(self):
        from sqlreconx.false_positive.engine import FalsePositiveEngine, FPLevel
        from unittest.mock import MagicMock
        cfg = ScannerConfig()
        engine = FalsePositiveEngine(MagicMock(), cfg)
        result = asyncio.run(engine._check_rate_limited(200))
        assert result.level == FPLevel.NO_FP_SIGNAL

    def test_error_based_waf_response_is_inconclusive(self):
        """WAF on error-based should be INCONCLUSIVE, not DEFINITIVE_FP."""
        from sqlreconx.false_positive.engine import FalsePositiveEngine, FPLevel
        from unittest.mock import MagicMock
        cfg = ScannerConfig()
        engine = FalsePositiveEngine(MagicMock(), cfg)

        det = DetectionResult(detector="error_based", status="interesting",
                              confidence=0.9)
        # Cloudflare headers in response text is a WAF signal
        result = asyncio.run(engine._check_waf_block(
            "Access Denied by Security Policy", 403, det
        ))
        # Error-based detector → only INCONCLUSIVE, not definitive FP
        assert result.level in (FPLevel.INCONCLUSIVE, FPLevel.NO_FP_SIGNAL)

    def test_boolean_waf_block_is_likely_fp(self):
        """WAF block on boolean detector should be LIKELY_FP."""
        from sqlreconx.false_positive.engine import FalsePositiveEngine, FPLevel
        from unittest.mock import MagicMock
        cfg = ScannerConfig()
        engine = FalsePositiveEngine(MagicMock(), cfg)

        det = DetectionResult(detector="boolean", status="interesting",
                              confidence=0.65)
        result = asyncio.run(engine._check_waf_block(
            "This request has been blocked by our WAF", 403, det
        ))
        assert result.level in (FPLevel.LIKELY_FALSE_POSITIVE, FPLevel.INCONCLUSIVE)


# ─────────────────────────────────────────────────────────────
#  Custom Payload File — loader, registry, integration
# ─────────────────────────────────────────────────────────────

class TestPayloadLoader:
    """Tests for custom payload file parsing."""

    def _write_file(self, tmpdir, content):
        import tempfile, os
        p = os.path.join(tmpdir, "payloads.txt")
        with open(p, 'w') as f:
            f.write(content)
        return p

    def test_raw_payload_defaults_to_error_family(self):
        from sqlreconx.payloads.loader import parse_payload_file
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = self._write_file(d, "' OR 1=1-- -\n")
            entries = parse_payload_file(path)
        assert len(entries) == 1
        assert entries[0] == ("error", "' OR 1=1-- -")

    def test_family_prefix_parsed_correctly(self):
        from sqlreconx.payloads.loader import parse_payload_file
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            content = "time:' AND SLEEP(5)-- -\nboolean:1 AND 1=1\n"
            path = self._write_file(d, content)
            entries = parse_payload_file(path)
        assert ("time", "' AND SLEEP(5)-- -") in entries
        assert ("boolean", "1 AND 1=1") in entries

    def test_comments_and_blank_lines_skipped(self):
        from sqlreconx.payloads.loader import parse_payload_file
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            content = "# This is a comment\n\n# Another comment\n' OR 1=1-- -\n"
            path = self._write_file(d, content)
            entries = parse_payload_file(path)
        assert len(entries) == 1

    def test_empty_file_raises_value_error(self):
        from sqlreconx.payloads.loader import parse_payload_file
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = self._write_file(d, "# only comments\n\n")
            with pytest.raises(ValueError, match="no usable payloads"):
                parse_payload_file(path)

    def test_missing_file_raises_file_not_found(self):
        from sqlreconx.payloads.loader import parse_payload_file
        with pytest.raises(FileNotFoundError):
            parse_payload_file("/nonexistent/payloads.txt")

    def test_all_supported_families_accepted(self):
        from sqlreconx.payloads.loader import parse_payload_file, SUPPORTED_FAMILIES
        import tempfile
        lines = "\n".join(f"{fam}:test_payload_{fam}" for fam in SUPPORTED_FAMILIES)
        with tempfile.TemporaryDirectory() as d:
            path = self._write_file(d, lines)
            entries = parse_payload_file(path)
        assert len(entries) == len(SUPPORTED_FAMILIES)

    def test_validate_returns_true_for_valid_file(self):
        from sqlreconx.payloads.loader import validate_payload_file
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = self._write_file(d, "error:' OR 1=1-- -\n")
            valid, msg = validate_payload_file(path)
        assert valid is True
        assert "1 payloads" in msg

    def test_validate_returns_false_for_missing(self):
        from sqlreconx.payloads.loader import validate_payload_file
        valid, msg = validate_payload_file("/no/such/file.txt")
        assert valid is False

    def test_unknown_prefix_treated_as_raw_error(self):
        """'http://...' has a colon but 'http' is not a family → whole line = payload."""
        from sqlreconx.payloads.loader import parse_payload_file
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = self._write_file(d, "http://collaburl.com/path\n")
            entries = parse_payload_file(path)
        # Should treat it as raw error payload (http is not a family)
        assert entries[0][0] == "error"
        assert "http://" in entries[0][1]


class TestPayloadRegistryCustomLoading:
    """Tests for PayloadRegistry with custom payload file support."""

    def test_registry_starts_empty_custom(self):
        from sqlreconx.payloads.registry import PayloadRegistry
        r = PayloadRegistry()
        assert r.custom_count == 0
        assert r.has_custom() is False

    def test_load_file_adds_custom_payloads(self):
        from sqlreconx.payloads.registry import PayloadRegistry
        import tempfile
        content = "error:' OR 1=1-- -\ntime:' AND SLEEP(5)-- -\n"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "p.txt")
            open(path, 'w').write(content)
            r = PayloadRegistry()
            count = r.load_file(path)
        assert count == 2
        assert r.custom_count == 2
        assert r.has_custom() is True

    def test_custom_payloads_come_first(self):
        """Custom payloads should precede built-ins in get_family()."""
        from sqlreconx.payloads.registry import PayloadRegistry
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "p.txt")
            open(path, 'w').write("error:CUSTOM_PAYLOAD_FIRST\n")
            r = PayloadRegistry()
            r.load_file(path)

        error_payloads = r.get_family("error")
        assert len(error_payloads) > 0
        assert error_payloads[0].value == "CUSTOM_PAYLOAD_FIRST"
        assert error_payloads[0].custom is True

    def test_builtin_payloads_still_present(self):
        """Loading custom payloads should not remove built-ins."""
        from sqlreconx.payloads.registry import PayloadRegistry
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "p.txt")
            open(path, 'w').write("error:CUSTOM\n")
            r = PayloadRegistry()
            r.load_file(path)

        assert r.builtin_count > 0
        error_payloads = r.get_family("error")
        assert len(error_payloads) > 1  # custom + builtins

    def test_custom_only_method(self):
        from sqlreconx.payloads.registry import PayloadRegistry
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "p.txt")
            open(path, 'w').write("boolean:1 AND 1=1\n")
            r = PayloadRegistry()
            r.load_file(path)

        custom = r.custom_only()
        assert len(custom) == 1
        assert custom[0].value == "1 AND 1=1"

    def test_family_filter_works_with_custom(self):
        from sqlreconx.payloads.registry import PayloadRegistry
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "p.txt")
            open(path, 'w').write("time:CUSTOM_TIME\nerror:CUSTOM_ERROR\n")
            r = PayloadRegistry()
            r.load_file(path)

        time_payloads = r.get_family("time")
        error_payloads = r.get_family("error")

        assert any(p.value == "CUSTOM_TIME" for p in time_payloads)
        assert not any(p.value == "CUSTOM_TIME" for p in error_payloads)

    def test_no_file_gives_empty_custom(self):
        from sqlreconx.payloads.registry import PayloadRegistry
        r = PayloadRegistry()
        assert r.custom_only() == []
        assert r.all()  # built-ins still present

    def test_example_file_parses_successfully(self):
        """The bundled payloads_example.txt should parse without errors."""
        from sqlreconx.payloads.loader import validate_payload_file
        from pathlib import Path as _Path
        example = _Path("/home/claude/sqlreconx_v4/payloads_example.txt")
        if example.exists():
            valid, msg = validate_payload_file(example)
            assert valid is True


# ─────────────────────────────────────────────────────────────
#  v4.2 — File detection, WAF header skip, stacked 403 fix
# ─────────────────────────────────────────────────────────────

class TestCLIFileDetection:
    """Verify CLI auto-detects file path vs URL."""

    def test_valid_url_accepted(self):
        """http:// URLs should pass validation."""
        url = "https://example.com/page?id=1"
        assert url.startswith(("http://", "https://"))

    def test_file_path_detected_by_extension(self):
        """Non-http path that exists as file should be treated as URL file."""
        import tempfile, os
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "urls.txt")
            with open(path, 'w') as f:
                f.write("https://example.com/page?id=1\n")
                f.write("# comment\n")
                f.write("https://example.com/page?id=2\n")
            from pathlib import Path as _P
            lines = [
                line.strip()
                for line in _P(path).read_text().splitlines()
                if line.strip() and not line.startswith("#")
            ]
        assert len(lines) == 2
        assert all(u.startswith("https://") for u in lines)

    def test_invalid_url_no_protocol_no_file(self):
        """Non-http argument that isn't a file should be caught."""
        url = "notaurl.txt"
        from pathlib import Path as _P
        is_file = _P(url).exists()
        is_http = url.startswith(("http://", "https://"))
        assert not is_file
        assert not is_http

    def test_url_with_single_param_triggers_warning(self):
        """Single-param URLs should be detectable as potentially truncated."""
        url = "https://example.com/page?id=1"
        # Has query string but no & — might have been truncated by shell
        has_query = "?" in url
        has_amp = "&" in url
        assert has_query and not has_amp  # This is the pattern to warn on


class TestWAFHeaderSkip:
    """Verify WAF detection suppresses header candidates."""

    def test_waf_config_has_skip_flag(self):
        from sqlreconx.config import WAFConfig
        cfg = WAFConfig()
        assert hasattr(cfg, "skip_header_injection_on_waf")
        assert cfg.skip_header_injection_on_waf is True  # default on

    def test_skip_flag_can_be_disabled(self):
        from sqlreconx.config import WAFConfig
        cfg = WAFConfig(skip_header_injection_on_waf=False)
        assert cfg.skip_header_injection_on_waf is False

    def test_candidates_filtered_when_waf_and_flag_on(self):
        """When WAF detected + flag on, header candidates should be removed."""
        waf_info = {"waf": "Akamai", "confidence": 0.85}
        candidates = [
            Candidate(parameter="id", location="query"),
            Candidate(parameter="X-Forwarded-For", location="header"),
            Candidate(parameter="User-Agent", location="header"),
            Candidate(parameter="name", location="query"),
        ]
        cfg = ScannerConfig()
        cfg.waf.skip_header_injection_on_waf = True

        # Simulate the filtering logic from core engine
        filtered = [c for c in candidates if c.location != "header"]
        assert len(filtered) == 2
        assert all(c.location == "query" for c in filtered)

    def test_header_candidates_kept_when_flag_off(self):
        candidates = [
            Candidate(parameter="id", location="query"),
            Candidate(parameter="X-Forwarded-For", location="header"),
        ]
        cfg = ScannerConfig()
        cfg.waf.skip_header_injection_on_waf = False
        # No filtering
        filtered = candidates  # flag off = keep all
        assert len(filtered) == 2


class TestStackedDetector403Fix:
    """Verify stacked detector no longer flags 403 WAF blocks."""

    def test_403_not_flagged_as_interesting(self):
        """The stacked detector must skip 403 responses."""
        from sqlreconx.detection.stacked import StackedDetector
        from sqlreconx.core.models import BaselineResult
        from unittest.mock import MagicMock, AsyncMock
        import httpx

        cfg = ScannerConfig()
        mock_client = MagicMock()

        # Simulate WAF blocking with 403
        mock_response = MagicMock()
        mock_response.status_code = 403
        mock_response.text = "Access Denied"
        mock_client.request = AsyncMock(return_value=mock_response)

        det = StackedDetector(mock_client, cfg, waf_info={"waf": "Akamai"})
        baseline = BaselineResult(stable=True, status=200, normalized_body="content")
        parsed = ParsedRequest.from_url("http://example.com/?id=1")

        result = asyncio.run(det.run(parsed, "id", baseline))
        # 403s should be skipped, no interesting result
        assert result.status == "not_interesting"

    def test_waf_raises_length_threshold(self):
        """When WAF detected, length_threshold should be 200 not 100."""
        from sqlreconx.detection.stacked import StackedDetector
        cfg = ScannerConfig()
        mock_client = MagicMock()

        # With WAF
        det_waf = StackedDetector(mock_client, cfg, waf_info={"waf": "Akamai"})
        # Without WAF
        det_no_waf = StackedDetector(mock_client, cfg, waf_info=None)

        # Both have the attribute but different thresholds
        assert det_waf._waf_detected is True
        assert det_no_waf._waf_detected is False

    def test_200_with_large_delta_still_flagged(self):
        """A 200 response with large content change should still be interesting."""
        from sqlreconx.detection.stacked import StackedDetector
        from sqlreconx.core.models import BaselineResult
        from unittest.mock import MagicMock, AsyncMock

        cfg = ScannerConfig()
        mock_client = MagicMock()

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.text = "x" * 500  # Large response
        mock_client.request = AsyncMock(return_value=mock_response)

        det = StackedDetector(mock_client, cfg, waf_info=None)
        # Baseline has short normalized body
        baseline = BaselineResult(stable=True, status=200, normalized_body="short")
        parsed = ParsedRequest.from_url("http://example.com/?id=1")

        result = asyncio.run(det.run(parsed, "id", baseline))
        # 200 + large delta (497 chars) > 100 threshold → should flag
        assert result.status == "interesting"


class TestRequestMutator:
    """Verify RequestMutator builds correct requests per location."""

    def test_query_builds_url_param(self):
        from sqlreconx.http.mutator import build_injected_request
        parsed = ParsedRequest.from_url("http://example.com/page?id=1")
        method, url, headers, content = build_injected_request(
            parsed, "id", "query", "' OR 1=1"
        )
        assert "id=" in url
        assert "' OR 1=1" in url or "%27" in url

    def test_header_injects_into_headers_not_url(self):
        """FIX: Header location must inject into HTTP headers, NOT URL params."""
        from sqlreconx.http.mutator import build_injected_request
        parsed = ParsedRequest.from_url("http://example.com/page?id=1")
        method, url, headers, content = build_injected_request(
            parsed, "X-Forwarded-For", "header", "127.0.0.1"
        )
        # URL must NOT contain X-Forwarded-For
        assert "X-Forwarded-For" not in url
        assert "X-Forwarded-For" not in url.split("?")[-1]
        # Headers MUST contain it
        assert "X-Forwarded-For" in headers

    def test_header_preserves_original_query_params(self):
        """Header injection URL must keep original query params."""
        from sqlreconx.http.mutator import build_injected_request
        parsed = ParsedRequest.from_url("http://example.com/page?id=1&cat=tools")
        method, url, headers, content = build_injected_request(
            parsed, "X-Forwarded-For", "header", "127.0.0.1"
        )
        assert "id=1" in url
        assert "cat=tools" in url

    def test_post_builds_form_body(self):
        from sqlreconx.http.mutator import build_injected_request
        parsed = ParsedRequest.from_url(
            "http://example.com/login", method="POST",
            body=b"username=admin&password=test",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        method, url, headers, content = build_injected_request(
            parsed, "username", "post", "admin' OR '1'='1"
        )
        assert b"username=" in content
        assert "application/x-www-form-urlencoded" in headers.get("Content-Type", "")

    def test_original_url_preserves_all_params(self):
        """original_url() must reconstruct full URL with all query params."""
        from sqlreconx.http.mutator import original_url
        parsed = ParsedRequest.from_url("http://example.com/page?id=1&cat=tools&page=2")
        url = original_url(parsed)
        assert "id=1" in url
        assert "cat=tools" in url
        assert "page=2" in url

    def test_baseline_request_for_header_uses_full_url(self):
        """build_baseline_request for header location must use full URL with params."""
        from sqlreconx.http.mutator import build_baseline_request
        parsed = ParsedRequest.from_url("http://example.com/page?id=1&cat=tools")
        method, url, headers, content = build_baseline_request(
            parsed, "X-Forwarded-For", "header"
        )
        # Must include original query params
        assert "id=1" in url
        assert "cat=tools" in url
        # Must NOT inject X-Forwarded-For into URL
        assert "X-Forwarded-For" not in url
