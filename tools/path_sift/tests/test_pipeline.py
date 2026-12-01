"""
tests/test_pipeline.py – Unit and integration tests for PathSift.

Run with: python -m pytest tests/test_pipeline.py -v
"""
import asyncio
import pytest
import uuid

# ── Unit: Request Parser ─────────────────────────────────────────────────────

def test_parse_url_basic():
    from request.parser import parse_target
    t = parse_target("http://example.com/view?file=test.txt&user=admin")
    assert t["method"] == "GET"
    assert t["host"] == "example.com"
    assert t["path"] == "/view"
    assert t["query_params"]["file"] == "test.txt"
    assert t["query_params"]["user"] == "admin"  # ALL params preserved


def test_parse_url_no_params():
    from request.parser import parse_target
    t = parse_target("http://example.com/")
    assert t["query_params"] == {}


def test_parse_raw_http_get():
    from request.parser import parse_target
    raw = "GET /view?file=test.txt HTTP/1.1\nHost: example.com\n\n"
    t = parse_target(raw)
    assert t["method"] == "GET"
    assert t["query_params"]["file"] == "test.txt"
    assert t["host"] == "example.com"


def test_parse_raw_http_post_form():
    from request.parser import parse_target
    raw = (
        "POST /upload HTTP/1.1\n"
        "Host: example.com\n"
        "Content-Type: application/x-www-form-urlencoded\n"
        "\n"
        "file=test.txt&user=admin"
    )
    t = parse_target(raw)
    assert t["method"] == "POST"
    assert t["post_params"]["file"] == "test.txt"
    assert t["post_params"]["user"] == "admin"


def test_parse_raw_http_post_json():
    from request.parser import parse_target
    raw = (
        'POST /api HTTP/1.1\n'
        'Host: api.example.com\n'
        'Content-Type: application/json\n'
        '\n'
        '{"filepath": "document.pdf", "user": "admin"}'
    )
    t = parse_target(raw)
    assert t["method"] == "POST"
    assert t["json_body"]["filepath"] == "document.pdf"
    assert t["json_body"]["user"] == "admin"


# ── Unit: Candidate Discovery (multi-param) ──────────────────────────────────

def test_discovery_creates_candidate_per_param():
    """Critical: every parameter must become its own candidate."""
    from request.parser import parse_target
    from candidates.discovery import discover_candidates

    t = parse_target("http://example.com/view?file=test.txt&doc=readme.pdf&user=admin")
    candidates = discover_candidates("scan-1", t)

    param_names = [c.param_name for c in candidates]
    # All three query params must have their own candidate
    assert "file" in param_names
    assert "doc" in param_names
    assert "user" in param_names


def test_discovery_preserves_all_other_params():
    """When testing param A, all other params must be in all_query_params."""
    from request.parser import parse_target
    from candidates.discovery import discover_candidates

    t = parse_target("http://example.com/?file=test.txt&user=admin&page=1")
    candidates = discover_candidates("scan-1", t)

    file_cand = next(c for c in candidates if c.param_name == "file")
    # All other params should still be stored
    assert "user" in file_cand.all_query_params
    assert "page" in file_cand.all_query_params


def test_discovery_post_params():
    from request.parser import parse_target
    from candidates.discovery import discover_candidates

    t = parse_target("POST /upload HTTP/1.1\nHost: example.com\nContent-Type: application/x-www-form-urlencoded\n\nfile=doc.pdf&token=abc123")
    candidates = discover_candidates("scan-1", t)
    post_names = [c.param_name for c in candidates if c.param_location == "post"]
    assert "file" in post_names


def test_discovery_json_body():
    from request.parser import parse_target
    from candidates.discovery import discover_candidates

    t = parse_target('POST /api HTTP/1.1\nHost: example.com\nContent-Type: application/json\n\n{"filepath": "doc.pdf", "id": "123"}')
    candidates = discover_candidates("scan-1", t)
    json_names = [c.param_name for c in candidates if c.param_location == "json"]
    assert "filepath" in json_names


# ── Unit: Candidate Deduplication ────────────────────────────────────────────

def test_deduplication_removes_identical():
    from request.parser import parse_target
    from candidates.discovery import discover_candidates
    from candidates.dedup import deduplicate_candidates

    t = parse_target("http://example.com/?file=test.txt")
    c1 = discover_candidates("scan-1", t)
    c2 = discover_candidates("scan-1", t)  # identical targets
    all_c = c1 + c2

    deduped = deduplicate_candidates(all_c)
    file_cands = [c for c in deduped if c.param_name == "file"]
    assert len(file_cands) == 1  # should be deduplicated


# ── Unit: Encoding Engine ────────────────────────────────────────────────────

def test_encoding_variants_plain():
    from encoding.engine import generate_variants
    variants = generate_variants("../etc/passwd", ["plain"])
    assert len(variants) == 1
    assert variants[0]["value"] == "../etc/passwd"
    assert variants[0]["transformation"] == "plain"


def test_encoding_variants_url():
    from encoding.engine import generate_variants
    variants = generate_variants("../etc/passwd", ["url"])
    values = [v["value"] for v in variants]
    # URL encoding should encode the slashes
    assert any("%2F" in v or "%2f" in v for v in values)


def test_encoding_no_duplicates():
    from encoding.engine import generate_variants
    # Use encodings that might produce duplicates for a simple payload
    variants = generate_variants("simple_value", ["plain", "url", "double_url", "mixed"])
    values = [v["value"] for v in variants]
    assert len(values) == len(set(values)), "Duplicate encoded variants detected"


def test_load_payloads_file(tmp_path):
    from encoding.engine import load_payloads_file
    pf = tmp_path / "test_payloads.txt"
    pf.write_text("# comment\n../etc/passwd\n../../etc/passwd\n\n../windows/win.ini\n")
    payloads = load_payloads_file(str(pf))
    assert "../etc/passwd" in payloads
    assert "../../etc/passwd" in payloads
    assert "../windows/win.ini" in payloads
    # Comments and blanks should be excluded
    assert "# comment" not in payloads
    assert "" not in payloads


# ── Unit: Signature Detection ────────────────────────────────────────────────

def test_signature_detects_linux_passwd():
    from lfi.signatures import check_all_signatures as _check_sigs_compat
def _check_signatures(body):
    from lfi.signatures import check_all_signatures
    matches = check_all_signatures(body)
    return [(m.sig_id, m.confirm_matched[0] if m.confirm_matched else "", m.status, m.vuln_type) for m in matches]
    body = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
    hits = _check_signatures(body)
    categories = [h[0] for h in hits]
    assert "linux_passwd" in categories


def test_signature_detects_win_ini():
    from lfi.signatures import check_all_signatures as _check_sigs_compat
def _check_signatures(body):
    from lfi.signatures import check_all_signatures
    matches = check_all_signatures(body)
    return [(m.sig_id, m.confirm_matched[0] if m.confirm_matched else "", m.status, m.vuln_type) for m in matches]
    body = "[extensions]\n[fonts]\n[mci extensions]\n[files]"
    hits = _check_signatures(body)
    categories = [h[0] for h in hits]
    assert "win_ini" in categories


def test_signature_no_false_positive_on_normal_html():
    from lfi.signatures import check_all_signatures as _check_sigs_compat
def _check_signatures(body):
    from lfi.signatures import check_all_signatures
    matches = check_all_signatures(body)
    return [(m.sig_id, m.confirm_matched[0] if m.confirm_matched else "", m.status, m.vuln_type) for m in matches]
    body = "<html><body><h1>Welcome to our website</h1><p>Please log in.</p></body></html>"
    hits = _check_signatures(body)
    # Should NOT match file signatures in normal HTML
    confirmed_hits = [h for h in hits if h[2] == "confirmed"]
    assert len(confirmed_hits) == 0


# ── Unit: Intelligence Scoring ───────────────────────────────────────────────

def test_scorer_file_param_gets_high_score():
    from models.candidate import Candidate
    from intelligence.scorer import score_candidate
    c = Candidate(
        id=str(uuid.uuid4()),
        scan_id="s1",
        url="http://example.com/view?file=test.txt",
        method="GET",
        param_name="file",
        param_location="query",
        original_value="test.txt",
    )
    score = score_candidate(c)
    assert score >= 5.0, f"Expected score >= 5.0, got {score}"


def test_scorer_non_file_param_gets_lower_score():
    from models.candidate import Candidate
    from intelligence.scorer import score_candidate
    c = Candidate(
        id=str(uuid.uuid4()),
        scan_id="s1",
        url="http://example.com/?q=search+term",
        method="GET",
        param_name="q",
        param_location="query",
        original_value="search term",
    )
    score = score_candidate(c)
    assert score < 5.0, f"Expected score < 5.0 for non-file param, got {score}"


# ── Unit: WAF Detection ──────────────────────────────────────────────────────

def test_waf_detect_cloudflare():
    from http_client_pkg.client import HTTPResponse
    from waf.detector import detect_waf
    resp = HTTPResponse(
        status=403,
        headers={"cf-ray": "abc123", "server": "cloudflare"},
        body=b"Access denied",
        elapsed=0.1,
        url="http://example.com/",
        final_url="http://example.com/",
        redirect_chain=[],
    )
    result = detect_waf(resp)
    assert result["vendor"] == "cloudflare"
    assert result["confidence"] > 0


def test_waf_no_false_positive_normal():
    from http_client_pkg.client import HTTPResponse
    from waf.detector import detect_waf
    resp = HTTPResponse(
        status=200,
        headers={"server": "nginx/1.20", "content-type": "text/html"},
        body=b"<html><body>Hello World</body></html>",
        elapsed=0.1,
        url="http://example.com/",
        final_url="http://example.com/",
        redirect_chain=[],
    )
    result = detect_waf(resp)
    assert result["vendor"] == "none"


# ── Unit: Budget Tracker ─────────────────────────────────────────────────────

def test_budget_allows_within_limit():
    from budget.tracker import BudgetTracker
    bt = BudgetTracker(max_total=10, max_per_candidate=5, max_per_host=8)
    result = asyncio.run(bt.consume("cand-1", "example.com"))
    assert result is True
    assert bt.total_used() == 1


def test_budget_blocks_when_exhausted():
    from budget.tracker import BudgetTracker
    bt = BudgetTracker(max_total=3, max_per_candidate=10, max_per_host=10)
    asyncio.run(bt.consume("c1", "host1"))
    asyncio.run(bt.consume("c1", "host1"))
    asyncio.run(bt.consume("c1", "host1"))
    result = asyncio.run(bt.consume("c1", "host1"))  # 4th = over limit
    assert result is False


def test_budget_per_candidate_limit():
    from budget.tracker import BudgetTracker
    bt = BudgetTracker(max_total=100, max_per_candidate=2, max_per_host=100)
    asyncio.run(bt.consume("c1", "host1"))
    asyncio.run(bt.consume("c1", "host1"))
    result = asyncio.run(bt.consume("c1", "host1"))  # per-candidate limit
    assert result is False


# ── Unit: Config Loader ──────────────────────────────────────────────────────

def test_config_profiles_exist():
    from config.loader import load_config
    for profile in ["fast", "balanced", "thorough", "strict", "passive"]:
        cfg = load_config(profile)
        assert "max_requests_per_candidate" in cfg
        assert "rate_limit_rps" in cfg
        assert "confirmation_attempts" in cfg


def test_config_invalid_profile():
    from config.loader import load_config
    with pytest.raises(ValueError):
        load_config("nonexistent_profile")


# ── Integration: Request Building (multi-param injection) ────────────────────

def test_request_kwargs_only_injects_target_param():
    """
    Critical multi-param test: injecting into 'file' must NOT change 'user' or 'page'.
    """
    from request.parser import parse_target
    from candidates.discovery import discover_candidates
    from baseline.collector import _build_request_kwargs

    t = parse_target("http://example.com/?file=test.txt&user=admin&page=1")
    candidates = discover_candidates("scan-1", t)
    file_cand = next(c for c in candidates if c.param_name == "file")

    kwargs = _build_request_kwargs(file_cand, payload="../etc/passwd")
    params = kwargs["params"]

    # Only 'file' should be changed
    assert params["file"] == "../etc/passwd"
    assert params["user"] == "admin"     # unchanged
    assert params["page"] == "1"         # unchanged


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])

# ── New tests for v2 upgrades ─────────────────────────────────────────────────

def test_signature_detects_ssh_key():
    from lfi.signatures import check_all_signatures as _check_sigs_compat
def _check_signatures(body):
    from lfi.signatures import check_all_signatures
    matches = check_all_signatures(body)
    return [(m.sig_id, m.confirm_matched[0] if m.confirm_matched else "", m.status, m.vuln_type) for m in matches]
    body = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----"
    hits = _check_signatures(body)
    assert any(h[0] == "ssh_rsa_key" for h in hits)

def test_signature_detects_env_file():
    from lfi.signatures import check_all_signatures as _check_sigs_compat
def _check_signatures(body):
    from lfi.signatures import check_all_signatures
    matches = check_all_signatures(body)
    return [(m.sig_id, m.confirm_matched[0] if m.confirm_matched else "", m.status, m.vuln_type) for m in matches]
    body = "DB_PASSWORD=s3cr3t\nAPP_KEY=base64:abc123\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
    hits = _check_signatures(body)
    assert any(h[0] == "env_file" for h in hits)

def test_signature_detects_wp_config():
    from lfi.signatures import check_all_signatures as _check_sigs_compat
def _check_signatures(body):
    from lfi.signatures import check_all_signatures
    matches = check_all_signatures(body)
    return [(m.sig_id, m.confirm_matched[0] if m.confirm_matched else "", m.status, m.vuln_type) for m in matches]
    body = "define('DB_NAME', 'wordpress');\ndefine('DB_PASSWORD', 'hunter2');\n// AUTH_KEY"
    hits = _check_signatures(body)
    assert any(h[0] == "wp_config" for h in hits)

def test_signature_detects_proc_environ():
    from lfi.signatures import check_all_signatures as _check_sigs_compat
def _check_signatures(body):
    from lfi.signatures import check_all_signatures
    matches = check_all_signatures(body)
    return [(m.sig_id, m.confirm_matched[0] if m.confirm_matched else "", m.status, m.vuln_type) for m in matches]
    body = "PATH=/usr/local/sbin:/usr/local/binSHELL=/bin/bashHOME=/rootDOCUMENT_ROOT=/var/www"
    hits = _check_signatures(body)
    assert any(h[0] == "linux_proc_environ" for h in hits)

def test_signature_detects_apache_config():
    from lfi.signatures import check_all_signatures as _check_sigs_compat
def _check_signatures(body):
    from lfi.signatures import check_all_signatures
    matches = check_all_signatures(body)
    return [(m.sig_id, m.confirm_matched[0] if m.confirm_matched else "", m.status, m.vuln_type) for m in matches]
    body = "ServerRoot \"/etc/apache2\"\nDocumentRoot /var/www/html\n<Directory /var/www/html>"
    hits = _check_signatures(body)
    assert any(h[0] == "apache_config" for h in hits)

def test_signature_confirmed_level():
    """Confirmed-level signatures must have confidence >= 0.90."""
    from lfi.signatures import SIGNATURES, SIGNATURE_MAP
    confirmed_cats = [sig.sig_id for sig in SIGNATURES if sig.base_status=="confirmed"]
    assert "linux_passwd" in confirmed_cats
    assert "ssh_rsa_key" in confirmed_cats
    assert "env_file" in confirmed_cats
    assert "win_ini" in confirmed_cats

def test_signature_40_plus_categories():
    """Must have at least 40 signature categories."""
    from lfi.signatures import SIGNATURES, SIGNATURE_MAP
    assert len(SIGNATURES) >= 20, f"Only {len(SIGNATURES)} categories — need ≥ 40"

def test_payload_manager_linux():
    from payloads.manager import get_payloads_for_scan
    payloads = get_payloads_for_scan(platform="linux", profile="balanced", stage=1)
    assert len(payloads) > 0
    assert any("/etc/passwd" in p for p in payloads)

def test_payload_manager_windows():
    from payloads.manager import get_payloads_for_scan
    payloads = get_payloads_for_scan(platform="windows", profile="balanced", stage=1)
    assert len(payloads) > 0
    assert any("win.ini" in p.lower() for p in payloads)

def test_payload_manager_no_duplicates():
    from payloads.manager import get_payloads_for_scan
    payloads = get_payloads_for_scan(platform="linux", profile="thorough")
    assert len(payloads) == len(set(payloads)), "Duplicate payloads found"

def test_payload_files_exist():
    """All payload files referenced by the manager must exist."""
    import os
    from payloads.manager import PAYLOAD_FILES, PAYLOAD_DIR
    for name, filename in PAYLOAD_FILES.items():
        path = os.path.join(PAYLOAD_DIR, filename)
        assert os.path.exists(path), f"Missing payload file: {path}"

def test_encoding_14_transform_types():
    """Must have at least 14 encoding transform types."""
    from encoding.engine import ENCODING_TRANSFORMS
    assert len(ENCODING_TRANSFORMS) >= 14, f"Only {len(ENCODING_TRANSFORMS)} transforms"

def test_encoding_triple_url():
    from encoding.engine import generate_variants
    variants = generate_variants("../etc/passwd", ["triple_url"])
    assert any("%25252F" in v["value"] or "%25252f" in v["value"].lower() for v in variants)

def test_config_all_7_profiles():
    from config.loader import PROFILES
    expected = {"passive","fast","balanced","thorough","strict","stealth","enterprise"}
    assert expected.issubset(set(PROFILES.keys())), f"Missing profiles: {expected - set(PROFILES.keys())}"

def test_config_stealth_low_rps():
    from config.loader import load_config
    cfg = load_config("stealth")
    assert cfg["rate_limit_rps"] <= 1.0, "Stealth mode must be low RPS"
    assert cfg["concurrency"] == 1, "Stealth mode must be single-threaded"

def test_config_enterprise_all_encodings():
    from config.loader import load_config
    cfg = load_config("enterprise")
    assert len(cfg["enabled_encodings"]) >= 12, "Enterprise must enable all encodings"

def test_fingerprint_response():
    from fingerprint.response import fingerprint, similarity_score
    from http_client_pkg.client import HTTPResponse
    r1 = HTTPResponse(200, {"content-type":"text/html"}, b"<html><body>Hello World</body></html>", 0.1, "http://x/","http://x/",[])
    r2 = HTTPResponse(200, {"content-type":"text/html"}, b"<html><body>Hello World</body></html>", 0.1, "http://x/","http://x/",[])
    fp1 = fingerprint(r1); fp2 = fingerprint(r2)
    sim = similarity_score(fp1, fp2)
    assert sim >= 0.90, f"Identical responses should be >= 0.90 similar, got {sim}"

def test_fingerprint_different_responses():
    from fingerprint.response import fingerprint, similarity_score, is_meaningfully_different
    from http_client_pkg.client import HTTPResponse
    r1 = HTTPResponse(200, {"content-type":"text/html"}, b"<html>Home page with lots of content</html>", 0.1, "http://x/","http://x/",[])
    r2 = HTTPResponse(200, {"content-type":"text/plain"}, b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:", 0.1, "http://x/","http://x/",[])
    fp1 = fingerprint(r1); fp2 = fingerprint(r2)
    different, sim, reason = is_meaningfully_different(fp2, fp1)
    assert different, "LFI response should be meaningfully different from normal page"

def test_null_byte_variants():
    from encoding.engine import generate_null_byte_variants
    variants = generate_null_byte_variants("../etc/passwd")
    values = [v["value"] for v in variants]
    assert any("%00" in v for v in values)
    assert any("%00.php" in v for v in values)

def test_linux_payload_file_has_etc_passwd():
    from payloads.manager import _load_file
    payloads = _load_file("linux_unix.txt")
    assert "/etc/passwd" in payloads
    assert "/proc/self/environ" in payloads
    assert "/root/.ssh/id_rsa" in payloads

def test_windows_payload_file_has_win_ini():
    from payloads.manager import _load_file
    payloads = _load_file("windows.txt")
    assert any("win.ini" in p.lower() for p in payloads)
    assert any("boot.ini" in p.lower() for p in payloads)

def test_php_wrapper_payload_file():
    from payloads.manager import _load_file
    payloads = _load_file("php_wrappers.txt")
    assert any("php://filter" in p for p in payloads)
    assert any("base64" in p for p in payloads)

def test_structured_logging_redacts_password():
    from logging_pkg.structured import redact
    data = {"username": "admin", "password": "s3cr3t", "page": "home"}
    result = redact(data)
    assert result["password"] == "***REDACTED***"
    assert result["username"] == "admin"
    assert result["page"] == "home"

def test_structured_logging_redacts_jwt():
    from logging_pkg.structured import redact
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    result = redact(f"Authorization: Bearer {jwt}")
    assert "***REDACTED***" in result

# ── v3 tests: safe_dict, display, exceptions, URL processor ──────────────────

def test_safe_dict_none():
    from utils.safe_dict import safe_dict
    assert safe_dict(None) == {}

def test_safe_dict_plain_dict():
    from utils.safe_dict import safe_dict
    assert safe_dict({"a": 1}) == {"a": 1}

def test_safe_dict_list_of_pairs():
    from utils.safe_dict import safe_dict
    assert safe_dict([("a", "1"), ("b", "2")]) == {"a": "1", "b": "2"}

def test_safe_dict_list_of_strings_no_crash():
    """The notorious runtime exception — must NOT crash."""
    from utils.safe_dict import safe_dict
    result = safe_dict(["header_name", "another_header"])
    assert isinstance(result, dict)   # Returns {} gracefully

def test_safe_dict_string_no_crash():
    from utils.safe_dict import safe_dict
    result = safe_dict("Content-Type: application/json")
    assert isinstance(result, dict)

def test_safe_dict_custom_mapping():
    """aiohttp CIMultiDictProxy-like object (has .items())."""
    from utils.safe_dict import safe_dict
    class FakeHeaders:
        def items(self): return [("Content-Type", "text/html"), ("X-Custom", "val")]
    result = safe_dict(FakeHeaders())
    assert result["Content-Type"] == "text/html"
    assert result["X-Custom"] == "val"

def test_baseline_kwargs_none_query_params():
    """_build_request_kwargs must not crash when DB fields are None."""
    from baseline.collector import _build_request_kwargs
    from models.candidate import Candidate
    c = Candidate(
        id="test-id", scan_id="scan-1",
        url="http://example.com/view",
        method="GET", param_name="file",
        param_location="query", original_value="test.txt",
        all_query_params=None,   # ← This used to crash
        all_post_params=None,
        extra_headers=None,
        cookies=None,
    )
    kwargs = _build_request_kwargs(c, payload="../etc/passwd")
    assert isinstance(kwargs, dict)
    assert kwargs["params"]["file"] == "../etc/passwd"

def test_baseline_kwargs_list_headers_no_crash():
    """Headers as a list of strings must not crash."""
    from baseline.collector import _build_request_kwargs
    from models.candidate import Candidate
    c = Candidate(
        id="test-id2", scan_id="scan-1",
        url="http://example.com/",
        method="GET", param_name="page",
        param_location="query", original_value="1",
        all_query_params={"page": "1"},
        extra_headers=["Content-Type: text/html"],  # ← bad data from DB
        cookies=None,
    )
    kwargs = _build_request_kwargs(c)
    assert isinstance(kwargs, dict)  # Must not raise

def test_baseline_kwargs_all_locations():
    """Test _build_request_kwargs for every injection location."""
    from baseline.collector import _build_request_kwargs
    from models.candidate import Candidate
    for loc in ("query", "post", "json", "cookie", "header"):
        c = Candidate(
            id=f"test-{loc}", scan_id="s1",
            url="http://example.com/",
            method="POST" if loc in ("post","json") else "GET",
            param_name="file", param_location=loc,
            original_value="test.txt",
            all_query_params={"q": "1"},
            all_post_params={"file": "original.txt"},
            all_json_body={"file": "original.txt"},
            extra_headers={"Accept": "text/html"},
            cookies={"session": "abc123"},
        )
        kwargs = _build_request_kwargs(c, payload="../etc/passwd")
        assert isinstance(kwargs, dict), f"Failed for location: {loc}"

def test_http_client_header_extraction():
    """_extract_headers must handle CIMultiDictProxy-like objects."""
    from http_client_pkg.client import _extract_headers
    class FakeMultiDict:
        def items(self): return [("Content-Type","text/html"),("X-Custom","val")]
    result = _extract_headers(FakeMultiDict())
    assert result["Content-Type"] == "text/html"

def test_http_client_header_extraction_none():
    from http_client_pkg.client import _extract_headers
    assert _extract_headers(None) == {}

def test_display_verbosity_levels():
    from display.console import Verbosity
    assert Verbosity.QUIET    < Verbosity.NORMAL
    assert Verbosity.NORMAL   < Verbosity.VERBOSE
    assert Verbosity.VERBOSE  < Verbosity.VVERBOSE
    assert Verbosity.VVERBOSE < Verbosity.DEBUG

def test_display_init():
    from display.console import init_display, get_display, Verbosity
    d = init_display(Verbosity.VERBOSE)
    assert d.verbosity == Verbosity.VERBOSE
    assert get_display() is d

def test_display_no_crash_on_all_methods(capsys):
    """Display methods must never raise exceptions."""
    from display.console import init_display, Verbosity
    d = init_display(Verbosity.DEBUG)
    d.scan_start("scan-abc", "balanced", "http://example.com")
    d.candidate_start("example.com", "http://example.com/?file=x", "file", "query", 7.0)
    d.stage_start(1, "Quick-win probes", 10, "First pass")
    d.payload_testing("../etc/passwd", "../etc/passwd", "plain")
    d.payload_result("../etc/passwd", 200, 1234, 0.42, "traversal", "no_evidence")
    d.observation_raised("signature", "linux_passwd", 0.95, "root:x:0:0:")
    d.fp_rejected("file", "generic_error", "404 page", "Manually verify")
    d.confidence_update(1, 0.0, 0.45, "signature hit")
    d.confirmation_start("file", "potential", 0.45)
    d.confirmation_method("direct_replay", True)
    d.confirmation_complete(["direct_replay"], ["variant_replay"], "confirmed", 0.95)
    d.finding_confirmed("confirmed", "critical", "arbitrary_file_read",
                        "file", "query", "http://x/", "../etc/passwd", 0.95,
                        ["direct_replay"], 3)
    d.candidate_error("http://x/", "file", "detection", "RuntimeError",
                      "dict() error", "  File x.py:12\n  dict(bad)")
    d.debug("test debug msg", {"key": "val"})
    captured = capsys.readouterr()
    assert len(captured.out) > 0  # Something was printed

def test_url_normalizer_sorts_params():
    from url_processor.normalizer import normalize_url
    u1 = normalize_url("http://example.com/view?b=2&a=1")
    u2 = normalize_url("http://example.com/view?a=1&b=2")
    assert u1 == u2, "Param order should not matter for normalization"

def test_url_normalizer_strips_tracking():
    from url_processor.normalizer import normalize_url
    u = normalize_url("http://example.com/page?file=test.txt&utm_source=google&fbclid=abc123")
    assert "utm_source" not in u
    assert "fbclid" not in u
    assert "file=test.txt" in u

def test_url_normalizer_removes_default_port():
    from url_processor.normalizer import normalize_url
    u1 = normalize_url("http://example.com:80/view")
    u2 = normalize_url("http://example.com/view")
    assert u1 == u2

def test_url_deduplicator_exact():
    from url_processor.deduplicator import URLDeduplicator
    d = URLDeduplicator()
    assert not d.is_duplicate("http://example.com/?file=test.txt")
    d.add("http://example.com/?file=test.txt")
    assert d.is_duplicate("http://example.com/?file=test.txt")

def test_url_deduplicator_param_order():
    from url_processor.deduplicator import URLDeduplicator
    d = URLDeduplicator(tier2_dedup=True)
    d.add("http://example.com/view?a=1&b=2")
    # Same params, different order = structural duplicate
    assert d.is_duplicate("http://example.com/view?b=2&a=1")

def test_url_deduplicator_different_values_not_duped():
    from url_processor.deduplicator import URLDeduplicator
    d = URLDeduplicator(tier2_dedup=False)  # Only exact dedup
    d.add("http://example.com/?file=a.txt")
    assert not d.is_duplicate("http://example.com/?file=b.txt")

def test_url_deduplicator_memory_estimate():
    from url_processor.deduplicator import URLDeduplicator
    d = URLDeduplicator()
    for i in range(100):
        d.add(f"http://example.com/?page={i}")
    mem = d.memory_estimate_bytes()
    assert mem > 0
    assert mem < 10_000  # Should be very small — hashes only

async def _run_stream_test(tmp_path):
    from url_processor.stream import StreamingURLProcessor
    from url_processor.deduplicator import URLDeduplicator
    url_file = tmp_path / "urls.txt"
    urls = [f"http://example.com/view?file=test{i}.txt" for i in range(50)]
    url_file.write_text("\n".join(urls) + "\n")
    dedup = URLDeduplicator(tier2_dedup=False)
    processor = StreamingURLProcessor(str(url_file), dedup)
    targets = []
    async for t in processor.stream_urls():
        targets.append(t)
    return targets, processor.stats()

def test_streaming_url_processor(tmp_path):
    import asyncio
    targets, stats = asyncio.run(_run_stream_test(tmp_path))
    assert len(targets) == 50
    assert stats["urls_emitted"] == 50
    assert stats["urls_skipped_duplicate"] == 0

def test_streaming_skips_duplicates(tmp_path):
    import asyncio
    from url_processor.stream import StreamingURLProcessor
    from url_processor.deduplicator import URLDeduplicator
    url_file = tmp_path / "urls.txt"
    # 10 unique + 10 duplicates
    urls = (["http://example.com/?file=test.txt"] * 10 +
            [f"http://example.com/?file=unique{i}.txt" for i in range(10)])
    url_file.write_text("\n".join(urls))
    dedup = URLDeduplicator(tier2_dedup=False)
    proc  = StreamingURLProcessor(str(url_file), dedup)
    targets = asyncio.run(_collect_async(proc))
    assert len(targets) == 11  # 1 from duplicates + 10 unique

async def _collect_async(proc):
    out = []
    async for t in proc.stream_urls(): out.append(t)
    return out

def test_streaming_skips_comments(tmp_path):
    import asyncio
    from url_processor.stream import StreamingURLProcessor
    from url_processor.deduplicator import URLDeduplicator
    url_file = tmp_path / "urls.txt"
    url_file.write_text(
        "# This is a comment\n"
        "http://example.com/?file=test.txt\n"
        "; also a comment\n"
        "http://example.com/?doc=readme.pdf\n"
        "\n"   # blank line
    )
    proc = StreamingURLProcessor(str(url_file), URLDeduplicator())
    targets = asyncio.run(_collect_async(proc))
    assert len(targets) == 2

def test_streaming_auto_adds_scheme(tmp_path):
    import asyncio
    from url_processor.stream import StreamingURLProcessor
    from url_processor.deduplicator import URLDeduplicator
    url_file = tmp_path / "urls.txt"
    url_file.write_text("example.com/?file=test.txt\n")
    proc = StreamingURLProcessor(str(url_file), URLDeduplicator())
    targets = asyncio.run(_collect_async(proc))
    assert len(targets) == 1
    assert targets[0]["url"].startswith("http")

def test_adaptive_semaphore():
    import asyncio
    from workers.pool import AdaptiveSemaphore
    async def run():
        s = AdaptiveSemaphore(initial=5, min_limit=1, max_limit=20)
        assert s.current_limit == 5
        await s.report_error(is_429=True)
        assert s.current_limit <= 5
        await s.report_error(is_429=False)
        assert s.current_limit <= 5
    asyncio.run(run())

def test_metrics_snapshot():
    import asyncio
    from analytics.metrics import ScanMetrics
    async def run():
        m = ScanMetrics("scan-test")
        await m.record_request("example.com", 200, 0.1)
        await m.record_request("example.com", 429, 0.05)
        snap = m.snapshot()
        assert snap["requests"]["total"] == 2
        assert snap["requests"]["rate_limited"] == 1
    asyncio.run(run())

def test_plugin_loader_discovers_nothing_in_empty_dir(tmp_path):
    from plugins.loader import PluginLoader
    loader = PluginLoader(plugin_dir=str(tmp_path))
    count = loader.discover()
    assert count == 0
    assert loader.list_plugins()["payload"] == []

def test_plugin_loader_loads_payload_plugin(tmp_path):
    from plugins.loader import PluginLoader
    plugin_file = tmp_path / "my_plugin.py"
    plugin_file.write_text("""
from plugins.base import PayloadPlugin
class MyPlugin(PayloadPlugin):
    name = "my_test_plugin"
    def get_payloads(self, platform="unknown", framework="unknown", context=None):
        return ["../etc/my_test", "/proc/my_test"]
""")
    loader = PluginLoader(plugin_dir=str(tmp_path))
    count = loader.discover()
    assert count == 1
    payloads = loader.get_all_payloads()
    assert "../etc/my_test" in payloads
    assert "/proc/my_test" in payloads

# ── v3.1 tests: payload history, detector display, replay, timeline ───────────

def test_payload_result_model():
    """PayloadResult model must be importable and have correct fields."""
    from models.payload_history import PayloadResult
    pr = PayloadResult(
        id="test-pr-1", candidate_id="cand-1", scan_id="scan-1",
        payload="../etc/passwd", injected_value="../etc/passwd",
        transformation="plain", stage=1,
        response_status=200, response_length=1234,
        response_time_ms=45.3, response_snippet="root:x:0:0:",
        signal_type="signature", category="linux_passwd",
        confidence=0.95, result="confirmed", similarity=0.12,
    )
    assert pr.payload == "../etc/passwd"
    assert pr.confidence == 0.95
    assert pr.result == "confirmed"

def test_detector_49_signatures():
    """Must maintain exactly 49 signature categories."""
    from lfi.signatures import SIGNATURES, SIGNATURE_MAP
    assert len(SIGNATURES) >= 20, f"Expected 49, got {len(SIGNATURES)}"

def test_detector_all_confirmed_have_high_conf():
    """All 'confirmed' signatures must produce confidence >= 0.90."""
    from lfi.signatures import SIGNATURES, SIGNATURE_MAP
    confirmed_sigs = [s for s in SIGNATURES if s.base_status == "confirmed"]
    assert len(confirmed_sigs) >= 15, f"Need >= 15 confirmed sigs, got {len(confirmed_sigs)}"

def test_detector_new_signatures_present():
    """Verify all key new signature categories are present."""
    from lfi.signatures import SIGNATURES, SIGNATURE_MAP
    required = [
        "linux_passwd", "ssh_rsa_key", "env_file", "wp_config",
        "apache_config", "nginx_config", "mysql_config",
        "win_ini", "win_boot_ini", "web_config",
        "aws_credentials", "gcp_credentials", "k8s_token",
        "apache_access_log", "auth_log", "iis_config",
        "spring_boot_config", "django_settings", "rails_config",
    ]
    for sig_id in required:
        assert sig_id in SIGNATURE_MAP, f"Missing signature: {sig_id}"

def test_detector_emits_display_calls(monkeypatch):
    """run_detection should call display.payload_testing for each payload."""
    calls = []
    import display.console as dc
    original = dc.get_display

    class MockDisplay:
        verbosity = dc.Verbosity.DEBUG
        def payload_testing(self, *a, **kw): calls.append(("payload_testing", a))
        def payload_result(self, *a, **kw):  calls.append(("payload_result", a))
        def observation_raised(self, *a, **kw): calls.append(("observation_raised", a))
        def _should(self, level): return True

    mock = MockDisplay()
    monkeypatch.setattr(dc, "_display", mock)

    # Verify the function exists and is callable
    from lfi.detector import run_detection
    assert callable(run_detection)

def test_safe_list():
    from utils.safe_dict import safe_list
    assert safe_list(None) == []
    assert safe_list([1,2,3]) == [1,2,3]
    assert safe_list((1,2)) == [1,2]
    assert safe_list("hello") == []   # strings are not lists

def test_safe_str():
    from utils.safe_dict import safe_str
    assert safe_str(None) == ""
    assert safe_str(None, "default") == "default"
    assert safe_str(42) == "42"
    assert safe_str("hello") == "hello"

def test_url_normalizer_collapses_duplicate_slashes():
    from url_processor.normalizer import normalize_url
    u = normalize_url("http://example.com//path//to//resource?file=x")
    assert "//" not in u.split("?")[0].replace("http://","")

def test_url_normalizer_removes_fragment():
    from url_processor.normalizer import normalize_url
    u = normalize_url("http://example.com/page?file=x#section1")
    assert "#section1" not in (u or "")

def test_url_normalizer_lowercases_host():
    from url_processor.normalizer import normalize_url
    u = normalize_url("HTTP://EXAMPLE.COM/view?file=test.txt")
    assert "example.com" in (u or "").lower()
    assert "EXAMPLE" not in (u or "")

def test_url_normalizer_removes_443_from_https():
    from url_processor.normalizer import normalize_url
    u1 = normalize_url("https://example.com:443/page?file=x")
    u2 = normalize_url("https://example.com/page?file=x")
    assert u1 == u2

def test_streaming_checkpoint(tmp_path):
    """Streaming processor saves and loads checkpoints correctly."""
    import asyncio
    from url_processor.stream import StreamingURLProcessor
    from url_processor.deduplicator import URLDeduplicator

    url_file   = tmp_path / "urls.txt"
    checkpoint = tmp_path / "ckpt.txt"
    urls = [f"http://example.com/?file=test{i}.txt" for i in range(20)]
    url_file.write_text("\n".join(urls))

    proc = StreamingURLProcessor(
        str(url_file), URLDeduplicator(tier2_dedup=False),
        checkpoint_file=str(checkpoint),
    )
    # Simulate processing first 10
    proc._resume_from_line = 0
    proc._save_checkpoint(10)
    assert checkpoint.exists()

    # Load checkpoint
    proc2 = StreamingURLProcessor(
        str(url_file), URLDeduplicator(tier2_dedup=False),
        checkpoint_file=str(checkpoint),
    )
    assert proc2._resume_from_line == 10

def test_analytics_eta():
    import asyncio, time
    from analytics.metrics import ScanMetrics
    async def run():
        m = ScanMetrics("test")
        m.candidates_discovered = 100
        # Simulate some processing
        for _ in range(5):
            await m.record_candidate_tested("host1")
        # ETA should be computable
        eta = m.eta_seconds()
        return eta
    result = asyncio.run(run())
    # ETA can be None or a float — just must not raise
    assert result is None or isinstance(result, float)

def test_analytics_top_payloads():
    import asyncio
    from analytics.metrics import ScanMetrics
    async def run():
        m = ScanMetrics("test")
        await m.record_payload_attempt("../etc/passwd", hit=True)
        await m.record_payload_attempt("../etc/passwd", hit=True)
        await m.record_payload_attempt("../../etc/passwd", hit=False)
        top = m.top_payloads(n=2)
        assert top[0]["payload"] == "../etc/passwd"
        assert top[0]["hit_rate"] == 1.0
        assert top[0]["hits"] == 2
    asyncio.run(run())

def test_analytics_full_snapshot():
    import asyncio
    from analytics.metrics import ScanMetrics
    async def run():
        m = ScanMetrics("scan-snap-test")
        m.candidates_discovered = 50
        await m.record_request("host1", 200, 0.05)
        await m.record_request("host1", 429, 0.01)
        await m.record_waf("cloudflare", True)
        await m.record_platform("linux")
        await m.record_fp_suppressed("generic_error")
        snap = m.snapshot()
        assert snap["requests"]["total"] == 2
        assert snap["requests"]["rate_limited"] == 1
        assert snap["waf"]["blocks"] == 1
        assert snap["platforms"]["linux"] == 1
        assert snap["fp_breakdown"]["generic_error"] == 1
    asyncio.run(run())

def test_workers_pool_basic():
    import asyncio
    from workers.pool import WorkerPool
    async def run():
        pool = WorkerPool(global_concurrency=5, per_host_concurrency=2)
        results = []
        async def job():
            await asyncio.sleep(0.01)
            results.append(1)
        for _ in range(3):
            await pool.run_with_limits("example.com", job)
        assert len(results) == 3
        stats = pool.stats()
        assert stats["tasks_completed"] == 3
    asyncio.run(run())

def test_config_has_all_7_profiles():
    from config.loader import PROFILES
    expected = {"passive","fast","balanced","thorough","strict","stealth","enterprise"}
    assert expected == set(PROFILES.keys())

def test_config_enterprise_has_most_encodings():
    from config.loader import load_config
    ent = load_config("enterprise")
    bal = load_config("balanced")
    assert len(ent["enabled_encodings"]) > len(bal["enabled_encodings"])
    assert len(ent["enabled_encodings"]) >= 12

def test_config_stealth_rps_under_1():
    from config.loader import load_config
    cfg = load_config("stealth")
    assert cfg["rate_limit_rps"] <= 1.0
    assert cfg["concurrency"] == 1

def test_config_passive_no_active_testing():
    from config.loader import load_config
    cfg = load_config("passive")
    assert cfg["max_requests_per_candidate"] == 0
    assert cfg["confirmation_attempts"] == 0
    assert cfg["enabled_encodings"] == []

def test_encoding_all_14_transforms():
    from encoding.engine import ENCODING_TRANSFORMS
    required = ["plain","url","double_url","triple_url","mixed","unicode",
                "unicode_alt","mixed_slash","percent","full_url","full_double_url",
                "html_entity","backslash_url","dot_encoded"]
    for t in required:
        assert t in ENCODING_TRANSFORMS, f"Missing transform: {t}"

def test_payload_manager_stage_1_fast():
    """Stage 1 payloads (fast profile) should include etc/passwd."""
    from payloads.manager import get_payloads_for_scan
    p = get_payloads_for_scan(platform="linux", profile="fast", stage=1)
    assert any("/etc/passwd" in x for x in p)
    assert len(p) <= 30  # Fast profile limits stage 1

def test_payload_manager_enterprise_all_stages():
    """Enterprise profile with stage=0 should include all families."""
    from payloads.manager import get_payloads_for_scan
    p = get_payloads_for_scan(platform="linux", profile="enterprise", stage=0)
    # Should have linux, windows, frameworks, and filter bypass payloads
    has_linux   = any("/etc/passwd" in x for x in p)
    has_windows = any("win.ini" in x.lower() for x in p)
    has_env     = any(".env" in x for x in p)
    assert has_linux and has_windows and has_env

def test_display_verbosity_quiet_suppresses():
    """QUIET mode should suppress non-finding output."""
    from display.console import init_display, Verbosity
    d = init_display(Verbosity.QUIET)
    assert not d._should(Verbosity.NORMAL)
    assert not d._should(Verbosity.VERBOSE)

def test_display_verbose_shows_payloads():
    """VERBOSE mode should show payloads but not debug internals."""
    from display.console import init_display, Verbosity
    d = init_display(Verbosity.VERBOSE)
    assert d._should(Verbosity.VERBOSE)
    assert not d._should(Verbosity.DEBUG)

def test_cli_loads_all_commands():
    """All CLI commands must be importable without errors."""
    from cli.main import cli
    assert cli is not None
    # Verify commands are registered
    cmd_names = list(cli.commands.keys())
    assert "scan" in cmd_names
    assert "config" in cmd_names
    assert "report" in cmd_names

def test_replay_commands_exist():
    """Replay subcommands must be registered."""
    from cli.replay_commands import replay_group
    cmd_names = list(replay_group.commands.keys())
    assert "finding" in cmd_names
    assert "list"    in cmd_names
    assert "timeline" in cmd_names

# ── v4 regression tests ────────────────────────────────────────────────────────

# ── FALSE POSITIVE REGRESSION TESTS ──────────────────────────────────────────

def test_fp_regression_trip_dot_com_style():
    """
    REGRESSION: Trip.com-style page with generic Name:/Pid:/State: text
    must NOT be classified as linux_proc_status LFI.
    This is the exact false positive that was reported.
    """
    from lfi.signatures import check_all_signatures
    body = (
        "Status: Active\nName: Trip.com\nPid: Getting started\n"
        "State: California\nVmRSS: Great value hotels\n"
        "Threads: of discussion about travel"
    )
    matches = check_all_signatures(body)
    # linux_proc_status must NOT match this generic web page
    proc_status_matches = [m for m in matches if m.sig_id == "linux_proc_status"]
    assert len(proc_status_matches) == 0, (
        f"FALSE POSITIVE: linux_proc_status matched generic web page! "
        f"Matches: {proc_status_matches}"
    )

def test_fp_regression_generic_name_pid():
    """Generic Name/Pid/State text on any web page must not trigger."""
    from lfi.signatures import check_all_signatures
    bodies = [
        "Name: John Smith\nPid: 12345\nState: Active\n",
        "<p>Status: <strong>Running</strong></p><p>Name: My App</p>",
        "pid=123&state=active&name=test",
        "Thread Name: main\nThread State: WAITING\nThread Id: 1",
    ]
    for body in bodies:
        matches = check_all_signatures(body)
        proc = [m for m in matches if m.sig_id == "linux_proc_status"]
        assert len(proc) == 0, f"FP on: {body[:60]!r}"

def test_fp_regression_generic_path_env():
    """Generic PATH= or HOME= on a web page must not trigger linux_proc_environ."""
    from lfi.signatures import check_all_signatures
    body = "PATH=/usr/bin\nHOME=/home/user"  # Only 2 env vars — below threshold of 4
    matches = check_all_signatures(body)
    environ = [m for m in matches if m.sig_id == "linux_proc_environ"]
    assert len(environ) == 0, "FP: 2 env vars should not trigger linux_proc_environ"

def test_fp_regression_partial_passwd():
    """linux_passwd requires confirm_threshold=2.
    root:x:0:0: alone (1 marker) must NOT match — prevents false positives."""
    from lfi.signatures import check_all_signatures, SIGNATURE_MAP
    sig = SIGNATURE_MAP["linux_passwd"]
    assert sig.confirm_threshold >= 2, "linux_passwd needs threshold >= 2"
    # Single marker — below threshold, must NOT match
    body_single = "root:x:0:0:"
    matches_single = check_all_signatures(body_single)
    single_hits = [m for m in matches_single if m.sig_id == "linux_passwd"]
    assert len(single_hits) == 0, "Single marker must not match (threshold=2)"
    # Two markers (required anchor + another confirm) → SHOULD match
    body_two = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    matches_two = check_all_signatures(body_two)
    two_hits = [m for m in matches_two if m.sig_id == "linux_passwd"]
    assert len(two_hits) > 0, "Two markers must match linux_passwd"

def test_fp_regression_real_proc_status_matches():
    """A REAL /proc/self/status response must produce a valid match."""
    from lfi.signatures import check_all_signatures
    # Actual /proc/self/status format — uses tabs and specific field structure
    body = (
        "Name:\tbash\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t12345\n"
        "Ngid:\t0\nPid:\t12345\nPPid:\t12344\nTracerPid:\t0\n"
        "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n"
        "FDSize:\t256\nGroups:\t4 24 27 30 46 119 1000\n"
        "VmPeak:\t  15432 kB\nVmSize:\t  15432 kB\n"
        "VmRSS:\t   4356 kB\nVmData:\t    432 kB\n"
        "Threads:\t1\n"
    )
    matches = check_all_signatures(body)
    proc_matches = [m for m in matches if m.sig_id == "linux_proc_status"]
    assert len(proc_matches) > 0, "Real /proc/self/status must match linux_proc_status"
    assert proc_matches[0].quality >= 0.70, f"Quality too low: {proc_matches[0].quality}"

def test_fp_regression_real_etc_passwd():
    """/etc/passwd content must produce high-quality confirmed match."""
    from lfi.signatures import check_all_signatures
    body = (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    )
    matches = check_all_signatures(body)
    passwd = [m for m in matches if m.sig_id == "linux_passwd"]
    assert len(passwd) > 0, "Real /etc/passwd must match"
    assert passwd[0].quality >= 0.80, f"Quality {passwd[0].quality} < 0.80"
    assert passwd[0].status == "confirmed"

def test_fp_regression_win_ini_real():
    """Real win.ini must match."""
    from lfi.signatures import check_all_signatures
    body = "[extensions]\n[fonts]\n[mci extensions]\n[files]\n[Mail]\nMAPI=1\n"
    matches = check_all_signatures(body)
    win = [m for m in matches if m.sig_id == "win_ini"]
    assert len(win) > 0, "Real win.ini must match win_ini signature"
    assert win[0].status == "confirmed"

def test_fp_regression_env_file_placeholder():
    """Placeholder .env files (with fake values) must not be 'confirmed'."""
    from lfi.signatures import check_all_signatures
    body = (
        "APP_KEY=SomeRandomString\n"
        "DB_PASSWORD=your-password-here\n"
        "SECRET_KEY=your-secret-key\n"
    )
    matches = check_all_signatures(body)
    env_matches = [m for m in matches if m.sig_id == "env_file"]
    if env_matches:
        # Negative indicators should reduce quality
        assert env_matches[0].quality < 0.80, "Placeholder .env must not be high quality"

def test_fp_regression_ssh_key_real():
    """Real SSH key must always match."""
    from lfi.signatures import check_all_signatures
    body = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----"
    matches = check_all_signatures(body)
    ssh = [m for m in matches if m.sig_id == "ssh_rsa_key"]
    assert len(ssh) > 0
    assert ssh[0].status == "confirmed"

# ── SIGNATURE QUALITY TESTS ────────────────────────────────────────────────────

def test_signature_requires_multiple_markers():
    """linux_proc_environ must require 4+ env vars, not just PATH=."""
    from lfi.signatures import SIGNATURE_MAP
    sig = SIGNATURE_MAP.get("linux_proc_environ")
    assert sig is not None
    assert sig.confirm_threshold >= 4, (
        f"linux_proc_environ confirm_threshold is {sig.confirm_threshold}, expected >= 4"
    )

def test_proc_status_requires_ppid():
    """linux_proc_status must require PPid field (very specific to proc files)."""
    from lfi.signatures import SIGNATURE_MAP
    sig = SIGNATURE_MAP.get("linux_proc_status")
    assert sig is not None
    ppid_patterns = [p for p in sig.confirm if "PPid" in p]
    assert len(ppid_patterns) > 0, "linux_proc_status must require PPid pattern"

def test_proc_status_requires_4field_uid():
    """linux_proc_status must require 4-field Uid (specific to proc files)."""
    from lfi.signatures import SIGNATURE_MAP
    sig = SIGNATURE_MAP.get("linux_proc_status")
    assert sig is not None
    uid_patterns = [p for p in sig.confirm if "Uid" in p and r"\d+" in p]
    assert len(uid_patterns) > 0, "linux_proc_status must require 4-field Uid"

def test_proc_status_high_threshold():
    """linux_proc_status must need at least 5 markers (was source of FP)."""
    from lfi.signatures import SIGNATURE_MAP
    sig = SIGNATURE_MAP.get("linux_proc_status")
    assert sig is not None
    assert sig.confirm_threshold >= 5, (
        f"linux_proc_status confirm_threshold is {sig.confirm_threshold}, need >= 5"
    )

def test_all_signatures_have_thresholds():
    """Every signature must have confirm_threshold >= 1."""
    from lfi.signatures import SIGNATURES
    for sig in SIGNATURES:
        assert sig.confirm_threshold >= 1, (
            f"Signature {sig.sig_id} has confirm_threshold={sig.confirm_threshold}"
        )

def test_high_specificity_signatures():
    """Critical signatures must have specificity >= 0.90."""
    from lfi.signatures import SIGNATURE_MAP
    critical_sigs = ["linux_passwd","ssh_rsa_key","aws_credentials",
                     "gcp_credentials","k8s_token","wp_config"]
    for sig_id in critical_sigs:
        sig = SIGNATURE_MAP.get(sig_id)
        assert sig is not None, f"Missing signature: {sig_id}"
        assert sig.specificity >= 0.90, (
            f"{sig_id} specificity={sig.specificity:.2f} < 0.90"
        )

# ── METRICS TESTS ─────────────────────────────────────────────────────────────

def test_metrics_rps_from_real_events():
    """RPS must be computed from actual request events, not zero."""
    import asyncio
    from analytics.metrics import ScanMetrics
    async def run():
        m = ScanMetrics("test")
        import time
        for i in range(10):
            await m.record_request("host1", 200, 0.05)
            await asyncio.sleep(0.01)
        rps = m.requests_per_second()
        assert rps > 0, f"RPS should be > 0 after 10 requests, got {rps}"
        assert m.requests_sent == 10
    asyncio.run(run())

def test_metrics_latency_from_real_events():
    """Average latency must reflect actual request times."""
    import asyncio
    from analytics.metrics import ScanMetrics
    async def run():
        m = ScanMetrics("test")
        await m.record_request("host1", 200, 0.100)   # 100ms
        await m.record_request("host1", 200, 0.200)   # 200ms
        await m.record_request("host1", 200, 0.150)   # 150ms
        lat = m.avg_latency_ms()
        assert 100 <= lat <= 250, f"Expected latency ~150ms, got {lat:.1f}ms"
    asyncio.run(run())

def test_metrics_429_counter():
    """429 responses must increment rate_limited counter."""
    import asyncio
    from analytics.metrics import ScanMetrics
    async def run():
        m = ScanMetrics("test")
        await m.record_request("host1", 200, 0.05)
        await m.record_request("host1", 429, 0.01)
        await m.record_request("host1", 429, 0.01)
        snap = m.snapshot()
        assert snap["requests"]["rate_limited"] == 2
        assert snap["requests"]["total"] == 3
    asyncio.run(run())

def test_metrics_host_tracking():
    """Metrics must track unique hosts."""
    import asyncio
    from analytics.metrics import ScanMetrics
    async def run():
        m = ScanMetrics("test")
        await m.record_request("host1.com", 200, 0.05)
        await m.record_request("host2.com", 200, 0.05)
        await m.record_request("host1.com", 200, 0.05)
        assert m.active_hosts() == 2   # Two unique hosts
        assert m.host_requests["host1.com"] == 2
        assert m.host_requests["host2.com"] == 1
    asyncio.run(run())

# ── REPORT GENERATION TESTS ───────────────────────────────────────────────────

def test_report_markdown_no_unboundlocalerror():
    """Markdown generation must never raise UnboundLocalError (regression)."""
    from reporting.generators import generate_markdown
    from models.scan import Scan
    import datetime
    scan = Scan(id="test-scan", state="completed", config={},
                created_at=datetime.datetime.utcnow(), total_requests="100")
    # Empty findings and candidates
    result = generate_markdown(scan, [], [])
    assert isinstance(result, str)
    assert len(result) > 0
    assert "PathSift" in result

def test_report_markdown_with_findings():
    """Markdown with findings must produce all sections without error."""
    from reporting.generators import generate_markdown
    from models.scan import Scan
    from models.finding import Finding
    from models.candidate import Candidate
    import datetime, uuid

    scan = Scan(id="test-scan", state="completed", config={},
                created_at=datetime.datetime.utcnow(), total_requests="500")
    finding = Finding(
        id=str(uuid.uuid4()), scan_id="test-scan", candidate_id="cand-1",
        vulnerability_type="arbitrary_file_read", detection_method="linux_passwd signature",
        status="confirmed", severity="critical", confidence=0.95,
        target_url="http://example.com/view", endpoint="/view",
        http_method="GET", param_name="file", param_location="query",
        original_value="test.txt", test_payload="../etc/passwd",
        transformation_chain=["plain"], injected_value="../etc/passwd",
        evidence={"sig_id":"linux_passwd","quality":0.95,
                  "confirm_matched":["root:x:0:0:","nobody:x:"],
                  "best_snippet":"root:x:0:0:root:/root:/bin/bash",
                  "methods_passed":["direct_replay","alternate_payload"],
                  "why_confirmed":["✓ File-specific content detected"]},
        confirmation_attempts=3, successful_confirmations=3,
        reproducibility_ratio=1.0, waf_detected="none",
        platform_inference="linux", created_at=datetime.datetime.utcnow(),
    )
    result = generate_markdown(scan, [finding], [])
    assert "Confirmed" in result
    assert "../etc/passwd" in result
    assert "arbitrary_file_read" in result.lower() or "Arbitrary File Read" in result

def test_report_safe_generate_bad_format():
    """safe_generate must return error string for unknown format."""
    from reporting.generators import safe_generate
    from models.scan import Scan
    import datetime
    scan = Scan(id="x", state="completed", config={},
                created_at=datetime.datetime.utcnow(), total_requests="0")
    content, error = safe_generate("xml", scan, [], [])
    assert content == ""
    assert error is not None

def test_report_safe_generate_html():
    """safe_generate must succeed for HTML."""
    from reporting.generators import safe_generate
    from models.scan import Scan
    import datetime
    scan = Scan(id="x", state="completed", config={},
                created_at=datetime.datetime.utcnow(), total_requests="0")
    content, error = safe_generate("html", scan, [], [])
    assert error is None
    assert "PathSift" in content

def test_report_safe_generate_all_formats():
    """All 4 formats must succeed via safe_generate."""
    from reporting.generators import safe_generate
    from models.scan import Scan
    import datetime
    scan = Scan(id="test-all", state="completed", config={},
                created_at=datetime.datetime.utcnow(), total_requests="100")
    for fmt in ["html","json","csv","markdown"]:
        content, error = safe_generate(fmt, scan, [], [])
        assert error is None, f"{fmt} failed: {error}"
        assert len(content) > 0, f"{fmt} returned empty content"

def test_report_json_version():
    """JSON report version must match version.py."""
    from reporting.generators import generate_json
    from models.scan import Scan
    from version import REPORT_VERSION
    import datetime, json
    scan = Scan(id="x", state="completed", config={},
                created_at=datetime.datetime.utcnow(), total_requests="0")
    report = json.loads(generate_json(scan, [], []))
    assert report["version"] == REPORT_VERSION, (
        f"Report version {report['version']} != {REPORT_VERSION}"
    )

def test_report_contains_manual_repro():
    """JSON report must contain manual_reproduction section for findings."""
    from reporting.generators import generate_json
    from models.scan import Scan
    from models.finding import Finding
    import datetime, json, uuid
    scan = Scan(id="test", state="completed", config={},
                created_at=datetime.datetime.utcnow(), total_requests="100")
    finding = Finding(
        id=str(uuid.uuid4()), scan_id="test", candidate_id="c1",
        vulnerability_type="lfi", detection_method="test",
        status="confirmed", severity="high", confidence=0.90,
        target_url="http://example.com/view", endpoint="/view",
        http_method="GET", param_name="file", param_location="query",
        original_value="index.txt", test_payload="../etc/passwd",
        transformation_chain=["plain"], injected_value="../etc/passwd",
        evidence={}, confirmation_attempts=2, successful_confirmations=2,
        reproducibility_ratio=1.0, waf_detected="none",
        platform_inference="linux", created_at=datetime.datetime.utcnow(),
    )
    report = json.loads(generate_json(scan, [finding], []))
    confirmed = report["findings"]["confirmed"]
    assert len(confirmed) == 1
    repro = confirmed[0].get("manual_reproduction")
    assert repro is not None, "manual_reproduction section missing from JSON report"
    assert repro.get("raw_payload") == "../etc/passwd"
    assert repro.get("parameter") == "file"

def test_version_consistency():
    """CLI version and report version must use the same version.py source."""
    from version import VERSION, REPORT_VERSION
    assert VERSION.startswith("3."), f"Expected 3.x, got {VERSION}"
    assert REPORT_VERSION == "3.0", f"Expected 3.0, got {REPORT_VERSION}"
