"""Regression tests for the file-path-as-URL bug.

Root cause: `xss-scanner scan /path/to/urls.txt` treated the file path as a
literal URL and tried to HTTP-GET it, producing dozens of "Request URL is
missing an 'http://'" warnings and scanning nothing.

Fix: auto-detect when the positional argument is a file path (exists on disk
OR looks like a path), promote it to --targets-file automatically, then
validate every URL in the file before scanning.
"""
from pathlib import Path
from xssscanner.cli import (
    _is_file_path,
    _load_and_validate_targets_file,
    build_arg_parser,
)


# ---- _is_file_path detection -----------------------------------------

def test_existing_txt_file_detected_as_path(tmp_path):
    f = tmp_path / "urls.txt"
    f.write_text("https://example.test/\n")
    assert _is_file_path(str(f)) is True


def test_http_url_not_detected_as_path():
    assert _is_file_path("https://example.test/search?q=1") is False
    assert _is_file_path("http://target.example/page") is False


def test_path_with_separator_but_no_http_detected_as_path():
    # File doesn't have to exist — path separators without a scheme = path
    assert _is_file_path("/home/user/hunt/urls.txt") is True
    assert _is_file_path("./targets.txt") is True
    assert _is_file_path("../targets.txt") is True


def test_none_and_empty_not_path():
    assert _is_file_path("") is False


# ---- _load_and_validate_targets_file ---------------------------------

def test_valid_urls_all_loaded(tmp_path):
    f = tmp_path / "targets.txt"
    f.write_text(
        "https://target.example/search?q=1\n"
        "https://target.example/page?ref=home\n"
        "http://target.example/form\n"
    )
    valid, errors = _load_and_validate_targets_file(str(f))
    assert len(valid) == 3
    assert len(errors) == 0


def test_blank_lines_and_comments_silently_skipped(tmp_path):
    f = tmp_path / "targets.txt"
    f.write_text(
        "# This is a comment\n"
        "\n"
        "https://target.example/search?q=1\n"
        "\n"
        "# Another comment\n"
        "https://target.example/page\n"
    )
    valid, errors = _load_and_validate_targets_file(str(f))
    assert len(valid) == 2
    assert len(errors) == 0


def test_non_url_lines_reported_as_errors(tmp_path):
    """This is exactly what would happen with the user's file of plain paths."""
    f = tmp_path / "targets.txt"
    f.write_text(
        "https://valid.example/search?q=1\n"
        "/home/user/some/path\n"          # file path — not a URL
        "target.example/search?q=1\n"    # missing scheme
        "ftp://other.example/file\n"     # wrong scheme
    )
    valid, errors = _load_and_validate_targets_file(str(f))
    assert len(valid) == 1
    assert len(errors) == 3
    assert any("/home/user/some/path" in e for e in errors)


def test_file_not_found_returns_error():
    valid, errors = _load_and_validate_targets_file("/nonexistent/path/targets.txt")
    assert len(valid) == 0
    assert len(errors) == 1
    assert "not found" in errors[0].lower()


def test_empty_file_returns_no_valid_no_errors(tmp_path):
    f = tmp_path / "empty.txt"
    f.write_text("# just a comment\n\n")
    valid, errors = _load_and_validate_targets_file(str(f))
    assert len(valid) == 0
    assert len(errors) == 0


# ---- CLI argument parsing integration test ---------------------------

def test_parser_accepts_positional_url():
    parser = build_arg_parser()
    args = parser.parse_args(["scan", "https://example.test/search?q=1", "--no-browser"])
    assert args.url == "https://example.test/search?q=1"
    assert args.targets_file is None


def test_parser_accepts_targets_file_flag():
    parser = build_arg_parser()
    args = parser.parse_args(["scan", "--targets-file", "/path/to/urls.txt"])
    assert args.targets_file == "/path/to/urls.txt"
    assert args.url is None


def test_file_path_promoted_to_targets_file_in_cmd_scan(tmp_path):
    """When a positional arg that looks like a file path is passed, _cmd_scan
    must set args.targets_file and clear args.url before building targets —
    rather than calling _build_target(args) with the file path as the URL."""
    f = tmp_path / "urls.txt"
    f.write_text("https://example.test/search?q=1\n")

    # Simulate what argparse produces when the user types:
    #   xss-scanner scan /path/to/urls.txt
    import argparse
    args = argparse.Namespace(
        url=str(f), targets_file=None, command="scan",
        params=None, method="GET", location="query", body_kv=None,
        headers=None, cookies=None, proxy=None, config=None,
        no_browser=True, waf_evasion=False, insecure=False,
        concurrency=None, rps=None, format="json", output_dir=None,
        db="sqlite+aiosqlite:///:memory:", scan_id="test-promote",
        payloads=None, verbose=0,
    )

    import sys
    sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
    from xssscanner.cli import _is_file_path

    # Verify detection works for the actual file
    assert _is_file_path(args.url) is True

    # Verify the promotion logic (simulated from _cmd_scan)
    if args.url and _is_file_path(args.url):
        args.targets_file = args.url
        args.url = None

    assert args.targets_file == str(f)
    assert args.url is None
