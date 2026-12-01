from xssscanner.core.url_utils import inject_query_param


def test_replaces_existing_param_value():
    """Regression test: the original code in two of three call sites
    appended `&param=value` unconditionally instead of overwriting an
    existing occurrence, producing `?q=test&q=<payload>`. Most frameworks
    (Flask/Werkzeug included) resolve a repeated query parameter to its
    *first* value, which meant the payload was silently never delivered."""
    url = inject_query_param("https://example.test/search?q=test", "q", "<payload>")
    assert url.count("q=") == 1
    assert "q=test" not in url
    assert "%3Cpayload%3E" in url


def test_adds_param_when_absent():
    url = inject_query_param("https://example.test/search", "q", "x")
    assert "q=x" in url


def test_preserves_other_params():
    url = inject_query_param("https://example.test/search?q=old&id=5&sort=asc", "q", "new")
    assert "id=5" in url
    assert "sort=asc" in url
    assert "q=new" in url
    assert "q=old" not in url
