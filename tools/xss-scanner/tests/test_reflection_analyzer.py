from xssscanner.intelligence.reflection_analyzer import ReflectionAnalyzer

ra = ReflectionAnalyzer()


def test_inject_param_adds_new_param():
    url = ra._inject_param("https://example.test/search", "q", "MARK")
    assert "q=MARK" in url


def test_inject_param_overwrites_existing_param():
    url = ra._inject_param("https://example.test/search?q=old&id=5", "q", "MARK")
    assert "q=MARK" in url
    assert "id=5" in url
    assert "q=old" not in url


def test_detect_encodings_html_entity():
    body = "<p>&lt;MARK</p>"
    encodings = ra._detect_encodings(body, "MARK")
    assert "html_entity" in encodings


def test_detect_encodings_url_encoded():
    body = "<p>%3CMARK</p>"
    encodings = ra._detect_encodings(body, "MARK")
    assert "url_encoded" in encodings


def test_detect_encodings_double_url_encoded():
    body = "<p>%253CMARK</p>"
    encodings = ra._detect_encodings(body, "MARK")
    assert "double_url_encoded" in encodings


def test_guess_context_javascript():
    body = '<script>var x = "MARK";</script>'
    assert ra._guess_context(body, "MARK") == "javascript"


def test_guess_context_attribute():
    body = '<input value="MARK">'
    assert ra._guess_context(body, "MARK") == "attribute"


def test_guess_context_defaults_to_html_text():
    body = "<p>MARK</p>"
    assert ra._guess_context(body, "MARK") == "html_text"


def test_marker_is_unique_per_test_case():
    from xssscanner.core.models import TestCase, Target
    tc1 = TestCase(id=1, scan_id="scanA", target=Target(url="https://example.test/x"), parameter="q")
    tc2 = TestCase(id=2, scan_id="scanA", target=Target(url="https://example.test/x"), parameter="id")
    m1 = ra._marker_for(tc1)
    m2 = ra._marker_for(tc2)
    assert m1 != m2
