from xssscanner.payloads import PayloadSelector, BY_CONTEXT, ALL_ENTRIES, payload_count


def test_library_has_meaningful_coverage():
    assert payload_count() >= 100, f"expected >= 100 payloads, got {payload_count()}"
    for ctx in ("html_text", "attribute", "javascript", "url", "css", "html_comment",
                "unquoted_attribute", "event_handler", "svg", "template_literal", "dom_sink"):
        assert len(BY_CONTEXT.get(ctx, [])) >= 3, f"context '{ctx}' has too few payloads"


def test_all_payloads_have_technique_labels():
    for entry in ALL_ENTRIES:
        assert entry.payload, "empty payload string"
        assert entry.technique, f"payload missing technique label: {entry.payload!r}"
        assert entry.context in (
            "html_text", "attribute", "unquoted_attribute", "event_handler",
            "javascript", "template_literal", "svg", "style_attribute", "dom_sink",
            "url", "css", "html_comment", "polyglot", "blind",
        ), f"unknown context {entry.context!r} on payload {entry.payload!r}"


def test_selector_respects_limit():
    selector = PayloadSelector()
    result = selector.select("html_text", limit=3)
    assert len(result) == 3


def test_selector_deduplicates():
    selector = PayloadSelector()
    result = selector.select("html_text", limit=100, waf_evasion=True)
    payloads = [e.payload for e in result]
    assert len(payloads) == len(set(payloads))


def test_waf_evasion_flag_changes_ordering():
    """Regression test: the original selector accepted a `waf` parameter
    and silently ignored it. Evasion-tagged payloads should be prioritized
    when the flag is set, and de-prioritized when it isn't."""
    selector = PayloadSelector()
    normal = selector.select("html_text", limit=5, waf_evasion=False)
    evasive = selector.select("html_text", limit=5, waf_evasion=True)
    assert not all("waf_evasion" in e.tags for e in normal)
    assert any("waf_evasion" in e.tags for e in evasive)


def test_select_blind_fills_in_callback_host():
    selector = PayloadSelector()
    payloads = selector.select_blind("collaborator.example.test", limit=2)
    assert len(payloads) == 2
    for p in payloads:
        assert "{callback}" not in p
        assert "collaborator.example.test" in p
