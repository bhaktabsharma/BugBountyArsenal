from bs4 import BeautifulSoup, Comment
from ..core.models import TestCase


class ContextClassifier:
    """Determines exactly where a reflected marker landed in the DOM.

    v0.2.0: the original implementation didn't classify anything — it just
    read `raw_context` back off the reflection analyzer's regex guess and
    returned it verbatim, despite BeautifulSoup/lxml being listed as
    dependencies and never imported anywhere. This version actually parses
    the response and walks the tree to find the marker, which lets it also
    report *which* tag/attribute it landed in and what quote character
    encloses it — detail the HTML report now surfaces per finding.
    """

    async def classify(self, test_case: TestCase) -> str:
        evidence = test_case.reflection_evidence
        if not evidence:
            return "unknown"

        marker = test_case.marker
        body = test_case.context_detail.get("response_body") or test_case.context_detail.get("response_snippet")
        raw_context = evidence.get("raw_context", "unknown")

        if not body or not marker:
            return raw_context

        try:
            detail = self._dom_classify(body, marker)
        except Exception as exc:
            detail = None
            test_case.context_detail["dom_parse_error"] = str(exc)

        if detail:
            test_case.context_detail.update(detail)
            return detail["context"]

        return raw_context

    def _dom_classify(self, body: str, marker: str) -> dict | None:
        parser = "lxml" if self._lxml_available() else "html.parser"
        soup = BeautifulSoup(body, parser)

        # 1. Comments
        for node in soup.find_all(string=lambda s: isinstance(s, Comment)):
            if marker in node:
                return {"context": "html_comment", "tag": None, "attribute": None}

        # 2. Script / style text content
        for tag_name, ctx in (("script", "javascript"), ("style", "css")):
            for tag in soup.find_all(tag_name):
                text = tag.string or tag.get_text()
                if text and marker in text:
                    # Distinguish template literals from regular JS strings
                    if ctx == "javascript" and f"`{marker}" in text or f"{marker}`" in text:
                        return {"context": "template_literal", "tag": tag_name, "attribute": None}
                    return {"context": ctx, "tag": tag_name, "attribute": None}

        # 3. SVG context
        for svg_tag in soup.find_all("svg"):
            if marker in str(svg_tag):
                # Check if it's in a text node vs attribute inside SVG
                for attr, value in (svg_tag.attrs or {}).items():
                    values = value if isinstance(value, list) else [value]
                    for v in values:
                        if isinstance(v, str) and marker in v:
                            return {"context": "event_handler" if attr.lower().startswith("on") else "svg",
                                    "tag": "svg", "attribute": attr}
                return {"context": "svg", "tag": "svg", "attribute": None}

        # 4. Attribute values (covers url-bearing attrs as a special case)
        url_attrs = {"href", "src", "action", "formaction"}
        event_attrs = {a for a in ["onclick", "onmouseover", "onerror", "onload", "onfocus",
                                    "onblur", "onchange", "onkeyup", "onkeydown", "onsubmit",
                                    "ontoggle", "onpointerover", "onanimationstart"]}
        for tag in soup.find_all(True):
            for attr, value in (tag.attrs or {}).items():
                values = value if isinstance(value, list) else [value]
                for v in values:
                    if not isinstance(v, str) or marker not in v:
                        continue
                    quote = self._quote_char_for(body, marker)
                    attr_lower = attr.lower()
                    if attr_lower in url_attrs:
                        return {"context": "url", "tag": tag.name, "attribute": attr, "quote_char": quote}
                    if attr_lower.startswith("on") or attr_lower in event_attrs:
                        return {"context": "event_handler", "tag": tag.name, "attribute": attr, "quote_char": quote}
                    if attr_lower == "style":
                        return {"context": "style_attribute", "tag": tag.name, "attribute": attr, "quote_char": quote}
                    # Distinguish quoted from unquoted attribute
                    context = "attribute" if quote else "unquoted_attribute"
                    return {"context": context, "tag": tag.name, "attribute": attr, "quote_char": quote}

        # 5. Plain text content
        for text_node in soup.find_all(string=True):
            if isinstance(text_node, Comment):
                continue
            if marker in text_node:
                parent = text_node.parent.name if text_node.parent else None
                return {"context": "html_text", "tag": parent, "attribute": None}

        return None

    def _quote_char_for(self, body: str, marker: str) -> str | None:
        idx = body.find(marker)
        if idx <= 0:
            return None
        before = body[max(0, idx - 2):idx]
        if '"' in before:
            return '"'
        if "'" in before:
            return "'"
        return None

    def _lxml_available(self) -> bool:
        try:
            import lxml  # noqa: F401  # availability probe  # availability probe — intentional
            return True
        except ImportError:
            return False
