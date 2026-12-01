import re

from ..core.models import TestCase, ParamLocation
from ..http.client import HttpClient


class ReflectionAnalyzer:
    """Injects a unique marker into the test case's parameter and checks
    whether (and how) it comes back in the response.

    v0.2.0 fixes:
      - Previously used one shared class-level MARKER string for every
        parameter in every scan, and returned as soon as *any* parameter
        reflected — meaning a 3-parameter URL only ever reported one
        finding, and concurrent scans shared a marker with no per-test
        correlation. The marker is now unique per TestCase.
      - Adds support for injecting into form-encoded and JSON POST bodies,
        not just the query string.
      - Broadens encoding detection (was: html_entity + one URL-encoded
        form only) to also catch double URL-encoding and JS unicode
        escaping, which matters for correctly picking evasion payloads later.
    """

    def _marker_for(self, test_case: TestCase) -> str:
        if not test_case.marker:
            test_case.marker = f"xssm{test_case.id}{abs(hash(test_case.scan_id)) % 10_000:04d}"
        return test_case.marker

    async def analyze(self, test_case: TestCase, http: HttpClient) -> dict:
        target = test_case.target
        param = test_case.parameter
        marker = self._marker_for(test_case)

        try:
            resp = await self.send_with_value(http, target, param, marker, test_case.location)
        except Exception as e:
            return {"reflected": False, "error": str(e)}

        body = resp.text
        if marker not in body and marker.lower() not in body.lower():
            return {"reflected": False, "response_length": len(body), "status": resp.status_code}

        # Keep the full body available (in-memory only) for the DOM-aware
        # context classifier; capped to avoid holding huge pages in memory
        # across a large scan.
        if len(body) <= 750_000:
            test_case.context_detail["response_body"] = body
        idx = body.find(marker)
        if idx == -1:
            idx = body.lower().find(marker.lower())
        start, end = max(0, idx - 200), min(len(body), idx + len(marker) + 200)
        test_case.context_detail["response_snippet"] = body[start:end]

        encodings = self._detect_encodings(body, marker)
        return {
            "reflected": True,
            "parameter": param,
            "location": test_case.location.value if hasattr(test_case.location, "value") else test_case.location,
            "encodings": encodings,
            "raw_context": self._guess_context(body, marker),
            "response_length": len(body),
            "status": resp.status_code,
            "reflection_count": body.count(marker),
        }

    async def send_with_value(self, http: HttpClient, target, param: str, value: str, location: ParamLocation):
        """Build and send a request with `param` set to `value` at the given
        location. Public because the engine reuses this exact request-shape
        for payload delivery and reproducibility re-checks, not just the
        initial marker probe."""
        if location == ParamLocation.FORM:
            data = dict(target.body_template or {})
            data[param] = value
            return await http.request(target.method or "POST", target.url, headers=target.headers,
                                       cookies=target.cookies, data=data)
        if location == ParamLocation.JSON_BODY:
            body = dict(target.body_template or {})
            body[param] = value
            return await http.request(target.method or "POST", target.url, headers=target.headers,
                                       cookies=target.cookies, json=body)
        # default: query string
        test_url = self._inject_param(target.url, param, value)
        return await http.request(target.method, test_url, headers=target.headers, cookies=target.cookies)

    def _inject_param(self, url: str, param: str, value: str) -> str:
        from ..core.url_utils import inject_query_param
        return inject_query_param(url, param, value)

    def _detect_encodings(self, body: str, marker: str) -> list[str]:
        encodings = []
        if f"&lt;{marker}" in body or f"&lt;/{marker}" in body or f"&amp;{marker}" in body:
            encodings.append("html_entity")
        if f"%3C{marker}" in body or f"{marker}%3E" in body:
            encodings.append("url_encoded")
        if f"%253C{marker}" in body:
            encodings.append("double_url_encoded")
        if f"\\u003c{marker}" in body.lower() or f"\\x3c{marker}" in body.lower():
            encodings.append("js_unicode_escaped")
        if marker in body and f"<{marker}" not in body and f'"{marker}' not in body and f"'{marker}" not in body:
            # marker present but not immediately adjacent to any breakable delimiter we recognise
            pass
        return encodings

    def _guess_context(self, body: str, marker: str) -> str:
        """Coarse first-pass guess, later refined by ContextClassifier using
        real DOM parsing. Kept fast/regex-based here since this runs once
        per parameter per scan."""
        # Script/style blocks
        if re.search(r"<script[^>]*>[^<]*?" + re.escape(marker), body, re.IGNORECASE | re.DOTALL):
            # Check for template literal context
            if re.search(r"`[^`]*?" + re.escape(marker), body, re.DOTALL):
                return "template_literal"
            return "javascript"
        if re.search(r"<style[^>]*>[^<]*?" + re.escape(marker), body, re.IGNORECASE | re.DOTALL):
            return "css"
        if re.search(r"<!--[^>]*?" + re.escape(marker), body, re.DOTALL):
            return "html_comment"
        # SVG context — marker inside any element within <svg>...</svg>
        if re.search(r"<svg\b", body, re.IGNORECASE):
            for svg_match in re.finditer(r"<svg\b[^>]*>.*?</svg>", body, re.IGNORECASE | re.DOTALL):
                if marker in svg_match.group(0):
                    return "svg"
        # URL-bearing attributes
        if re.search(r'(href|src|action|formaction)\s*=\s*["\']?[^"\'>]*' + re.escape(marker), body, re.IGNORECASE):
            return "url"
        # Event handler attributes
        if re.search(r'\bon\w+\s*=\s*["\']?[^"\'>]*' + re.escape(marker), body, re.IGNORECASE):
            return "event_handler"
        # Style attribute
        if re.search(r'\bstyle\s*=\s*["\'][^"\']*' + re.escape(marker), body, re.IGNORECASE):
            return "style_attribute"
        # Quoted attribute
        if re.search(r'=\s*"[^"]*' + re.escape(marker), body) or re.search(r"=\s*'[^']*" + re.escape(marker), body):
            return "attribute"
        # Unquoted attribute (= immediately followed by value with no quote)
        if re.search(r'=(?!["\'])' + re.escape(marker), body):
            return "unquoted_attribute"
        return "html_text"
