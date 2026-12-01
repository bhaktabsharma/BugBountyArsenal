"""
SQLReconX v4.2 — Request Mutator

Single place that knows how to inject a payload for every injection location.
All pipeline components (FP engine, confirmation engine, detectors) use this
instead of calling parsed.build_url() directly.

FIX: Previously every component called parsed.build_url(param, value) regardless
of injection location. For header candidates this appended the header name as a
URL query parameter instead of injecting it into the HTTP headers.
"""
from __future__ import annotations
from typing import Tuple, Optional, Dict
from urllib.parse import urlencode, urlunparse, urlparse


def original_url(parsed) -> str:
    """
    Reconstruct the full original URL including all original query parameters.
    ParsedRequest.url strips the query string, so we need to re-add it.
    """
    query = urlencode(parsed.params, doseq=True)
    return urlunparse(urlparse(parsed.url)._replace(query=query, fragment=""))


def build_injected_request(
    parsed,
    param: str,
    location: str,
    value: str,
) -> Tuple[str, str, Dict, Optional[bytes]]:
    """
    Build the correct (method, url, headers, content) for an injected request.

    Returns:
        (method, url, headers, content)

    location must be one of:
        query  — inject into URL query string
        header — inject into HTTP headers (NOT URL params!)
        post   — inject into form-encoded POST body
        json   — inject into JSON body
        xml    — inject into XML body
        cookie — inject into Cookie header
    """
    method = parsed.method

    if location == "header":
        # Inject into HTTP header. URL stays the same with all original params.
        url     = original_url(parsed)
        headers = parsed.build_headers_with_injection(param, value)
        content = parsed.body
        return method, url, headers, content

    elif location == "post":
        url     = original_url(parsed)
        headers = {
            **parsed.headers,
            "Content-Type": "application/x-www-form-urlencoded",
        }
        content = parsed.build_post_body(param, value)
        return method, url, headers, content

    elif location == "json":
        url     = original_url(parsed)
        headers = {**parsed.headers, "Content-Type": "application/json"}
        content = parsed.build_json_body(param, value)
        return method, url, headers, content

    elif location == "xml":
        url     = original_url(parsed)
        headers = {**parsed.headers, "Content-Type": "application/xml"}
        content = parsed.build_xml_body(param, value)
        return method, url, headers, content

    elif location == "cookie":
        url     = original_url(parsed)
        existing = parsed.headers.get("Cookie", parsed.headers.get("cookie", ""))
        cookie_str = f"{existing}; {param}={value}" if existing else f"{param}={value}"
        headers = {**parsed.headers, "Cookie": cookie_str}
        content = parsed.body
        return method, url, headers, content

    else:
        # Default: query parameter injection
        url     = parsed.build_url(param, value)
        headers = parsed.headers
        content = parsed.body
        return method, url, headers, content


def build_baseline_request(
    parsed,
    param: str,
    location: str,
) -> Tuple[str, str, Dict, Optional[bytes]]:
    """
    Build the plain (non-injected) baseline request for a given candidate.
    Used by FP engine and confirmation engine to send control requests.
    """
    method = parsed.method

    if location == "header":
        # Plain request to original URL — no header injection
        return method, original_url(parsed), parsed.headers, parsed.body

    elif location in ("post", "json", "xml"):
        # Use original body unchanged
        ct = {
            "post": "application/x-www-form-urlencoded",
            "json": "application/json",
            "xml":  "application/xml",
        }[location]
        headers = {**parsed.headers, "Content-Type": ct}
        return method, original_url(parsed), headers, parsed.body

    else:
        # query or cookie — use original value
        original_val = (parsed.params.get(param) or ["1"])[0]
        return method, parsed.build_url(param, original_val), parsed.headers, parsed.body
