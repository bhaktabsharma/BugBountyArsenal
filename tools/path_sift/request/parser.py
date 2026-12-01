"""
request/parser.py – Parse targets from various input formats.

Supports: single URL, raw HTTP request, scope file line.
Returns a normalized dict with all injectable locations identified.
"""
import re
import json
from urllib.parse import urlparse, parse_qs, unquote
from typing import Optional


def parse_target(raw: str) -> dict:
    """
    Parse a raw target string into a normalized target dict.
    Detects: URL, raw HTTP request, JSON definition.
    """
    raw = raw.strip()

    if raw.startswith("GET ") or raw.startswith("POST ") or raw.startswith("PUT ") \
            or raw.startswith("PATCH ") or raw.startswith("DELETE ") \
            or raw.startswith("HEAD "):
        return _parse_raw_http(raw)

    if raw.startswith("{") and '"url"' in raw:
        return _parse_json_def(raw)

    if raw.startswith("http://") or raw.startswith("https://"):
        return _parse_url(raw)

    # Fallback: treat as URL
    return _parse_url("http://" + raw)


def _parse_url(url: str) -> dict:
    parsed = urlparse(url)
    scheme = parsed.scheme or "http"
    host = parsed.netloc
    path = parsed.path or "/"
    port = parsed.port or (443 if scheme == "https" else 80)

    # Parse ALL query parameters
    query_params: dict[str, list[str]] = parse_qs(parsed.query, keep_blank_values=True)
    # Flatten (keep first value but track all)
    flat_query = {k: v[0] for k, v in query_params.items()}

    return {
        "url": f"{scheme}://{host}{path}",
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "method": "GET",
        "query_params": flat_query,
        "post_params": {},
        "json_body": None,
        "headers": {},
        "cookies": {},
        "content_type": "",
        "raw_url": url,
    }


def _parse_raw_http(raw: str) -> dict:
    """Parse a raw HTTP request (Burp-style)."""
    lines = raw.split("\n")
    if not lines:
        return _parse_url("http://unknown/")

    # First line: METHOD /path?query HTTP/1.1
    first_line = lines[0].strip()
    parts = first_line.split()
    method = parts[0] if parts else "GET"
    path_query = parts[1] if len(parts) > 1 else "/"

    headers: dict[str, str] = {}
    body_lines: list[str] = []
    in_body = False
    host = ""

    for line in lines[1:]:
        line = line.rstrip("\r")
        if not in_body:
            if line == "":
                in_body = True
                continue
            if ":" in line:
                key, _, val = line.partition(":")
                headers[key.strip()] = val.strip()
                if key.strip().lower() == "host":
                    host = val.strip()
        else:
            body_lines.append(line)

    body_raw = "\n".join(body_lines).strip()
    scheme = "https" if headers.get("X-Forwarded-Proto", "").lower() == "https" else "http"

    parsed_path = urlparse(path_query)
    path = parsed_path.path
    flat_query = {k: v[0] for k, v in parse_qs(parsed_path.query, keep_blank_values=True).items()}

    url = f"{scheme}://{host}{path}"

    content_type = headers.get("Content-Type", "").lower()
    post_params: dict[str, str] = {}
    json_body = None

    if body_raw:
        if "application/json" in content_type:
            try:
                json_body = json.loads(body_raw)
            except json.JSONDecodeError:
                pass
        elif "application/x-www-form-urlencoded" in content_type:
            post_params = {k: v[0] for k, v in parse_qs(body_raw, keep_blank_values=True).items()}
        else:
            # Try form params by default
            try:
                post_params = {k: v[0] for k, v in parse_qs(body_raw, keep_blank_values=True).items()}
            except Exception:
                pass

    return {
        "url": url,
        "scheme": scheme,
        "host": host,
        "port": 443 if scheme == "https" else 80,
        "path": path,
        "method": method.upper(),
        "query_params": flat_query,
        "post_params": post_params,
        "json_body": json_body,
        "headers": headers,
        "cookies": _parse_cookie_header(headers.get("Cookie", "")),
        "content_type": content_type,
        "raw_url": url + ("?" + parsed_path.query if parsed_path.query else ""),
    }


def _parse_json_def(raw: str) -> dict:
    """Parse a JSON request definition."""
    try:
        data = json.loads(raw)
        url = data.get("url", "http://unknown/")
        return {
            **_parse_url(url),
            "method": data.get("method", "GET").upper(),
            "headers": data.get("headers", {}),
            "post_params": data.get("post_params", {}),
            "json_body": data.get("json_body", None),
            "cookies": data.get("cookies", {}),
            "content_type": data.get("content_type", ""),
        }
    except json.JSONDecodeError:
        return _parse_url("http://unknown/")


def _parse_cookie_header(cookie_str: str) -> dict:
    """Parse Cookie: header string into a dict."""
    cookies: dict[str, str] = {}
    for part in cookie_str.split(";"):
        part = part.strip()
        if "=" in part:
            k, _, v = part.partition("=")
            cookies[k.strip()] = v.strip()
    return cookies


def load_scope_file(path: str) -> list[dict]:
    """Load a file of URLs/requests (one per line) and parse each."""
    targets = []
    with open(path, "r") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(parse_target(line))
    return targets


def load_request_file(path: str) -> dict:
    """Load a raw HTTP request from a file."""
    with open(path, "r") as fh:
        return _parse_raw_http(fh.read())
