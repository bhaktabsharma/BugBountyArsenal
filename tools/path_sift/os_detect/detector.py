"""
platform/detector.py – Infer target OS/platform from response signals.

Platform inference is probabilistic and carries a confidence score.
It affects which payloads are prioritized, NOT which ones are excluded.
"""
import re
import logging
from http_client_pkg.client import HTTPResponse

logger = logging.getLogger(__name__)

LINUX_SIGNALS = [
    (r"ubuntu|debian|centos|fedora|redhat|rhel|alpine|amazon linux", "server header or body"),
    (r"apache/\d|nginx/\d|lighttpd/\d", "server header"),
    (r"\bphp/\d", "x-powered-by header"),
    (r"(gcc|gnu)", "response body"),
]

WINDOWS_SIGNALS = [
    (r"microsoft-iis|iis/\d", "server header"),
    (r"asp\.net", "x-aspnet-version or x-powered-by"),
    (r"windows nt|win32", "response body"),
    (r"(\.aspx|\.asp|\.axd)", "URL"),
]


def detect_platform(response: HTTPResponse) -> dict:
    """
    Infer platform from response headers, body, and URL.
    Returns {platform: 'linux'|'windows'|'unknown', confidence: float, evidence: []}
    """
    headers_text = " ".join(
        f"{k.lower()}={v.lower()}" for k, v in response.headers.items()
    )
    body_snippet = response.text[:3000].lower()
    combined = headers_text + " " + body_snippet
    url_lower = response.url.lower()

    linux_hits, windows_hits = [], []

    for pattern, context in LINUX_SIGNALS:
        if re.search(pattern, combined, re.IGNORECASE):
            linux_hits.append(f"{context}: matched '{pattern[:40]}'")

    for pattern, context in WINDOWS_SIGNALS:
        if re.search(pattern, combined + url_lower, re.IGNORECASE):
            windows_hits.append(f"{context}: matched '{pattern[:40]}'")

    if linux_hits and not windows_hits:
        return {"platform": "linux", "confidence": min(0.9, 0.5 + len(linux_hits) * 0.2), "evidence": linux_hits}
    if windows_hits and not linux_hits:
        return {"platform": "windows", "confidence": min(0.9, 0.5 + len(windows_hits) * 0.2), "evidence": windows_hits}
    if linux_hits and windows_hits:
        return {"platform": "mixed", "confidence": 0.3, "evidence": linux_hits + windows_hits}

    return {"platform": "unknown", "confidence": 0.0, "evidence": []}
