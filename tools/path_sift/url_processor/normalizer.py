"""
url_processor/normalizer.py – URL canonicalization.

Converts URLs to a canonical form so that logically identical URLs
(same host, path, params in any order) are treated as one target.

Normalization rules:
  - Lowercase scheme and host
  - Remove default ports (80 for http, 443 for https)
  - Decode then re-encode percent-encoded characters
  - Sort query parameters by name for stable comparison
  - Remove fragment (#...)
  - Remove trailing slash from path (except root /)
  - Collapse duplicate slashes in path
  - Remove common tracking parameters
"""
import re
from urllib.parse import (
    urlparse, urlunparse, urlencode,
    parse_qsl, quote, unquote, urljoin,
)
from typing import Optional

# Tracking/analytics params that add no value for vulnerability testing
STRIP_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "gad_source", "msclkid", "_ga", "_gid",
    "ref", "referrer", "source", "mc_cid", "mc_eid",
    "yclid", "wickedid", "__hsfp", "__hssc", "__hstc",
}

DEFAULT_PORTS = {"http": 80, "https": 443}


def normalize_url(url: str) -> Optional[str]:
    """
    Return the canonical form of a URL, or None if the URL is malformed.

    Two URLs that normalize to the same string are logically identical
    for LFI testing purposes and should NOT be tested twice.
    """
    try:
        url = url.strip()
        if not url:
            return None

        parsed = urlparse(url)
        scheme = parsed.scheme.lower() or "http"
        host = parsed.hostname or ""
        if not host:
            return None
        host = host.lower()

        # Remove default port
        port = parsed.port
        if port and port == DEFAULT_PORTS.get(scheme):
            port = None

        netloc = host if port is None else f"{host}:{port}"

        # Normalize path: collapse // → /, decode %2F, strip trailing slash
        path = parsed.path or "/"
        path = re.sub(r"/+", "/", path)         # collapse duplicate slashes
        path = path.rstrip("/") or "/"           # remove trailing slash except root
        # Normalize percent-encoding: decode then re-encode
        path = quote(unquote(path), safe="/:@!$&'()*+,;=")

        # Parse and sort query parameters; strip tracking params
        raw_params = parse_qsl(parsed.query, keep_blank_values=True)
        clean_params = [
            (k, v) for k, v in raw_params
            if k.lower() not in STRIP_PARAMS
        ]
        # Sort by name for canonical ordering
        clean_params.sort(key=lambda x: x[0].lower())
        query = urlencode(clean_params)

        # Rebuild — fragment is always stripped
        canonical = urlunparse((scheme, netloc, path, "", query, ""))
        return canonical

    except Exception:
        return None


def canonical_key(url: str) -> Optional[str]:
    """
    Return a deduplication key for a URL.
    Same as normalize_url but also sorts parameter *values* for
    cases where only the order of values differs.
    """
    norm = normalize_url(url)
    if not norm:
        return None
    parsed = urlparse(norm)
    # Build a sorted key including parameter names (not values) for
    # faster bucket-level dedup before full normalization
    params = sorted(k for k, _ in parse_qsl(parsed.query, keep_blank_values=True))
    param_sig = ",".join(params)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}?[{param_sig}]"


def extract_host(url: str) -> str:
    """Extract normalized host from URL."""
    try:
        p = urlparse(url)
        return (p.hostname or "").lower()
    except Exception:
        return "unknown"


def group_urls_by_host(urls: list[str]) -> dict[str, list[str]]:
    """Group a list of URLs by their hostname."""
    groups: dict[str, list[str]] = {}
    for url in urls:
        host = extract_host(url)
        if host not in groups:
            groups[host] = []
        groups[host].append(url)
    return groups
