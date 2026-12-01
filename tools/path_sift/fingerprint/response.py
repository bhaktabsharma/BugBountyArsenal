"""
fingerprint/response.py – Advanced response fingerprinting.

Normalizes responses for accurate comparison, going beyond simple length/status.
Used to detect real behavioral changes vs noise (caching, dynamic tokens, etc.).

Fingerprint dimensions:
  - Structural (DOM/HTML shape)
  - Lexical (normalized text tokens)
  - Statistical (entropy, token frequency)
  - Hash (normalized body hash)
  - Status stability
  - MIME stability
"""
import re
import math
import hashlib
from dataclasses import dataclass
from typing import Optional

from http_client_pkg.client import HTTPResponse


@dataclass
class ResponseFingerprint:
    """Normalized fingerprint of an HTTP response."""
    status: int
    content_type: str
    length: int
    normalized_length: int       # length after removing dynamic tokens
    body_hash: str               # md5 of normalized body
    entropy: float
    token_count: int
    unique_tokens: int
    has_json: bool
    has_xml: bool
    has_html: bool
    tag_count: int               # number of HTML tags
    error_indicators: list[str]
    timing: float


# Patterns that cause dynamic length variation (should be normalized out)
DYNAMIC_PATTERNS = [
    re.compile(r'csrf[_-]?token["\']\s*[:=]\s*["\'][A-Za-z0-9+/=_-]{8,}', re.IGNORECASE),
    re.compile(r'_token["\']\s*[:=]\s*["\'][A-Za-z0-9+/=_-]{8,}', re.IGNORECASE),
    re.compile(r'nonce=["\']\w{8,}', re.IGNORECASE),
    re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?'),
    re.compile(r'\d{13,}'),   # Unix timestamps in ms
    re.compile(r'[0-9a-f]{32}'),  # MD5-like session tokens
    re.compile(r'[0-9a-f]{64}'),  # SHA256-like tokens
    re.compile(r'session_id=[A-Za-z0-9+/=]{8,}', re.IGNORECASE),
    re.compile(r'PHPSESSID=[A-Za-z0-9]{8,}', re.IGNORECASE),
    re.compile(r'jsessionid=[A-Za-z0-9]{8,}', re.IGNORECASE),
    re.compile(r'viewstate="[A-Za-z0-9+/=]{20,}"', re.IGNORECASE),
    re.compile(r'"requestId"\s*:\s*"[A-Za-z0-9-]{8,}"'),
    re.compile(r'"traceId"\s*:\s*"[A-Za-z0-9-]{8,}"'),
]

ERROR_PATTERNS = [
    (re.compile(r"(Error|Exception|Warning|Fatal error)", re.IGNORECASE), "error_keyword"),
    (re.compile(r"stack trace", re.IGNORECASE), "stack_trace"),
    (re.compile(r"(404|403|500) (Not Found|Forbidden|Internal Server Error)", re.IGNORECASE), "http_error_page"),
    (re.compile(r"Access (Denied|denied|Forbidden)", re.IGNORECASE), "access_denied"),
    (re.compile(r"No such file", re.IGNORECASE), "file_not_found"),
    (re.compile(r"failed to open stream", re.IGNORECASE), "stream_error"),
]

HTML_TAG_RE = re.compile(r'<[^>]+>')
JSON_START_RE = re.compile(r'^\s*[\[{]')
XML_START_RE = re.compile(r'^\s*<\?xml|<[A-Za-z]+\s+xmlns=')


def _normalize_body(body: str) -> str:
    """Remove dynamic tokens and whitespace variations for stable comparison."""
    normalized = body
    for pattern in DYNAMIC_PATTERNS:
        normalized = pattern.sub("DYNAMIC", normalized)
    # Normalize whitespace
    normalized = re.sub(r'\s+', ' ', normalized).strip()
    return normalized


def _calc_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in freq.values() if c > 0)


def fingerprint(resp: HTTPResponse) -> ResponseFingerprint:
    """Generate a normalized fingerprint from an HTTP response."""
    body = resp.text

    normalized = _normalize_body(body)
    body_hash = hashlib.md5(normalized.encode("utf-8", errors="replace")).hexdigest()
    entropy = _calc_entropy(body[:5000])

    tokens = re.findall(r'\b\w+\b', normalized.lower())
    token_count = len(tokens)
    unique_tokens = len(set(tokens))

    tag_count = len(HTML_TAG_RE.findall(body))
    has_html = bool(HTML_TAG_RE.search(body[:200]))
    has_json = bool(JSON_START_RE.match(body))
    has_xml = bool(XML_START_RE.match(body))

    error_indicators = []
    for pattern, label in ERROR_PATTERNS:
        if pattern.search(body):
            error_indicators.append(label)

    return ResponseFingerprint(
        status=resp.status,
        content_type=resp.content_type,
        length=resp.length,
        normalized_length=len(normalized),
        body_hash=body_hash,
        entropy=entropy,
        token_count=token_count,
        unique_tokens=unique_tokens,
        has_json=has_json,
        has_xml=has_xml,
        has_html=has_html,
        tag_count=tag_count,
        error_indicators=error_indicators,
        timing=resp.elapsed,
    )


def similarity_score(fp1: ResponseFingerprint, fp2: ResponseFingerprint) -> float:
    """
    Calculate a similarity score between two response fingerprints.
    Returns a value between 0.0 (completely different) and 1.0 (identical).
    """
    score = 0.0
    factors = 0

    # Status code
    score += 1.0 if fp1.status == fp2.status else 0.0
    factors += 1

    # Content type
    score += 1.0 if fp1.content_type == fp2.content_type else 0.0
    factors += 1

    # Normalized body hash (exact match)
    if fp1.body_hash and fp2.body_hash:
        score += 1.0 if fp1.body_hash == fp2.body_hash else 0.0
        factors += 1

    # Length ratio
    if fp1.normalized_length > 0 and fp2.normalized_length > 0:
        ratio = min(fp1.normalized_length, fp2.normalized_length) / max(fp1.normalized_length, fp2.normalized_length)
        score += ratio
        factors += 1

    # Entropy similarity
    if fp1.entropy > 0 and fp2.entropy > 0:
        e_diff = abs(fp1.entropy - fp2.entropy)
        e_sim = max(0.0, 1.0 - (e_diff / max(fp1.entropy, fp2.entropy)))
        score += e_sim
        factors += 1

    # Unique token ratio
    if fp1.unique_tokens > 0 and fp2.unique_tokens > 0:
        t_ratio = min(fp1.unique_tokens, fp2.unique_tokens) / max(fp1.unique_tokens, fp2.unique_tokens)
        score += t_ratio
        factors += 1

    # HTML structure (tag count)
    if fp1.has_html and fp2.has_html and fp1.tag_count > 0 and fp2.tag_count > 0:
        tag_ratio = min(fp1.tag_count, fp2.tag_count) / max(fp1.tag_count, fp2.tag_count)
        score += tag_ratio
        factors += 1

    return score / factors if factors > 0 else 0.0


def is_meaningfully_different(
    test_fp: ResponseFingerprint,
    baseline_fp: ResponseFingerprint,
    threshold: float = 0.75,
) -> tuple[bool, float, str]:
    """
    Determine if a test response is meaningfully different from the baseline.
    Returns (is_different, similarity_score, reason).

    Threshold of 0.75 = responses must be at least 25% different.
    """
    sim = similarity_score(test_fp, baseline_fp)
    if sim < threshold:
        reasons = []
        if test_fp.status != baseline_fp.status:
            reasons.append(f"status {baseline_fp.status}→{test_fp.status}")
        if test_fp.content_type != baseline_fp.content_type:
            reasons.append(f"content-type changed")
        if test_fp.body_hash != baseline_fp.body_hash:
            nl_ratio = (abs(test_fp.normalized_length - baseline_fp.normalized_length) /
                        max(baseline_fp.normalized_length, 1))
            if nl_ratio > 0.15:
                reasons.append(f"normalized_body {baseline_fp.normalized_length}→{test_fp.normalized_length}B")
        reason = "; ".join(reasons) if reasons else "multiple dimensions changed"
        return True, sim, reason
    return False, sim, ""
