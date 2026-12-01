"""
intelligence/scorer.py – Score and rank candidates before testing.

Higher score = more likely to be a real LFI/traversal injection point.
Low-score candidates are tested last or skipped in fast mode.

Scoring factors:
  - File-like parameter name (+5)
  - File extension in value (+3)
  - Path separators in value (+4)
  - Path-like value pattern (+3)
  - Parameter location (query > json > post > cookie > header)
  - Endpoint semantics (download/view/file in URL path)
  - Response content type (application/octet-stream, text/plain = higher priority)
"""
import re
from models.candidate import Candidate

FILE_PARAM_RE = re.compile(
    r"^(file|path|page|template|include|inc|doc|document|"
    r"folder|dir|download|resource|view|theme|lang|locale|"
    r"image|img|attachment|export|report|log|config|module|"
    r"src|source|url|uri|dest|destination|content|render|"
    r"display|preview|read|fetch|get|load|show|data)$",
    re.IGNORECASE,
)
FILE_EXT_RE = re.compile(
    r"\.(php|html|htm|txt|log|xml|json|yaml|cfg|conf|ini|"
    r"asp|aspx|jsp|py|pl|rb|pdf|csv|sh|bash)$",
    re.IGNORECASE,
)
PATH_SEP_RE  = re.compile(r"[/\\]")
PATH_LIKE_RE = re.compile(
    r"(\.\.[\\/]|^[\\/]|[\\/](?:etc|var|proc|windows|system32|boot))",
    re.IGNORECASE,
)
DOWNLOAD_ENDPOINT_RE = re.compile(
    r"/(download|export|file|attachment|resource|view|"
    r"render|serve|fetch|get|read|load|template|include)",
    re.IGNORECASE,
)
CONTENT_TYPE_SCORE = {
    "application/octet-stream": 3.0,
    "text/plain": 2.0,
    "application/pdf": 2.0,
    "image/": 1.5,
}
LOCATION_SCORE = {
    "query": 2.0,
    "post": 1.8,
    "json": 1.5,
    "path": 1.2,
    "cookie": 0.8,
    "header": 0.5,
}


def score_candidate(candidate: Candidate, content_type_hint: str = "") -> float:
    """Return a float score for the candidate (higher = test first)."""
    score = 0.0
    name = candidate.param_name
    value = candidate.original_value or ""
    url = candidate.url or ""

    # Parameter name
    if FILE_PARAM_RE.match(name):
        score += 5.0

    # Value contains file extension
    if FILE_EXT_RE.search(value):
        score += 3.0

    # Value contains path separators
    if PATH_SEP_RE.search(value):
        score += 4.0

    # Value looks like a real path
    if PATH_LIKE_RE.search(value):
        score += 3.0

    # Has non-empty value (empty params less likely to be file paths)
    if value:
        score += 1.0

    # Endpoint URL suggests file operations
    if DOWNLOAD_ENDPOINT_RE.search(url):
        score += 3.0

    # Parameter location
    score += LOCATION_SCORE.get(candidate.param_location, 0.0)

    # Content-type hint from baseline response
    for ct, bonus in CONTENT_TYPE_SCORE.items():
        if ct in content_type_hint:
            score += bonus
            break

    return round(score, 2)


def prioritize_candidates(candidates: list, min_threshold: float = 0.0) -> list:
    """Sort candidates by score descending. Optionally filter below threshold."""
    for c in candidates:
        if c.score == 0.0:
            c.score = score_candidate(c)
    eligible = [c for c in candidates if c.score >= min_threshold]
    return sorted(eligible, key=lambda c: c.score, reverse=True)
