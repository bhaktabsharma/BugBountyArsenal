"""
candidates/discovery.py – Discover ALL injectable parameters from a target.

Critical: This module creates one Candidate per parameter, per location.
Multi-parameter testing means EVERY parameter is tested independently.
When testing param A, all other params retain their original values.
"""
import uuid
import re
from typing import Optional
from models.candidate import Candidate

# Parameter names likely to represent file paths
FILE_PARAM_NAMES = {
    "file", "filename", "filepath", "file_path", "file_name",
    "path", "page", "template", "include", "inc",
    "document", "doc", "folder", "directory", "dir",
    "download", "download_file", "resource", "view",
    "theme", "language", "locale", "lang",
    "image", "img", "attachment", "export", "report",
    "log", "config", "module", "src", "source",
    "url", "uri", "redirect", "next", "return", "dest",
    "destination", "target", "location", "data",
    "load", "read", "fetch", "get", "show",
    "content", "render", "display", "preview",
}

# Extensions likely in file-path values
FILE_EXTENSIONS = re.compile(
    r"\.(php|html|htm|txt|log|xml|json|yaml|cfg|conf|ini|asp|aspx|jsp|py|pl|rb|pdf|csv)$",
    re.IGNORECASE,
)

# Value looks like a path
PATH_VALUE_RE = re.compile(r"(\.\.[\\/]|^[\\/]|[\\/](?:etc|var|proc|windows|system32|boot))", re.IGNORECASE)


def _looks_like_file_param(name: str) -> bool:
    return name.lower() in FILE_PARAM_NAMES


def _looks_like_file_value(value: str) -> bool:
    if not value:
        return False
    if FILE_EXTENSIONS.search(value):
        return True
    if PATH_VALUE_RE.search(value):
        return True
    # Has path separators
    if "/" in value or "\\" in value:
        return True
    return False


def _score_candidate(name: str, value: str, location: str) -> float:
    """Quick pre-score to decide whether a candidate is worth testing at all."""
    score = 0.0
    if _looks_like_file_param(name):
        score += 5.0
    if _looks_like_file_value(value):
        score += 4.0
    if FILE_EXTENSIONS.search(value):
        score += 3.0
    if location in ("query", "post", "json"):
        score += 1.0
    if PATH_VALUE_RE.search(value):
        score += 3.0
    return score


def _make_candidate(
    scan_id: str,
    url: str,
    method: str,
    param_name: str,
    param_location: str,
    original_value: str,
    all_query_params: dict,
    all_post_params: dict,
    json_body,
    headers: dict,
    cookies: dict,
    content_type: str,
) -> Candidate:
    score = _score_candidate(param_name, original_value, param_location)
    return Candidate(
        id=str(uuid.uuid4()),
        scan_id=scan_id,
        url=url,
        method=method,
        param_name=param_name,
        param_location=param_location,
        original_value=original_value,
        all_query_params=all_query_params,
        all_post_params=all_post_params,
        all_json_body=json_body,
        extra_headers=headers,
        cookies=cookies,
        content_type=content_type,
        score=score,
    )


def discover_candidates(scan_id: str, target: dict) -> list[Candidate]:
    """
    Extract ALL injectable parameter candidates from a parsed target.

    Creates one Candidate per parameter so each is tested independently.
    When injecting into param X, all other params keep their original values.
    This is the correct multi-parameter testing approach.
    """
    url = target["url"]
    method = target["method"]
    query_params = target.get("query_params", {})
    post_params = target.get("post_params", {})
    json_body = target.get("json_body")
    headers = target.get("headers", {})
    cookies = target.get("cookies", {})
    content_type = target.get("content_type", "")

    candidates: list[Candidate] = []

    # ── 1. Query-string parameters (ALL of them) ──────────────────────────────
    for name, value in query_params.items():
        c = _make_candidate(
            scan_id, url, method, name, "query", value,
            query_params, post_params, json_body, headers, cookies, content_type,
        )
        candidates.append(c)

    # ── 2. POST form-data parameters (ALL of them) ────────────────────────────
    if method in ("POST", "PUT", "PATCH") and post_params:
        for name, value in post_params.items():
            c = _make_candidate(
                scan_id, url, method, name, "post", value,
                query_params, post_params, json_body, headers, cookies, content_type,
            )
            candidates.append(c)

    # ── 3. JSON body – top-level string fields that look file-like ────────────
    if json_body and isinstance(json_body, dict):
        for name, value in json_body.items():
            if isinstance(value, str):
                c = _make_candidate(
                    scan_id, url, method, name, "json", value,
                    query_params, post_params, json_body, headers, cookies, content_type,
                )
                candidates.append(c)

    # ── 4. Cookie parameters (file-like names only) ───────────────────────────
    for name, value in cookies.items():
        if _looks_like_file_param(name) or _looks_like_file_value(value):
            c = _make_candidate(
                scan_id, url, method, name, "cookie", value,
                query_params, post_params, json_body, headers, cookies, content_type,
            )
            candidates.append(c)

    # ── 5. Custom request headers (file-like names) ───────────────────────────
    for name, value in headers.items():
        if name.lower() in {"x-include-file", "x-file", "x-path", "x-template", "x-filename"}:
            c = _make_candidate(
                scan_id, url, method, name, "header", value,
                query_params, post_params, json_body, headers, cookies, content_type,
            )
            candidates.append(c)

    # ── 6. Path segments – detect file-like path segments ────────────────────
    from urllib.parse import urlparse
    parsed = urlparse(url)
    segments = [s for s in parsed.path.split("/") if s]
    for i, segment in enumerate(segments):
        if FILE_EXTENSIONS.search(segment) or _looks_like_file_value(segment):
            c = _make_candidate(
                scan_id, url, method,
                f"path_seg_{i}", "path", segment,
                query_params, post_params, json_body, headers, cookies, content_type,
            )
            candidates.append(c)

    return candidates
