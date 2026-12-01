"""
SQLReconX v4 — Feature-Based Candidate Scorer

v3 PROBLEM:
  - Score based almost entirely on parameter *name* matching
  - Not explainable; no reasons output
  - Used a dummy baseline object in engine.py

v4 IMPROVEMENTS:
  - Feature-based scoring (value type, endpoint, method, content-type)
  - Explainable: returns score + list of reasons
  - Uses real baseline data when available
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from typing import List, Optional
from sqlreconx.core.models import BaselineResult, Candidate


@dataclass
class ScoredCandidate:
    candidate: Candidate
    score: int
    reasons: List[str] = field(default_factory=list)


# High-value parameter names (indicate SQL queries)
HIGH_VALUE_NAMES = {
    "id", "uid", "user_id", "userid", "product_id", "productid",
    "item", "item_id", "order", "order_id", "cat", "category",
    "page", "search", "q", "query", "name", "username", "email",
    "token", "key", "ref", "code", "type", "sort", "filter",
    "slug", "sku", "pid", "cid", "gid", "sid", "num", "no",
    "article_id", "post_id", "thread_id", "message_id", "comment_id",
    "account_id", "profile_id", "report_id", "invoice_id", "customer_id",
}

# Path segments that suggest data retrieval endpoints
HIGH_VALUE_PATHS = {
    "/api/", "/v1/", "/v2/", "/rest/", "/graphql",
    "/item", "/product", "/user", "/order", "/search",
    "/article", "/post", "/comment", "/report", "/invoice",
    "/account", "/profile", "/data", "/record", "/detail",
}

# Numeric pattern (integer or decimal)
RE_NUMERIC = re.compile(r"^\d+(\.\d+)?$")
# UUID pattern
RE_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
# Email pattern
RE_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# Boolean-like values
BOOL_VALUES = {"true", "false", "1", "0", "yes", "no", "on", "off"}


class CandidateScorer:
    def score(
        self,
        candidate: Candidate,
        baseline: Optional[BaselineResult] = None,
        waf_detected: bool = False,
    ) -> ScoredCandidate:
        score = 10
        reasons: List[str] = []

        name = candidate.parameter.lower()
        value = candidate.original_value
        endpoint = candidate.endpoint.lower()
        method = candidate.method.upper()
        location = candidate.location

        # ── Parameter name signals ─────────────────────────────────────
        if name in HIGH_VALUE_NAMES:
            score += 25
            reasons.append(f"+ High-value parameter name: '{name}'")

        if "id" in name and name not in HIGH_VALUE_NAMES:
            score += 12
            reasons.append(f"+ Parameter name contains 'id'")

        if any(x in name for x in ["search", "query", "q", "filter"]):
            score += 10
            reasons.append(f"+ Search/filter parameter (likely used in WHERE clause)")

        # ── Value type signals ─────────────────────────────────────────
        if RE_NUMERIC.match(value):
            score += 20
            reasons.append(f"+ Numeric value (likely WHERE id={value} pattern)")

        elif RE_UUID.match(value):
            score += 15
            reasons.append(f"+ UUID value (likely primary key lookup)")

        elif RE_EMAIL.match(value):
            score += 12
            reasons.append(f"+ Email value (likely WHERE email='...' pattern)")

        elif value.lower() in BOOL_VALUES:
            score += 5
            reasons.append(f"+ Boolean-like value")

        elif len(value) > 50:
            score -= 5
            reasons.append(f"- Long value (less likely to be a DB identifier)")

        # ── Endpoint path signals ──────────────────────────────────────
        for path_seg in HIGH_VALUE_PATHS:
            if path_seg in endpoint:
                score += 10
                reasons.append(f"+ API/data endpoint path: '{path_seg}'")
                break

        # ── Method signals ─────────────────────────────────────────────
        if method == "GET":
            score += 8
            reasons.append("+ GET method (parameters commonly used in WHERE clauses)")
        elif method == "POST":
            score += 5
            reasons.append("+ POST method (form fields may be used in INSERT/UPDATE)")

        # ── Location signals ───────────────────────────────────────────
        if location == "query":
            score += 5
            reasons.append("+ URL query parameter")
        elif location == "json":
            score += 7
            reasons.append("+ JSON body parameter (API endpoint)")
        elif location == "header":
            score += 3
            reasons.append("+ HTTP header (may be logged to DB)")

        # ── Baseline signals ───────────────────────────────────────────
        if baseline:
            if baseline.stable:
                score += 8
                reasons.append("+ Stable baseline (reliable differential testing possible)")
            if baseline.noise_level == "low":
                score += 5
                reasons.append("+ Low endpoint noise level")
            elif baseline.noise_level == "high":
                score -= 10
                reasons.append("- High endpoint noise (boolean/time detection unreliable)")

        # ── WAF penalty ────────────────────────────────────────────────
        if waf_detected:
            score -= 10
            reasons.append("- WAF detected (payloads may be blocked)")

        final_score = max(0, min(score, 100))
        scored = ScoredCandidate(candidate=candidate, score=final_score, reasons=reasons)
        candidate.priority_score = final_score
        candidate.priority_reasons = reasons
        return scored
