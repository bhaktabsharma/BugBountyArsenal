"""Parameter Intelligence Engine.

Classifies URL/body parameters by their likely role based on:
  - Parameter name heuristics
  - Location (query string vs form body vs JSON)
  - HTTP method and content type
  - Endpoint path signals

Each parameter gets a ParamRole and a priority score (0–100).
Higher priority = more likely to be a real XSS sink worth testing first.

This does NOT replace testing — it guides ORDER and depth. Every
parameter still gets tested; this just makes the scanner smarter
about where to spend browser-validation budget first.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from ..core.models import ParamLocation


@dataclass
class ParamIntelligence:
    name: str
    location: ParamLocation
    role: str           # see ROLES below
    priority: int       # 0–100; higher = test earlier / deeper
    signals: list[str]  # human-readable reasons for the classification


# Role labels — kept as plain strings (not an Enum) so they can be stored
# directly in the Candidate model's param_role field without any conversion.
ROLES = {
    "search_query":   "Input fed directly into a search/filter result page",
    "content_field":  "User-generated content (comment, message, name, etc.)",
    "redirect_url":   "URL a redirect or navigation is constructed from",
    "callback":       "JavaScript callback name / function pointer",
    "template":       "Template variable or expression placeholder",
    "identifier":     "Record ID, slug, or lookup key (lower injection risk)",
    "pagination":     "Numeric pagination / offset / limit (very low risk)",
    "unknown":        "No strong signal — test normally",
}

# Regex patterns mapping parameter names to roles and priority boosts.
# The first matching rule wins.
_NAME_RULES: list[tuple[re.Pattern, str, int]] = [
    # High-value: search and content reflection
    (re.compile(r"^(q|query|search|s|keyword|term|kw|find|lookup|filter|text)$", re.I), "search_query", 85),
    (re.compile(r"^(q|query|search|s|keyword|term|filter|text)\[", re.I), "search_query", 85),

    # High-value: user-generated content fields
    (re.compile(r"^(comment|message|msg|body|content|description|desc|note|notes|"
                r"bio|about|title|subject|caption|summary|feedback|review|post|"
                r"reply|response|answer|text|input|data|value|val|name|fname|"
                r"lname|username|nick|handle|label|tag|slug)$", re.I), "content_field", 80),

    # Critical: redirect / navigation sinks
    (re.compile(r"^(url|href|link|return|return_url|returnurl|redirect|redirect_url|"
                r"redirecturl|next|next_url|nexturl|goto|go|forward|forward_url|"
                r"callback_url|dest|destination|location|ref|referer|referrer|"
                r"continue|proceed|target|src|source|from|back|backurl|"
                r"cancel_url|success_url|error_url)$", re.I), "redirect_url", 90),

    # Critical: callback / JSONP sinks
    (re.compile(r"^(callback|cb|jsonp|fn|func|function|handler|on\w+)$", re.I), "callback", 92),

    # High-value: template / rendering contexts
    (re.compile(r"^(template|tpl|view|layout|format|render|theme|style|"
                r"widget|component|partial|block|section)$", re.I), "template", 78),

    # Lower-value: identifiers unlikely to reflect into executable contexts
    (re.compile(r"^(id|uid|uuid|guid|oid|rid|sid|pid|cid|aid|tid|"
                r"item_id|user_id|post_id|page_id|cat_id|tag_id|product_id|"
                r"order_id|session_id|token|nonce|csrf|_token|hash)$", re.I), "identifier", 30),

    # Low-value: numeric pagination
    (re.compile(r"^(page|p|pg|offset|limit|per_page|pagesize|start|end|"
                r"num|count|size|rows|max|min|from|to|skip|take)$", re.I), "pagination", 15),
]

# Endpoint path signals that boost or suppress priority regardless of param name.
_PATH_BOOSTS: list[tuple[re.Pattern, int, str]] = [
    (re.compile(r"/(search|find|lookup|query|results?)/", re.I), +10, "search endpoint path"),
    (re.compile(r"/(comment|post|submit|reply|message|feedback|review)/", re.I), +8, "UGC endpoint path"),
    (re.compile(r"/(redirect|login|oauth|auth|sso|logout)/", re.I), +12, "auth/redirect endpoint path"),
    (re.compile(r"\.(js|css|png|jpg|gif|svg|ico|woff)$", re.I), -30, "static asset path (likely no reflection)"),
    (re.compile(r"/(api|rest|graphql|json|rpc)/", re.I), +5, "API endpoint"),
    (re.compile(r"/admin/", re.I), +5, "admin panel"),
]


def classify(name: str, location: ParamLocation, url: str = "") -> ParamIntelligence:
    """Classify a single parameter and return its role + priority."""
    signals: list[str] = []
    role = "unknown"
    priority = 50  # default: no signal

    # 1. Name-based rules
    for pattern, matched_role, matched_priority in _NAME_RULES:
        if pattern.match(name):
            role = matched_role
            priority = matched_priority
            signals.append(f"name matches '{matched_role}' pattern")
            break

    # 2. Location bonuses
    if location == ParamLocation.QUERY and role in ("search_query", "redirect_url", "callback"):
        priority = min(100, priority + 5)
        signals.append("query string location (higher reflection likelihood)")
    elif location == ParamLocation.JSON_BODY:
        # JSON parameters are slightly less likely to reflect directly into HTML
        priority = max(0, priority - 5)
        signals.append("JSON body location (slightly lower direct-reflection likelihood)")

    # 3. Endpoint path boosts
    path = urlparse(url).path if url else ""
    for pattern, delta, desc in _PATH_BOOSTS:
        if pattern.search(path):
            priority = max(0, min(100, priority + delta))
            signals.append(desc)

    if not signals:
        signals.append("no strong name/path signals — using default priority")

    return ParamIntelligence(name=name, location=location, role=role,
                              priority=priority, signals=signals)


def classify_all(
    names: list[str],
    location: ParamLocation,
    url: str = "",
) -> list[ParamIntelligence]:
    """Classify all parameters for a target and return them sorted by
    descending priority (highest-value parameters first)."""
    results = [classify(n, location, url) for n in names]
    results.sort(key=lambda r: r.priority, reverse=True)
    return results
