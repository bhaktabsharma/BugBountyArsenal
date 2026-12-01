"""
SQLReconX v4 — Parameter Crawler

v3 IMPROVEMENTS:
  - Returns Candidate objects (not DiscoveredParam)
  - Semantic deduplication built-in
  - Cookie parameter support added
  - Proper endpoint extraction
"""
from __future__ import annotations
import re
from typing import List
from urllib.parse import urlparse

from sqlreconx.core.models import Candidate, CandidateState
from sqlreconx.http.request import ParsedRequest
from sqlreconx.payloads.families import INJECTABLE_HEADERS

HIGH_VALUE = {
    "id", "uid", "user_id", "userid", "product_id", "productid",
    "item", "item_id", "order", "order_id", "cat", "category",
    "page", "search", "q", "query", "name", "username", "email",
    "token", "key", "ref", "code", "type", "sort", "filter",
    "slug", "sku", "pid", "cid", "gid", "sid", "num", "no",
}


class ParamCrawler:
    def discover(
        self,
        parsed: ParsedRequest,
        config,
        scan_id: str = "",
    ) -> List[Candidate]:
        seen = set()
        candidates: List[Candidate] = []

        parsed_url = urlparse(parsed.url if hasattr(parsed, 'url') else str(parsed))
        endpoint = parsed_url.scheme + "://" + parsed_url.netloc + parsed_url.path
        target = endpoint

        def add(name: str, location: str, value: str = "1"):
            key = f"{location}:{name}"
            if key in seen:
                return
            seen.add(key)
            candidates.append(Candidate(
                scan_id=scan_id,
                target=target,
                endpoint=endpoint,
                parameter=name,
                location=location,
                original_value=value,
                method=parsed.method,
                state=CandidateState.DISCOVERED,
            ))

        # GET query parameters
        for name, values in parsed.params.items():
            add(name, "query", values[0] if values else "1")

        # POST form parameters
        for name, value in parsed.post_params.items():
            add(name, "post", value)

        # JSON body keys
        for key in parsed.all_json_keys():
            add(key, "json", "1")

        # XML body tags
        for tag in parsed.all_xml_tags():
            add(tag, "xml", "1")

        # HTTP headers (if enabled)
        if config.detection.header_injection:
            for header in INJECTABLE_HEADERS:
                add(header, "header", "127.0.0.1")

        # Cookie parameters
        if parsed.headers.get("Cookie") or parsed.headers.get("cookie"):
            cookie_str = parsed.headers.get("Cookie", parsed.headers.get("cookie", ""))
            for part in cookie_str.split(";"):
                part = part.strip()
                if "=" in part:
                    k, v = part.split("=", 1)
                    add(k.strip(), "cookie", v.strip())

        # Prioritize: high-value params first, then by location
        def priority(c: Candidate) -> int:
            score = 0
            if c.parameter.lower() in HIGH_VALUE:
                score += 30
            if "id" in c.parameter.lower():
                score += 15
            if c.original_value.isdigit():
                score += 20
            loc_scores = {"query": 10, "post": 8, "json": 9, "cookie": 6, "xml": 5, "header": 3}
            score += loc_scores.get(c.location, 0)
            return score

        candidates.sort(key=priority, reverse=True)
        max_params = config.crawl.max_params
        return candidates[:max_params]
