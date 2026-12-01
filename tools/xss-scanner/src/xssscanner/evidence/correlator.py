"""Finding Correlator and Deduplicator.

Multiple TestCase results may represent the same underlying vulnerability:

  10 payload tests
       ↓
  Same endpoint, same parameter, same execution context
       ↓
  One correlated Finding  (not 10 separate ones)

Correlation key = (url_shape, parameter, location, context, xss_type).
Within each group the highest-confidence TestCase becomes the representative;
all others contribute their payloads_tried, evidence, and screenshot paths.

This module is called by the engine's to_findings() method, replacing the
old approach of producing one Finding per TestCase unconditionally.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import List

from ..core.models import TestCase, Finding, FindingState, REPORTABLE_STATES
from ..core.repro import build_curl


def _url_shape(url: str) -> str:
    """Strip the query string from a URL — two requests to the same endpoint
    with different param values are the same vulnerability location."""
    return url.split("?")[0]


def _correlation_key(tc: TestCase) -> str:
    loc = tc.location.value if hasattr(tc.location, "value") else str(tc.location)
    ctx = tc.context or "unknown"
    shape = _url_shape(tc.target.url)
    raw = f"{tc.target.method}|{shape}|{tc.parameter}|{loc}|{ctx}|reflected"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


@dataclass
class FindingGroup:
    key: str
    test_cases: List[TestCase] = field(default_factory=list)

    @property
    def best(self) -> TestCase:
        """The highest-confidence TestCase in this group — used as the
        representative for the correlated Finding."""
        return max(self.test_cases, key=lambda tc: tc.confidence_score)

    @property
    def all_payloads_tried(self) -> List[str]:
        seen, result = set(), []
        for tc in self.test_cases:
            for p in tc.payloads_tried:
                if p not in seen:
                    seen.add(p)
                    result.append(p)
        return result

    @property
    def all_delivered_payloads(self) -> List[str]:
        seen, result = set(), []
        for tc in self.test_cases:
            for p in tc.evidence.get("all_delivered_payloads", []):
                if p not in seen:
                    seen.add(p)
                    result.append(p)
        return result

    @property
    def screenshot_path(self) -> str | None:
        for tc in self.test_cases:
            if tc.screenshot_path:
                return tc.screenshot_path
        return None

    @property
    def merged_evidence(self) -> dict:
        """Merge evidence dicts from all test cases, with the best's values
        taking precedence for scalar fields and lists being union-merged."""
        merged: dict = {}
        for tc in self.test_cases:
            for k, v in tc.evidence.items():
                if k not in merged:
                    merged[k] = v
                elif isinstance(merged[k], list) and isinstance(v, list):
                    seen_items = set(str(i) for i in merged[k])
                    merged[k] = merged[k] + [i for i in v if str(i) not in seen_items]
        # Best's values always win for scalar keys
        for k, v in self.best.evidence.items():
            if not isinstance(v, list):
                merged[k] = v
        # Add correlation metadata
        merged["correlated_test_case_count"] = len(self.test_cases)
        merged["total_payloads_tried"] = len(self.all_payloads_tried)
        merged["total_payloads_delivered"] = len(self.all_delivered_payloads)
        return merged


def correlate(test_cases: List[TestCase], scan_id: str) -> List[Finding]:
    """Group reportable TestCases by correlation key and produce one
    Finding per group.

    Previously: 1 TestCase → 1 Finding (no deduplication).
    Now: N TestCases for the same (endpoint, param, context) → 1 Finding.
    """
    reportable = [tc for tc in test_cases if tc.state in REPORTABLE_STATES]

    groups: dict[str, FindingGroup] = {}
    for tc in reportable:
        key = _correlation_key(tc)
        if key not in groups:
            groups[key] = FindingGroup(key=key)
        groups[key].test_cases.append(tc)

    findings = []
    for i, group in enumerate(groups.values()):
        best = group.best
        loc = best.location.value if hasattr(best.location, "value") else str(best.location)
        evidence = group.merged_evidence
        evidence["all_payloads_tried"] = group.all_payloads_tried
        evidence["all_delivered_payloads"] = group.all_delivered_payloads

        findings.append(Finding(
            id=i + 1,
            scan_id=scan_id,
            candidate_id=best.candidate_id,
            test_case_id=best.id,
            url=best.target.url,
            parameter=best.parameter,
            location=loc,
            xss_type="reflected",
            confidence=best.confidence_score,
            confirmed=(best.state == FindingState.CONFIRMED),
            state=best.state.value,
            context=best.context,
            payload=best.payload_used,
            payloads_tried=group.all_payloads_tried,
            evidence=evidence,
            screenshot_path=group.screenshot_path,
            reproduction_curl=build_curl(best),
            contributing_test_case_ids=[tc.id for tc in group.test_cases],
        ))

    # Sort: confirmed first, then by confidence descending
    findings.sort(key=lambda f: (0 if f.confirmed else 1, -f.confidence))
    return findings
