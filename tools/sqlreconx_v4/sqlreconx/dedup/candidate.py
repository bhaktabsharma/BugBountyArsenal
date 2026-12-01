"""
SQLReconX v4 — Candidate Deduplication

Recognizes that:
  /page?id=1
  /page?id=2
  /page?id=3
are the same logical candidate: endpoint=/page, param=id

Also deduplicates identical endpoint+param+location combinations.
"""
from __future__ import annotations
from typing import List, Dict
from urllib.parse import urlparse
from sqlreconx.core.models import Candidate


class CandidateDeduplicator:
    def deduplicate(self, candidates: List[Candidate]) -> List[Candidate]:
        """
        Returns deduplicated list. For duplicates, keeps the one with
        original_value that looks most useful (numeric > string > empty).
        """
        seen: Dict[str, Candidate] = {}

        for c in candidates:
            key = self._logical_key(c)
            if key not in seen:
                seen[key] = c
            else:
                # Prefer numeric values (better for testing)
                existing = seen[key]
                if self._value_priority(c.original_value) > self._value_priority(existing.original_value):
                    seen[key] = c

        return list(seen.values())

    def _logical_key(self, c: Candidate) -> str:
        parsed = urlparse(c.target)
        endpoint = parsed.scheme + "://" + parsed.netloc + parsed.path
        return f"{c.method}:{endpoint}:{c.parameter}:{c.location}"

    def _value_priority(self, value: str) -> int:
        if value.isdigit():
            return 3
        if value and value[0].isalpha():
            return 2
        if value:
            return 1
        return 0
