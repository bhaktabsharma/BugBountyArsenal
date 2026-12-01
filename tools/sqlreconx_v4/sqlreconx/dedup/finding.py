"""
SQLReconX v4 — Finding Deduplication

Multiple URLs may expose the same underlying vulnerability.
Deduplicate based on: host, endpoint path, parameter, injection_type.
Keep the highest-confidence finding as canonical; attach others as evidence.
"""
from __future__ import annotations
from typing import List, Dict, Tuple
from urllib.parse import urlparse
from sqlreconx.core.models import Finding


class FindingDeduplicator:
    def deduplicate(self, findings: List[Finding]) -> List[Finding]:
        """
        Group findings by logical key, keep the highest-confidence one.
        """
        groups: Dict[str, List[Finding]] = {}

        for f in findings:
            key = self._logical_key(f)
            groups.setdefault(key, []).append(f)

        deduped: List[Finding] = []
        for group in groups.values():
            # Sort by confidence descending, take the best
            group.sort(key=lambda x: x.confidence, reverse=True)
            best = group[0]

            # Merge evidence from duplicates into the canonical finding
            if len(group) > 1:
                best.evidence["duplicate_instances"] = len(group)
                best.evidence["duplicate_urls"] = [
                    g.target for g in group[1:5]
                ]

            deduped.append(best)

        # Sort final list by confidence descending
        deduped.sort(key=lambda x: x.confidence, reverse=True)
        return deduped

    def _logical_key(self, f: Finding) -> str:
        parsed = urlparse(f.target)
        host = parsed.netloc
        path = parsed.path
        return f"{host}:{path}:{f.parameter}:{f.injection_point}:{f.injection_type}"
