"""
candidates/dedup.py – Deduplicate candidates before testing.

Two candidates are duplicates if they represent the same logical injection point:
same (host, path, method, param_name, location).
"""
from urllib.parse import urlparse
from models.candidate import Candidate


def deduplicate_candidates(candidates: list[Candidate]) -> list[Candidate]:
    """
    Remove logically duplicate candidates.
    Preserves order, keeps first occurrence.
    """
    seen: set[tuple] = set()
    result: list[Candidate] = []

    for c in candidates:
        parsed = urlparse(c.url)
        key = (
            parsed.netloc,
            parsed.path,
            c.method.upper(),
            c.param_name,
            c.param_location,
        )
        if key not in seen:
            seen.add(key)
            result.append(c)

    return result
