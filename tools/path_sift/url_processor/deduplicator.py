"""
url_processor/deduplicator.py – Memory-efficient URL deduplication.

Uses a hash set of SHA-1 fingerprints instead of storing raw URLs.
This keeps memory usage roughly constant at ~20 bytes per URL seen
regardless of URL length.

Also implements logical deduplication:
  ?page=1&user=admin == ?user=admin&page=1  (same parameters, different order)

Uses two levels:
  Level 1: Full canonical URL hash (exact duplicate)
  Level 2: Structural key hash (same params regardless of order)
"""
import hashlib
from urllib.parse import urlparse, parse_qsl, urlencode

from url_processor.normalizer import normalize_url


def _hash(s: str) -> str:
    """Return a compact SHA-1 hex digest of a string."""
    return hashlib.sha1(s.encode("utf-8", errors="replace")).hexdigest()


def _structural_key(url: str) -> str:
    """
    Build a structural key that is equal for URLs with the same
    (scheme, host, path, param_names) regardless of parameter order or values.
    Used for aggressive deduplication when parameter values don't matter.
    """
    try:
        p = urlparse(url)
        param_names = sorted(
            k.lower()
            for k, _ in parse_qsl(p.query, keep_blank_values=True)
        )
        return f"{p.scheme}://{(p.hostname or '').lower()}{p.path}?[{','.join(param_names)}]"
    except Exception:
        return url


class URLDeduplicator:
    """
    Thread/async-safe URL deduplicator.

    Two-tier deduplication:
      Tier 1: Normalized URL exact match (prevents same URL in different order)
      Tier 2: Structural match (same endpoint + same param names = skip)

    tier2_dedup=True is aggressive — use False if you want to test
    same endpoint with different parameter values.
    """

    def __init__(self, tier2_dedup: bool = True):
        self._tier1: set[str] = set()   # exact canonical URL hashes
        self._tier2: set[str] = set()   # structural key hashes
        self.tier2_dedup = tier2_dedup
        self.total_seen = 0

    def is_duplicate(self, url: str) -> bool:
        """Return True if this URL is logically a duplicate of one already seen."""
        norm = normalize_url(url) or url

        # Tier 1: exact canonical match
        h1 = _hash(norm)
        if h1 in self._tier1:
            return True

        # Tier 2: structural match (same endpoint + param names)
        if self.tier2_dedup:
            h2 = _hash(_structural_key(norm))
            if h2 in self._tier2:
                return True

        return False

    def add(self, url: str) -> None:
        """Register a URL as seen."""
        norm = normalize_url(url) or url
        self._tier1.add(_hash(norm))
        if self.tier2_dedup:
            self._tier2.add(_hash(_structural_key(norm)))
        self.total_seen += 1

    def memory_estimate_bytes(self) -> int:
        """Approximate memory usage in bytes (20 bytes per SHA-1 hash)."""
        return (len(self._tier1) + len(self._tier2)) * 20

    def stats(self) -> dict:
        return {
            "unique_exact": len(self._tier1),
            "unique_structural": len(self._tier2),
            "total_seen": self.total_seen,
            "memory_bytes": self.memory_estimate_bytes(),
        }

    def reset(self) -> None:
        self._tier1.clear()
        self._tier2.clear()
        self.total_seen = 0
