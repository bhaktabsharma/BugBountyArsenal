"""
utils/safe_dict.py – Safe dict conversion that never raises runtime exceptions.

Root cause of "dictionary update sequence element #0 has length X; 2 is required":
  - SQLAlchemy JSON columns return None when field was never set
  - aiohttp CIMultiDictProxy has non-standard iteration
  - Candidate fields that were not initialized before DB save
  - Lists of strings passed where dicts are expected

Every dict() call on external/DB data must go through _safe_dict().
"""
import logging
from typing import Any

logger = logging.getLogger(__name__)


def safe_dict(v: Any, context: str = "") -> dict:
    """
    Safely convert any value to a plain Python dict.

    Handles:
      None          → {}
      dict          → copy of dict
      Mapping       → dict(v.items())   — covers aiohttp CIMultiDictProxy
      list of pairs → dict(v)
      str/int/etc   → {}  (logs a warning)
    """
    if v is None:
        return {}
    if isinstance(v, dict):
        return dict(v)                     # fast path
    if hasattr(v, "items"):
        try:
            return dict(v.items())         # Mapping (aiohttp headers etc.)
        except Exception as exc:
            logger.debug(f"safe_dict items() failed [{context}]: {exc}")
            return {}
    if isinstance(v, (list, tuple)):
        try:
            return dict(v)                 # list of (key, value) pairs
        except (TypeError, ValueError) as exc:
            logger.warning(
                f"safe_dict: cannot convert sequence to dict [{context}]: "
                f"{exc} — value type={type(v).__name__} len={len(v)}"
            )
            return {}
    if isinstance(v, str):
        logger.warning(f"safe_dict: got string instead of dict [{context}]: {v!r:.80}")
        return {}
    logger.debug(f"safe_dict: unknown type {type(v).__name__} [{context}], returning {{}}")
    return {}


def safe_list(v: Any, context: str = "") -> list:
    """Safely convert any value to a list."""
    if v is None:
        return []
    if isinstance(v, list):
        return list(v)
    if isinstance(v, (tuple, set)):
        return list(v)
    logger.debug(f"safe_list: unexpected type {type(v).__name__} [{context}]")
    return []


def safe_str(v: Any, default: str = "") -> str:
    """Return v as a string, or default if None."""
    if v is None:
        return default
    return str(v)
