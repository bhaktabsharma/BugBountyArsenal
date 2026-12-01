"""
SQLReconX v4.1 — Payload Registry

Now supports:
  - Custom payload injection from a .txt file (--payloads flag)
  - Shared instance pattern: one registry per scan, passed to all detectors
  - Custom payloads are prepended so they run FIRST (operator intent takes priority)
  - get_family() returns custom payloads before built-in payloads
"""
from __future__ import annotations
from typing import List, Optional
from sqlreconx.payloads.families import BASE_PAYLOADS
from sqlreconx.payloads.loader import (
    parse_payload_file, FAMILY_CONTEXT_DEFAULTS, SUPPORTED_FAMILIES
)


class Payload:
    def __init__(
        self,
        id: str,
        family: str,
        payload: str,
        context: str = "generic",
        database: str = "any",
        custom: bool = False,
    ):
        self.id = id
        self.family = family
        self.value = payload
        self.context = context
        self.database = database
        self.custom = custom      # True = loaded from user file

    def __repr__(self):
        tag = " [custom]" if self.custom else ""
        return f"<Payload id={self.id} db={self.database}{tag}>"


class PayloadRegistry:
    """
    Central registry for all payloads — built-in + user-supplied.

    Usage:
        # Standard (built-in payloads only)
        registry = PayloadRegistry()

        # With custom payloads from file
        registry = PayloadRegistry()
        registry.load_file("/path/to/payloads.txt")

        # Pass to detectors
        detector = ErrorBasedDetector(client, config, registry=registry)
    """

    def __init__(self):
        self._builtin: List[Payload] = self._load_builtin()
        self._custom: List[Payload] = []

    def _load_builtin(self) -> List[Payload]:
        payloads = []
        for family, items in BASE_PAYLOADS.items():
            for item in items:
                payloads.append(Payload(
                    id=item["id"],
                    family=family,
                    payload=item["payload"],
                    context=item.get("context", "generic"),
                    database=item.get("database", "any"),
                    custom=False,
                ))
        return payloads

    def load_file(self, path: str) -> int:
        """
        Load custom payloads from a .txt file.
        Returns count of payloads loaded.
        Custom payloads are prepended to results (run before built-ins).
        """
        from structlog import get_logger
        logger = get_logger(__name__)

        entries = parse_payload_file(path)
        loaded = 0
        for i, (family, payload_str) in enumerate(entries):
            context = FAMILY_CONTEXT_DEFAULTS.get(family, "generic")
            self._custom.append(Payload(
                id=f"custom_{family}_{i:04d}",
                family=family,
                payload=payload_str,
                context=context,
                database="any",
                custom=True,
            ))
            loaded += 1

        logger.info("custom_payloads_loaded",
                    file=path, count=loaded,
                    families=list({e[0] for e in entries}))
        return loaded

    def get_family(self, family: str, db_filter: Optional[str] = None) -> List[Payload]:
        """
        Return payloads for a family.
        Custom payloads come FIRST so they run before built-ins.
        """
        custom = [p for p in self._custom if p.family == family]
        builtin = [p for p in self._builtin if p.family == family]

        if db_filter and db_filter.lower() != "any":
            custom  = [p for p in custom  if p.database in ("any", db_filter)]
            builtin = [p for p in builtin if p.database in ("any", db_filter)]

        return custom + builtin

    def get_by_context(self, context: str) -> List[Payload]:
        return [p for p in self._custom + self._builtin if p.context == context]

    def all(self) -> List[Payload]:
        return self._custom + self._builtin

    def custom_only(self) -> List[Payload]:
        return list(self._custom)

    def has_custom(self) -> bool:
        return len(self._custom) > 0

    @property
    def custom_count(self) -> int:
        return len(self._custom)

    @property
    def builtin_count(self) -> int:
        return len(self._builtin)
