from typing import List, Optional
from . import library
from .library import PayloadEntry


class PayloadSelector:
    """Context-aware payload selection.

    v0.2.0: previously this hardcoded three tiny lists and always returned
    exactly the first two entries regardless of context or budget, and the
    `waf` parameter was accepted but never used. It now draws from the full
    payload library, ranks WAF-evasion variants first when requested (or
    when a WAF was already observed on this target), and respects a caller
    supplied budget instead of a hardcoded [:2].

    v0.3.1: added `custom_payloads` support — when a non-empty list of
    custom PayloadEntry objects is supplied (loaded from a --payloads file)
    `select()` returns those instead of the library, so the scanner fires
    exactly what the operator requested. If `custom_payloads` is empty
    or None the behaviour is identical to before.
    """

    def __init__(self, custom_payloads: Optional[List[PayloadEntry]] = None):
        """
        Args:
            custom_payloads: list of PayloadEntry objects loaded from the
                operator's --payloads file, or None / [] to use the built-in
                library (default behaviour).
        """
        self._custom: List[PayloadEntry] = list(custom_payloads) if custom_payloads else []

    @property
    def using_custom(self) -> bool:
        """True when the operator supplied a --payloads file."""
        return bool(self._custom)

    def select(self, context: str, limit: int = 15, waf_evasion: bool = False) -> List[PayloadEntry]:
        # Custom payloads: always return the full list in file order.
        # The operator wrote exactly these payloads — silently truncating
        # them to `limit` would be confusing and unhelpful. WAF-evasion
        # ordering is also skipped because the operator's file already
        # reflects whatever ordering they want.
        if self._custom:
            return list(self._custom)

        # --- default library path, unchanged from v0.2.0 ---
        entries = list(library.BY_CONTEXT.get(context, library.HTML_TEXT))

        if waf_evasion:
            # Pull in the generic evasion set too, since a WAF may be
            # filtering on keywords rather than context.
            entries = entries + [e for e in library.EVASION if e.context in (context, "html_text")]
            # Evasion-tagged entries first.
            entries.sort(key=lambda e: 0 if "waf_evasion" in e.tags else 1)
        else:
            # Prefer simple, high-signal payloads first (fewer false negatives,
            # less noisy against basic filters) before escalating to evasion tricks.
            entries.sort(key=lambda e: 1 if "waf_evasion" in e.tags else 0)

        # De-duplicate while preserving order (evasion pool can overlap with context pool).
        seen = set()
        deduped = []
        for e in entries:
            if e.payload not in seen:
                seen.add(e.payload)
                deduped.append(e)

        return deduped[: max(1, limit)]

    def select_polyglots(self, limit: int = 2) -> List[PayloadEntry]:
        """Used when context identification is uncertain (needs_manual_review).
        When custom payloads are active these are returned instead — the
        operator's list is used for everything."""
        if self._custom:
            return list(self._custom)
        return library.POLYGLOT[: max(1, limit)]

    def select_blind(self, callback_host: str, limit: int = 4) -> List[str]:
        """Return blind-XSS payloads with {callback} filled in with an
        operator-supplied, authorized OOB collaborator host."""
        return [e.payload.replace("{callback}", callback_host) for e in library.BLIND[: max(1, limit)]]
