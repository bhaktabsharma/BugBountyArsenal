"""Transformation Analyzer.

Tracks the exact transformation chain a server applies to injected input:

  Original Input
       ↓
  URL Decoding
       ↓
  HTML Decoding
       ↓
  Server Normalization
       ↓
  Observed Output

This structured record then feeds back into payload selection:
  - If the server HTML-entity-encodes < and >, no bare tag payload will fire.
  - If it strips 'script', polyglots that avoid that word should be preferred.
  - If it truncates at N characters, payloads must be shorter than N.
  - If it lowercases everything, case-variation evasion is pointless.

Usage:
    result = await TransformationAnalyzer().analyze(tc, http)
    # result.chain contains the list of detected transformations
    # result.injectable_contexts is a filtered list of contexts still viable
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Transformation:
    kind: str       # html_entity_encode | url_encode | lowercase | strip_tag |
                    # strip_script | truncate | double_encode | js_escape | no_transform
    detail: str     # human-readable description
    evidence: str   # the specific snippet that demonstrated this


@dataclass
class TransformationResult:
    original: str
    observed: str
    chain: list[Transformation] = field(default_factory=list)
    injectable_contexts: list[str] = field(default_factory=list)
    summary: str = ""

    @property
    def breaks_tags(self) -> bool:
        return any(t.kind in ("html_entity_encode", "strip_tag") for t in self.chain)

    @property
    def breaks_scripts(self) -> bool:
        return any(t.kind == "strip_script" for t in self.chain)

    @property
    def truncated(self) -> bool:
        return any(t.kind == "truncate" for t in self.chain)

    @property
    def truncation_limit(self) -> int | None:
        for t in self.chain:
            if t.kind == "truncate":
                try:
                    return int(t.detail.split("≤")[1].strip().split(" ")[0])
                except (IndexError, ValueError):
                    pass
        return None


class TransformationAnalyzer:
    """Injects a structured probe string, observes what comes back,
    and builds a transformation chain from the diff."""

    # Probe string components: each part tests a specific transformation.
    # Parts are chosen to be unlikely to appear in real page content.
    _PROBE_PARTS = {
        "angle_open":  "<",
        "angle_close": ">",
        "double_quote": '"',
        "single_quote": "'",
        "ampersand":   "&",
        "script_word": "script",
        "slash":       "/",
    }

    def build_probe(self, marker: str) -> str:
        """Build a probe that tests multiple transformation dimensions at once."""
        return f'xssm{marker}<"\'&script/xssm{marker}'

    async def analyze(self, original: str, observed: str) -> TransformationResult:
        """Compare original injected value to observed output and build the
        transformation chain. Both strings are the raw text (not HTML).

        This is called after the reflection analyzer has confirmed the
        parameter reflects — the original is the injected marker/probe and
        observed is the substring of the response body where it appeared.
        """
        chain: list[Transformation] = []

        if original not in observed:
            # Not a verbatim match — check for known encodings.
            chain.extend(self._detect_html_entity(original, observed))
            chain.extend(self._detect_url_encoding(original, observed))
            chain.extend(self._detect_js_escaping(original, observed))
            chain.extend(self._detect_double_encoding(original, observed))

        chain.extend(self._detect_stripping(original, observed))
        chain.extend(self._detect_case_change(original, observed))
        trunc = self._detect_truncation(original, observed)
        if trunc:
            chain.append(trunc)

        if not chain:
            chain.append(Transformation("no_transform", "Input reflected verbatim", original))

        injectable = self._viable_contexts(chain)
        summary = self._summarize(chain, injectable)

        return TransformationResult(original=original, observed=observed,
                                     chain=chain, injectable_contexts=injectable,
                                     summary=summary)

    def _detect_html_entity(self, orig: str, obs: str) -> list[Transformation]:
        result = []
        checks = [
            ("<", "&lt;", "html_entity_encode", "< encoded to &lt;"),
            (">", "&gt;", "html_entity_encode", "> encoded to &gt;"),
            ('"', "&quot;", "html_entity_encode", '" encoded to &quot;'),
            ("'", "&#39;", "html_entity_encode", "' encoded to &#39;"),
            ("&", "&amp;", "html_entity_encode", "& encoded to &amp;"),
        ]
        seen = set()
        for char, entity, kind, desc in checks:
            if char in orig and entity in obs and kind not in seen:
                result.append(Transformation(kind, desc, f"{char!r} → {entity!r}"))
                seen.add(kind)
        return result

    def _detect_url_encoding(self, orig: str, obs: str) -> list[Transformation]:
        if re.search(r"%[0-9A-Fa-f]{2}", obs) and "<" in orig and "%3C" in obs.upper():
            return [Transformation("url_encode", "< URL-encoded to %3C", "%3C")]
        return []

    def _detect_double_encoding(self, orig: str, obs: str) -> list[Transformation]:
        if "%253C" in obs.upper():
            return [Transformation("double_encode", "Double URL-encoding detected (%253C)", "%253C")]
        return []

    def _detect_js_escaping(self, orig: str, obs: str) -> list[Transformation]:
        result = []
        if "'" in orig and r"\'" in obs:
            result.append(Transformation("js_escape", "Single-quote JS-escaped to \\'", r"\'"))
        if '"' in orig and r'\"' in obs:
            result.append(Transformation("js_escape", "Double-quote JS-escaped to \\\"", r'\"'))
        if "<" in orig and (r"\x3c" in obs.lower() or r"\u003c" in obs.lower()):
            result.append(Transformation("js_escape", "< escaped to \\x3c or \\u003c",
                                          r"\x3c/\u003c"))
        return result

    def _detect_stripping(self, orig: str, obs: str) -> list[Transformation]:
        result = []
        # Check if key XSS chars were completely removed
        for char, label in [("<", "angle brackets"), ("\"", "double quotes"),
                              ("'", "single quotes"), ("script", "the word 'script'")]:
            if char in orig.lower() and char not in obs.lower():
                result.append(Transformation("strip_tag" if "<" in char else "strip_script",
                                              f"'{char}' stripped from output", char))
        return result

    def _detect_case_change(self, orig: str, obs: str) -> list[Transformation]:
        if orig != obs and orig.lower() == obs.lower() and orig != orig.lower():
            return [Transformation("lowercase", "Input converted to lowercase", orig)]
        if orig != obs and orig.upper() == obs.upper() and orig != orig.upper():
            return [Transformation("uppercase", "Input converted to uppercase", orig)]
        return []

    def _detect_truncation(self, orig: str, obs: str) -> Transformation | None:
        if len(obs) < len(orig) and orig.startswith(obs[:10]):
            limit = len(obs)
            return Transformation("truncate",
                                   f"Input truncated ≤ {limit} characters",
                                   obs[-20:] if len(obs) > 20 else obs)
        return None

    def _viable_contexts(self, chain: list[Transformation]) -> list[str]:
        """Given the transformation chain, return which injection contexts
        are still viable (i.e. could lead to executable XSS)."""
        kinds = {t.kind for t in chain}
        all_contexts = ["html_text", "attribute", "javascript", "url", "css", "html_comment"]

        if "html_entity_encode" in kinds:
            # Entity encoding kills direct tag injection but JavaScript context
            # string-breakout may still work if quotes aren't also encoded.
            viable = []
            quotes_encoded = any("quote" in t.detail.lower() for t in chain
                                  if t.kind == "html_entity_encode")
            if not quotes_encoded:
                viable.extend(["javascript", "css"])
            return viable or []

        if "truncate" in kinds:
            limit = None
            for t in chain:
                if t.kind == "truncate":
                    try:
                        limit = int(t.detail.split("≤")[1].strip().split(" ")[0])
                    except Exception:
                        pass
            if limit and limit < 15:
                return []  # too short for any meaningful payload

        if "no_transform" in kinds:
            return all_contexts

        # Some transforms present but not fully blocking
        viable = list(all_contexts)
        if "strip_tag" in kinds:
            viable = [c for c in viable if c not in ("html_text",)]
        return viable

    def _summarize(self, chain: list[Transformation], viable: list[str]) -> str:
        if not chain or (len(chain) == 1 and chain[0].kind == "no_transform"):
            return "No transformations detected — input reflected verbatim. All contexts viable."
        kinds = [t.kind for t in chain]
        parts = [f"Transforms: {', '.join(kinds)}"]
        if viable:
            parts.append(f"Viable contexts: {', '.join(viable)}")
        else:
            parts.append("No viable injection contexts — all paths blocked by server encoding.")
        return ". ".join(parts)
