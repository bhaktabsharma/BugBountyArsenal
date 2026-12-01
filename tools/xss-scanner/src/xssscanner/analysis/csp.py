"""CSP (Content Security Policy) Analyzer.

Parses CSP response headers and determines which directives are present,
whether they contain common misconfigurations, and how they influence the
exploitability of a detected XSS vulnerability.

Design principles:
  - CSP present ≠ XSS impossible (unsafe-inline, bypass gadgets, missing directives)
  - CSP absent ≠ XSS confirmed (defense-in-depth measure only)
  - Never suppress a finding solely because a CSP header is present
  - Never upgrade a finding solely because CSP is absent

The result is surfaced in the HTML report and in evidence so the tester
can make an informed judgment about real-world exploitability.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class CspAnalysis:
    present: bool
    raw_header: str = ""
    directives: dict[str, list[str]] = field(default_factory=dict)
    issues: list[str] = field(default_factory=list)      # weaknesses / bypasses
    strengths: list[str] = field(default_factory=list)   # meaningful restrictions
    exploitability_note: str = ""
    score_modifier: int = 0   # negative = CSP limits exploitability (applied to confidence)


def analyze(headers: dict[str, str]) -> CspAnalysis:
    """Parse the Content-Security-Policy header from a response header dict.

    Headers dict may use any case for the key — uses case-insensitive lookup.
    Returns CspAnalysis(present=False) when no CSP is found.
    """
    csp_raw = ""
    for k, v in (headers or {}).items():
        if k.lower() in ("content-security-policy", "x-content-security-policy",
                          "x-webkit-csp"):
            csp_raw = v
            break

    if not csp_raw.strip():
        return CspAnalysis(
            present=False,
            exploitability_note="No CSP header present — no browser-level XSS mitigation in place.",
        )

    directives = _parse_directives(csp_raw)
    issues = _find_issues(directives)
    strengths = _find_strengths(directives)
    note, modifier = _exploitability_note(directives, issues, strengths)

    return CspAnalysis(
        present=True,
        raw_header=csp_raw,
        directives=directives,
        issues=issues,
        strengths=strengths,
        exploitability_note=note,
        score_modifier=modifier,
    )


def _parse_directives(csp: str) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for part in csp.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        values = [t.lower() for t in tokens[1:]]
        result[name] = values
    return result


def _effective_script_src(d: dict[str, list[str]]) -> list[str]:
    """script-src falls back to default-src when absent."""
    return d.get("script-src") or d.get("default-src") or []


def _find_issues(d: dict[str, list[str]]) -> list[str]:
    issues = []
    script_src = _effective_script_src(d)

    if "'unsafe-inline'" in script_src:
        issues.append("unsafe-inline in script-src — inline <script> and event handlers execute freely")
    if "'unsafe-eval'" in script_src:
        issues.append("unsafe-eval in script-src — eval(), setTimeout(string), etc. are unrestricted")

    # Check for wildcard host sources
    if any(v in ("*", "http://*", "https://*") for v in script_src):
        issues.append("Wildcard host in script-src — attacker can load script from any host")

    # Check for data: URIs
    if "data:" in script_src:
        issues.append("data: URI allowed in script-src — can be used to load inline scripts")

    # Nonce present but unsafe-inline also present — nonce is bypassed
    has_nonce = any(v.startswith("'nonce-") for v in script_src)
    if has_nonce and "'unsafe-inline'" in script_src:
        issues.append("Both nonce and unsafe-inline present — unsafe-inline takes precedence (nonce is ineffective)")

    # script-src missing and default-src is permissive
    if "script-src" not in d and "default-src" in d:
        default = d["default-src"]
        if "'unsafe-inline'" in default:
            issues.append("script-src absent — falls back to default-src which includes unsafe-inline")

    # No object-src restriction
    if "object-src" not in d and "'none'" not in _effective_script_src(d):
        issues.append("object-src not set — <object>/<embed>/<applet> tags unrestricted")

    # base-uri missing allows base tag injection
    if "base-uri" not in d:
        issues.append("base-uri not set — <base href> injection can redirect relative script loads")

    return issues


def _find_strengths(d: dict[str, list[str]]) -> list[str]:
    strengths = []
    script_src = _effective_script_src(d)

    has_nonce = any(v.startswith("'nonce-") for v in script_src)
    has_hash = any(re.match(r"'(sha256|sha384|sha512)-", v) for v in script_src)
    has_strict_dynamic = "'strict-dynamic'" in script_src

    if has_nonce and "'unsafe-inline'" not in script_src:
        strengths.append("Nonce-based script-src without unsafe-inline — inline scripts require a valid nonce")
    if has_hash:
        strengths.append("Hash-based script-src — only scripts matching a specific hash execute")
    if has_strict_dynamic:
        strengths.append("strict-dynamic — propagates trust to dynamically loaded scripts only if nonce/hash present")
    if "'none'" in (d.get("object-src") or []):
        strengths.append("object-src 'none' — plugin-based execution vectors blocked")
    if "'none'" in (d.get("base-uri") or []) or "'self'" in (d.get("base-uri") or []):
        strengths.append("base-uri restricted — base tag injection mitigated")

    return strengths


def _exploitability_note(
    d: dict[str, list[str]], issues: list[str], strengths: list[str]
) -> tuple[str, int]:
    script_src = _effective_script_src(d)
    has_inline = "'unsafe-inline'" in script_src

    if not issues:
        # Strict policy — XSS may still be possible via gadgets but is harder
        note = (
            "CSP appears reasonably strict. Inline script execution requires "
            "a nonce or hash match. XSS gadget chains (e.g. JSONP endpoints, "
            "Angular/Vue templates) may still allow bypass — manual review needed."
        )
        return note, -10   # modest score reduction — not zero-risk

    if has_inline:
        note = (
            "CSP is present but unsafe-inline is allowed — inline event handlers "
            "and <script> blocks execute freely. This CSP provides minimal XSS "
            "protection for reflected/stored XSS. Stored XSS with an external "
            "script src would be blocked unless the attacker can host on an "
            "allowed origin."
        )
        return note, 0   # unsafe-inline = CSP doesn't restrict inline execution

    note = (
        f"CSP is present with {len(issues)} issue(s): {'; '.join(issues[:2])}. "
        "Exploitability depends on the attacker's ability to leverage these weaknesses."
    )
    return note, -5
