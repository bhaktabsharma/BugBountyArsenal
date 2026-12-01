"""Lightweight WAF / blocking-control detection.

The original codebase defined `FindingState.BLOCKED` and a `waf.adaptive`
config flag, but nothing ever set that state or looked for WAF signatures —
a scanner running behind Cloudflare/Akamai/etc. would just silently score
blocked responses as low-confidence findings instead of flagging them as
blocked. This module gives the pipeline something real to check.

Signatures are the well-known, publicly documented response fingerprints
for major WAF/CDN security products — the same class of detection every
recon tool (wafw00f, nuclei, whatweb) ships.
"""
import re
from dataclasses import dataclass
from typing import Optional

BLOCK_STATUS_CODES = {403, 406, 419, 429, 501, 999}

# (name, compiled pattern) — checked against a lowercased blob of
# status/headers/body-snippet.
SIGNATURES: list[tuple[str, "re.Pattern[str]"]] = [
    ("Cloudflare", re.compile(r"cloudflare|cf-ray|attention required.{0,40}cloudflare", re.I)),
    ("Akamai", re.compile(r"akamaighost|akamai", re.I)),
    ("Imperva/Incapsula", re.compile(r"incap_ses|visid_incap|imperva", re.I)),
    ("AWS WAF", re.compile(r"awselb|x-amzn-requestid.{0,80}forbidden|aws waf", re.I)),
    ("F5 BIG-IP ASM", re.compile(r"the requested url was rejected|bigipserver|f5-bigip", re.I)),
    ("Sucuri", re.compile(r"sucuri|x-sucuri-id", re.I)),
    ("ModSecurity", re.compile(r"mod_security|modsecurity|not acceptable.{0,40}mod_security", re.I)),
    ("Barracuda", re.compile(r"barracuda_", re.I)),
    ("Fortinet FortiWeb", re.compile(r"fortiweb|fortigate", re.I)),
    ("Generic block page", re.compile(r"request blocked|access denied.{0,40}(security|firewall)|your request has been blocked", re.I)),
]


@dataclass
class WafSignal:
    detected: bool
    name: Optional[str] = None
    reason: Optional[str] = None


def inspect(status_code: int, headers: dict, body_snippet: str,
            require_signature: bool = False) -> WafSignal:
    """Detect WAF/security-control interference from an HTTP response.

    Args:
        require_signature: When True, only signature-matched WAF responses
            are flagged — the generic status-code heuristic (403/429 etc.)
            is suppressed. Use this for baseline/unmodified requests so that
            a password-protected page that legitimately returns 403 doesn't
            get misidentified as a WAF blocking the scanner.
    """
    header_blob = " ".join(f"{k}:{v}" for k, v in (headers or {}).items()).lower()
    body_blob = (body_snippet or "")[:4000].lower()
    combined = header_blob + " " + body_blob

    for name, pattern in SIGNATURES:
        if pattern.search(combined):
            return WafSignal(detected=True, name=name, reason="signature_match")

    if not require_signature and status_code in BLOCK_STATUS_CODES:
        return WafSignal(detected=True, name="Unknown", reason=f"status_code_{status_code}")

    return WafSignal(detected=False)
