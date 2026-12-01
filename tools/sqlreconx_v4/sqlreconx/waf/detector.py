import re
from typing import Optional, Dict


WAF_SIGNATURES = [
    # Header-based detection
    (r"cloudflare",        "Cloudflare",           "header"),
    (r"cf-ray",            "Cloudflare",           "header"),
    (r"__cfduid",          "Cloudflare",           "header"),
    (r"AWSALB",            "AWS WAF",              "header"),
    (r"AWSALBCORS",        "AWS WAF",              "header"),
    (r"akamai",            "Akamai",               "header"),
    (r"imperva",           "Imperva",              "header"),
    (r"incapsula",         "Imperva Incapsula",    "header"),
    (r"mod_security",      "ModSecurity",          "header"),
    (r"modsecurity",       "ModSecurity",          "header"),
    (r"F5 BIG-IP",         "F5 BIG-IP ASM",        "header"),
    (r"barracuda",         "Barracuda WAF",        "header"),
    (r"fortiweb",          "Fortinet FortiWeb",    "header"),
    (r"sucuri",            "Sucuri WAF",           "header"),
    (r"wordfence",         "Wordfence",            "header"),
    (r"SiteLock",          "SiteLock",             "header"),
    (r"Wallarm",           "Wallarm",              "header"),
    (r"Reblaze",           "Reblaze",              "header"),
    (r"Kona",              "Akamai Kona",          "header"),
    (r"DenyAll",           "DenyAll WAF",          "header"),
    (r"Radware",           "Radware AppWall",      "header"),
    (r"dotDefender",       "dotDefender",          "header"),
    (r"BinarySec",         "BinarySec",            "header"),
    (r"naxsi",             "NAXSI",                "header"),
    (r"OpenResty",         "OpenResty",            "header"),
    # Body-based detection
    (r"Access Denied",     "Generic WAF",          "body"),
    (r"Request Rejected",  "Generic WAF",          "body"),
    (r"Forbidden.*WAF",    "Generic WAF",          "body"),
    (r"detected as attack","Generic WAF",          "body"),
    (r"security violation","Generic WAF",          "body"),
    (r"blocked by",        "Generic WAF",          "body"),
]

WAF_BYPASS_SUGGESTIONS = {
    "Cloudflare":        ["Use URL encoding", "Try case variation", "Insert inline comments /**/", "Use HPP (HTTP Parameter Pollution)"],
    "ModSecurity":       ["Try double URL encoding", "Use alternate comment syntax /*!*/", "Hex encode keywords"],
    "AWS WAF":           ["Try chunked encoding", "Use HPP", "Encode with %0a newlines"],
    "Imperva":           ["Use Unicode normalization", "Try alternate quote styles", "Case variation + inline comments"],
    "F5 BIG-IP ASM":     ["Use alternate HTTP methods", "HPP", "Encode spaces as %09"],
    "Akamai":            ["Try chunked transfer encoding", "Header injection bypass", "Unicode normalization"],
    "Generic WAF":       ["Try URL encoding", "Inline comments", "Case variation"],
}


class WAFDetector:
    @classmethod
    def detect(cls, headers: Dict, body: str = "") -> Optional[Dict]:
        header_str = " ".join(f"{k}: {v}" for k, v in headers.items())

        for pattern, waf, source in WAF_SIGNATURES:
            text = header_str if source == "header" else body
            if re.search(pattern, text, re.IGNORECASE):
                return {
                    "waf": waf,
                    "confidence": 0.85 if source == "header" else 0.70,
                    "detected_via": source,
                    "bypass_tips": WAF_BYPASS_SUGGESTIONS.get(waf, WAF_BYPASS_SUGGESTIONS["Generic WAF"]),
                }

        # Detect 403 / 406 block patterns
        return None

    @classmethod
    def is_blocked(cls, status_code: int, body: str) -> bool:
        """Check if a response looks like a WAF block."""
        if status_code in (403, 406, 429, 503):
            return True
        block_patterns = [
            r"access denied", r"blocked", r"forbidden", r"not allowed",
            r"security policy", r"malicious request",
        ]
        for pat in block_patterns:
            if re.search(pat, body, re.IGNORECASE):
                return True
        return False
