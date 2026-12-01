"""false_positive/analyzer.py – Advanced FP analysis with 9+ categories."""
import re
import logging
from dataclasses import dataclass, field
from http_client_pkg.client import HTTPResponse
from models.baseline import Baseline
from lfi.detector import DetectionResult
from waf.detector import is_waf_block

logger = logging.getLogger(__name__)

GENERIC_ERROR_PATTERNS = [
    r"nginx\s+404", r"apache.*404", r"404 not found",
    r"500 internal server error", r"503 service unavailable",
    r"this page.*not found", r"white label error",
    r"error\s+404", r"page not found", r"resource not found",
    r"<title>404</title>", r"<title>500</title>",
]
AUTH_FAILURE_PATTERNS = [
    r"please log in", r"please sign in", r"login required",
    r"authentication required", r"401 unauthorized",
    r"session (expired|invalid|timeout)", r"must be authenticated",
    r"invalid (token|session|credentials)", r"csrf.*mismatch",
]
DYNAMIC_CONTENT_PATTERNS = [
    r'csrf[_-]?token["\']\s*[=:]\s*["\'][A-Za-z0-9+/=_\-]{8,}',
    r'_token["\']\s*[=:]\s*["\'][A-Za-z0-9+/=_\-]{8,}',
    r'nonce=["\']\w{8,}',
    r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}',
    r'"timestamp"\s*:\s*\d{10,13}',
    r'session_id=[A-Za-z0-9]{16,}',
    r'"requestId"\s*:\s*"[A-Za-z0-9\-]{16,}"',
    r'__VIEWSTATE.*value="[A-Za-z0-9+/=]{50,}"',
    r'ga\(.*UA-\d+-\d+', r'gtag\(.*G-\w+',
    r'adsense|doubleclick|googlesyndication',
]
CDN_HEADERS = ["x-cache","cf-cache-status","x-served-by","x-fastly-request-id","x-amz-cf-id"]
REDIRECT_CODES = {301,302,303,307,308}

@dataclass
class FPAnalysis:
    is_fp: bool = False
    fp_type: str = ""
    confidence: float = 0.0
    evidence: list = field(default_factory=list)
    explanation: str = ""
    recommended_action: str = ""

def analyze(result: DetectionResult, resp, baseline: Baseline) -> FPAnalysis:
    """Analyze a DetectionResult for false-positive causes."""
    if result.status == "confirmed" and result.confidence >= 0.90:
        if resp and is_waf_block(resp):
            return FPAnalysis(True,"waf_block",0.80,["WAF on confirmed payload"],
                "WAF content matched signatures.","Manual verification required.")
        return FPAnalysis(False,explanation="High-confidence signature; FP analysis skipped.")
    if resp is None:
        return FPAnalysis(True,"no_response",0.95,[],
            "No response (budget or network).","Check target and budget.")
    body = resp.text
    hl = {k.lower():v.lower() for k,v in resp.headers.items()}
    if is_waf_block(resp):
        return FPAnalysis(True,"waf_block",0.88,[f"HTTP {resp.status}"],
            "WAF block detected.","Manual bypass testing if in scope.")
    if resp.status == 429:
        return FPAnalysis(True,"rate_limited",0.97,["HTTP 429"],
            "Rate limiting.","Reduce rate and retry.")
    for pat in AUTH_FAILURE_PATTERNS:
        if re.search(pat, body, re.IGNORECASE):
            return FPAnalysis(True,"auth_failure",0.82,[pat],
                "Auth failure detected.","Re-authenticate and re-scan.")
    for pat in GENERIC_ERROR_PATTERNS:
        if re.search(pat, body, re.IGNORECASE):
            if result.confidence < 0.65 and result.signal_count < 2:
                baseline_has = any(re.search(pat,s,re.IGNORECASE) for s in (baseline.error_signatures or []))
                if not baseline_has:
                    return FPAnalysis(True,"generic_error",0.65,[pat],
                        "Generic error page.","Manually verify.")
    stability = getattr(baseline,"stability_score",1.0)
    if stability < 0.4 and result.confidence < 0.65:
        return FPAnalysis(True,"unstable_endpoint",0.72,[f"stability={stability:.2f}"],
            "Endpoint unstable in baseline.","Mark for manual review.")
    dyn = [p[:60] for p in DYNAMIC_CONTENT_PATTERNS if re.search(p,body,re.IGNORECASE)]
    if dyn and result.status=="potential" and result.confidence < 0.42:
        return FPAnalysis(True,"dynamic_content",0.62,dyn[:3],
            "Dynamic tokens causing length variation.","Exclude dynamic params and retry.")
    cdn = [f"{h}:{hl[h][:30]}" for h in CDN_HEADERS if h in hl]
    if cdn and result.confidence < 0.45 and stability < 0.7:
        return FPAnalysis(True,"cdn_variation",0.55,cdn,
            "CDN edge serving different cached content.","Add Cache-Control:no-cache and retry.")
    if resp.status in REDIRECT_CODES and result.confidence < 0.60:
        loc = hl.get("location","")
        return FPAnalysis(True,"redirect_change",0.68,[f"→ {loc[:80]}"],
            "Response is a redirect.","Follow redirect and re-test.")
    return FPAnalysis(False,explanation="No false-positive indicators detected.")
