"""config/loader.py – Scan profiles including Stealth and Enterprise."""
from typing import Dict, Any

PROFILES: Dict[str, Dict[str, Any]] = {
    "passive": {
        "baseline_samples":2,"max_requests_per_candidate":0,"confirmation_attempts":0,
        "enabled_encodings":[],"staged_escalation":False,"strict_confirmation":False,
        "waf_detection":True,"platform_detection":True,"rate_limit_rps":2.0,"timeout":10,
        "retries":1,"backoff_factor":0.5,"jitter":0.1,"traversal_depth":0,
        "min_score_threshold":9999.0,"fp_check_count":0,"concurrency":2,"max_requests":200,
    },
    "fast": {
        "baseline_samples":2,"max_requests_per_candidate":20,"confirmation_attempts":1,
        "enabled_encodings":["plain","url"],"staged_escalation":True,"strict_confirmation":False,
        "waf_detection":True,"platform_detection":True,"rate_limit_rps":10.0,"timeout":10,
        "retries":1,"backoff_factor":0.5,"jitter":0.1,"traversal_depth":6,
        "min_score_threshold":3.0,"fp_check_count":1,"concurrency":10,"max_requests":1000,
    },
    "balanced": {
        "baseline_samples":3,"max_requests_per_candidate":50,"confirmation_attempts":2,
        "enabled_encodings":["plain","url","double_url","mixed"],"staged_escalation":True,
        "strict_confirmation":False,"waf_detection":True,"platform_detection":True,
        "rate_limit_rps":5.0,"timeout":15,"retries":2,"backoff_factor":1.0,"jitter":0.2,
        "traversal_depth":10,"min_score_threshold":2.0,"fp_check_count":2,"concurrency":5,
        "max_requests":2000,
    },
    "thorough": {
        "baseline_samples":5,"max_requests_per_candidate":100,"confirmation_attempts":3,
        "enabled_encodings":["plain","url","double_url","mixed","unicode","mixed_slash","unicode_alt"],
        "staged_escalation":True,"strict_confirmation":True,"waf_detection":True,
        "platform_detection":True,"rate_limit_rps":3.0,"timeout":20,"retries":3,
        "backoff_factor":1.5,"jitter":0.3,"traversal_depth":15,"min_score_threshold":1.0,
        "fp_check_count":3,"concurrency":3,"max_requests":5000,
    },
    "strict": {
        "baseline_samples":5,"max_requests_per_candidate":200,"confirmation_attempts":5,
        "enabled_encodings":["plain","url","double_url","triple_url","mixed","unicode",
                             "mixed_slash","percent","full_url","full_double_url","unicode_alt"],
        "staged_escalation":True,"strict_confirmation":True,"waf_detection":True,
        "platform_detection":True,"rate_limit_rps":2.0,"timeout":30,"retries":3,
        "backoff_factor":2.0,"jitter":0.5,"traversal_depth":15,"min_score_threshold":0.5,
        "fp_check_count":5,"concurrency":2,"max_requests":10000,
    },
    "stealth": {
        # Low-noise: slow, randomized delays, minimal payloads, avoids detection
        "baseline_samples":3,"max_requests_per_candidate":30,"confirmation_attempts":2,
        "enabled_encodings":["plain","url"],"staged_escalation":True,"strict_confirmation":False,
        "waf_detection":True,"platform_detection":True,"rate_limit_rps":0.5,"timeout":30,
        "retries":1,"backoff_factor":3.0,"jitter":2.0,"traversal_depth":6,
        "min_score_threshold":4.0,"fp_check_count":2,"concurrency":1,"max_requests":500,
    },
    "enterprise": {
        # Full coverage: all encodings, all payload families, strict confirmation
        "baseline_samples":5,"max_requests_per_candidate":300,"confirmation_attempts":5,
        "enabled_encodings":["plain","url","double_url","triple_url","mixed","unicode",
                             "mixed_slash","percent","full_url","full_double_url",
                             "unicode_alt","html_entity","dot_encoded","backslash_url"],
        "staged_escalation":True,"strict_confirmation":True,"waf_detection":True,
        "platform_detection":True,"rate_limit_rps":2.0,"timeout":30,"retries":5,
        "backoff_factor":2.0,"jitter":1.0,"traversal_depth":15,"min_score_threshold":0.0,
        "fp_check_count":5,"concurrency":3,"max_requests":50000,
    },
}

def load_config(profile: str = "balanced") -> Dict[str, Any]:
    if profile not in PROFILES:
        raise ValueError(f"Unknown profile '{profile}'. Available: {list(PROFILES.keys())}")
    return dict(PROFILES[profile])
