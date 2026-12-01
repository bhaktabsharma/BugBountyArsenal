from pathlib import Path
import yaml
from pydantic import BaseModel
from typing import Optional


class BrowserConfig(BaseModel):
    enabled: bool = True
    browser: str = "chromium"
    headless: bool = True
    screenshot_on_confirmation: bool = True


class RateLimitConfig(BaseModel):
    global_rps: float = 5
    host_rps: float = 2
    concurrency: int = 3
    browser_concurrency: int = 2


class BudgetsConfig(BaseModel):
    baseline: int = 3          # max baseline attempts (retries on transient failure)
    detection: int = 25        # max payloads tried per parameter — raised from 15 to cover
                               # the full html_text library (20 payloads) without silent truncation
    browser_validation: int = 5  # max payloads tried in-browser per parameter
    confirmation: int = 2      # repeat attempts to check reproducibility


class DetectionConfig(BaseModel):
    reflected: bool = True
    # The following are honestly flagged as not-yet-implemented in this build.
    # Flip to True only once the corresponding detector module is added —
    # see README "Known Limitations".
    stored: bool = False
    dom: bool = False
    blind: bool = False
    mutation: bool = True   # mutation-style payloads ARE included in the payload library


class WAFConfig(BaseModel):
    adaptive: bool = True
    backoff_base_seconds: float = 1.0
    backoff_max_seconds: float = 30.0


class ScannerConfig(BaseModel):
    timeout: int = 10
    retries: int = 2
    verify_tls: bool = True
    user_agent: str = "xss-scanner/0.4.1 (+authorized-security-testing)"
    proxy: Optional[str] = None   # e.g. http://127.0.0.1:8080 to route through Burp/ZAP


class ReportingConfig(BaseModel):
    output_dir: str = "reports"
    formats: list[str] = ["json", "html"]


class AppConfig(BaseModel):
    scanner: ScannerConfig = ScannerConfig()
    browser: BrowserConfig = BrowserConfig()
    rate_limit: RateLimitConfig = RateLimitConfig()
    budgets: BudgetsConfig = BudgetsConfig()
    detection: DetectionConfig = DetectionConfig()
    waf: WAFConfig = WAFConfig()
    reporting: ReportingConfig = ReportingConfig()
    waf_evasion: bool = False   # prefer filter-evasion payload variants when available


def load_config(path: Optional[str] = None) -> AppConfig:
    if path and Path(path).exists():
        with open(path) as f:
            data = yaml.safe_load(f) or {}
        return AppConfig(**data)
    return AppConfig()
