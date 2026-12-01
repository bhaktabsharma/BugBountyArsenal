"""
SQLReconX v4 — Configuration
FIX v3 bugs:
  - BudgetConfig values are ints (v3 accidentally assigned DetectionConfig object)
  - Added per-stage budgets (baseline, detection, confirmation)
  - Added adaptive rate limiting params
  - Added secret redaction config
  - Added proper profile definitions
"""
from pathlib import Path
from typing import Optional, Literal, List, Dict
import yaml
from pydantic import BaseModel, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class TimeoutConfig(BaseModel):
    connect: float = 5.0
    read: float = 15.0
    write: float = 10.0
    pool: float = 5.0

    @property
    def total(self) -> float:
        return self.connect + self.read


class RateLimitConfig(BaseModel):
    global_rps: float = 5.0          # global requests/sec
    host_rps: float = 2.0            # per-host requests/sec
    concurrency: int = 3             # max concurrent connections
    # Adaptive backoff
    backoff_on_429: bool = True
    backoff_on_5xx: bool = True
    cooldown_seconds: float = 5.0    # pause on repeated errors
    max_backoff_seconds: float = 60.0


class BudgetConfig(BaseModel):
    """
    v4 FIX: These are proper integer request budgets per stage per candidate.
    v3 bug: max_per_param was set to DetectionConfig object.
    """
    baseline_requests: int = 5        # HTTP requests for baseline collection
    detection_requests: int = 20      # HTTP requests per detector run
    confirmation_requests: int = 15   # HTTP requests for confirmation phase
    verification_requests: int = 10   # HTTP requests for DB-specific verification
    global_max_per_candidate: int = 60  # hard cap per candidate


class DetectionConfig(BaseModel):
    error_based: bool = True
    boolean: bool = True
    time_based: bool = True
    union: bool = True
    stacked: bool = True
    oob: bool = False
    second_order: bool = True
    header_injection: bool = True
    json_injection: bool = True
    xml_injection: bool = True
    post_body: bool = True
    # Early-exit: stop testing a candidate after first confirmed hit
    early_exit_on_hit: bool = True


class WAFConfig(BaseModel):
    passive_fingerprint: bool = True
    behavioral_detection: bool = True
    detection_threshold: float = 0.70
    reduce_rps_on_waf: float = 0.5   # multiply rps by this when WAF detected
    skip_header_injection_on_waf: bool = True  # WAF blocks all header payloads → skip to save time


class ReportingConfig(BaseModel):
    formats: List[Literal["json", "csv", "html", "markdown"]] = ["json", "html"]
    output_dir: str = "./reports"
    redact_secrets: bool = True       # redact Authorization, Cookie, token values


class OOBProviderConfig(BaseModel):
    provider: Literal["burp_collaborator", "interactsh", "local", "custom"] = "burp_collaborator"
    burp_collaborator_url: Optional[str] = None
    interactsh_url: Optional[str] = None
    poll_interval: int = 10
    local_port: int = 8888
    correlation_timeout: int = 30


class CrawlConfig(BaseModel):
    enabled: bool = True
    max_params: int = 50
    include_headers: bool = True
    deduplicate: bool = True


class ExtractionConfig(BaseModel):
    enabled: bool = False            # off by default (conservative)
    db_enum: bool = True
    table_enum: bool = True
    column_enum: bool = True
    data_dump: bool = False
    max_rows: int = 10


class FalsePositiveConfig(BaseModel):
    enabled: bool = True
    max_fp_checks: int = 3
    instability_threshold: float = 0.85
    # Require minimum reproducibility ratio before confirming
    min_reproducibility: float = 0.67     # at least 2/3 rounds must reproduce


class ScannerConfig(BaseModel):
    timeouts: TimeoutConfig = TimeoutConfig()
    retries: int = 3
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/125.0 Safari/537.36"
    )
    proxy: Optional[str] = None
    verify_ssl: bool = True
    follow_redirects: bool = False
    cookies: Optional[str] = None
    extra_headers: Optional[str] = None   # JSON string

    rate_limit: RateLimitConfig = RateLimitConfig()
    budgets: BudgetConfig = BudgetConfig()
    detection: DetectionConfig = DetectionConfig()
    waf: WAFConfig = WAFConfig()
    reporting: ReportingConfig = ReportingConfig()
    oob: OOBProviderConfig = OOBProviderConfig()
    crawl: CrawlConfig = CrawlConfig()
    extraction: ExtractionConfig = ExtractionConfig()
    false_positive: FalsePositiveConfig = FalsePositiveConfig()

    profile: str = "conservative"       # passive | conservative | balanced

    @field_validator("proxy")
    @classmethod
    def validate_proxy(cls, v):
        if v and not v.startswith(("http://", "https://", "socks5://")):
            raise ValueError("Proxy must start with http://, https://, or socks5://")
        return v

    @classmethod
    def from_yaml(cls, path: Path) -> "ScannerConfig":
        with open(path) as f:
            data = yaml.safe_load(f) or {}
        return cls(**data)

    @property
    def timeout(self) -> float:
        """Backwards-compat shim for code using config.timeout."""
        return self.timeouts.total


# ── Profile presets ────────────────────────────────────────────────────
PROFILES: Dict[str, dict] = {
    "passive": {
        "rate_limit": {"global_rps": 1.0, "host_rps": 0.5, "concurrency": 1},
        "budgets": {
            "baseline_requests": 3,
            "detection_requests": 5,
            "confirmation_requests": 5,
            "verification_requests": 5,
            "global_max_per_candidate": 20,
        },
        "detection": {
            "error_based": True, "boolean": False, "time_based": False,
            "union": False, "stacked": False, "oob": False,
            "second_order": False, "header_injection": False,
            "json_injection": True, "xml_injection": False, "post_body": True,
        },
    },
    "conservative": {
        "rate_limit": {"global_rps": 5.0, "host_rps": 2.0, "concurrency": 3},
        "budgets": {
            "baseline_requests": 5,
            "detection_requests": 20,
            "confirmation_requests": 15,
            "verification_requests": 10,
            "global_max_per_candidate": 60,
        },
    },
    "balanced": {
        "rate_limit": {"global_rps": 10.0, "host_rps": 4.0, "concurrency": 5},
        "budgets": {
            "baseline_requests": 4,
            "detection_requests": 25,
            "confirmation_requests": 20,
            "verification_requests": 15,
            "global_max_per_candidate": 80,
        },
    },
}


class AppSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SQLRECONX_", env_file=".env", extra="ignore"
    )
    config_path: Path = Path("configs/default.yaml")
    db_path: str = "sqlreconx.db"


def _deep_merge(base: ScannerConfig, overrides: dict) -> ScannerConfig:
    """
    Deep-merge a dict of overrides into a ScannerConfig.
    Nested dicts update sub-models rather than replacing them.
    """
    data = base.model_dump()
    for k, v in overrides.items():
        if isinstance(v, dict) and isinstance(data.get(k), dict):
            data[k] = {**data[k], **v}
        elif v is not None:
            data[k] = v
    return ScannerConfig(**data)


def load_config(profile: str = "conservative", cli_overrides: dict = None) -> ScannerConfig:
    settings = AppSettings()
    try:
        cfg = ScannerConfig.from_yaml(settings.config_path)
    except Exception:
        cfg = ScannerConfig()

    # Apply profile preset with proper deep merge
    preset = PROFILES.get(profile, {})
    if preset:
        cfg = _deep_merge(cfg, preset)

    if cli_overrides:
        filtered = {k: v for k, v in cli_overrides.items() if v is not None}
        if filtered:
            cfg = _deep_merge(cfg, filtered)

    return cfg
