"""
logging_pkg/structured.py – Structured logging with automatic secret redaction.

Provides:
  - JSON log format for machine parsing
  - Console format for human reading
  - Automatic redaction of tokens, passwords, API keys, cookies
  - Scan timeline events with structured metadata
  - Performance metrics logging
"""
import logging
import json
import time
import re
from typing import Any, Optional

# Keys whose values must always be redacted
REDACT_KEYS = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|auth|cookie|session|"
    r"credential|private[_-]key|access[_-]key|bearer|jwt|x-api|"
    r"authorization|set-cookie)",
    re.IGNORECASE,
)

REDACT_VALUE_PATTERNS = [
    re.compile(r"eyJ[A-Za-z0-9+/=]{20,}"),       # JWT tokens
    re.compile(r"AKIA[A-Z0-9]{16}"),              # AWS access key
    re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9+/]{40}(?![A-Za-z0-9])"),  # Generic 40-char secret
]


def redact(value: Any) -> Any:
    """Recursively redact sensitive values from dicts/strings."""
    if isinstance(value, dict):
        return {k: "***REDACTED***" if REDACT_KEYS.search(str(k)) else redact(v)
                for k, v in value.items()}
    if isinstance(value, str):
        for pattern in REDACT_VALUE_PATTERNS:
            value = pattern.sub("***REDACTED***", value)
        return value
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


class JsonFormatter(logging.Formatter):
    """Format log records as single-line JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        log_obj = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        # Add extra fields (scan_id, candidate_id, etc.)
        for key in ("scan_id", "candidate_id", "endpoint", "param", "stage"):
            if hasattr(record, key):
                log_obj[key] = getattr(record, key)

        if record.exc_info:
            log_obj["exception"] = self.formatException(record.exc_info)

        return json.dumps(redact(log_obj))


class ConsoleFormatter(logging.Formatter):
    """Human-readable console formatter with colour."""

    COLORS = {
        "DEBUG":    "\033[90m",   # grey
        "INFO":     "\033[36m",   # cyan
        "WARNING":  "\033[33m",   # yellow
        "ERROR":    "\033[31m",   # red
        "CRITICAL": "\033[1;31m", # bold red
    }
    RESET = "\033[0m"

    def format(self, record: logging.LogRecord) -> str:
        color = self.COLORS.get(record.levelname, "")
        ts = self.formatTime(record, "%H:%M:%S")
        prefix = f"{color}{ts} [{record.levelname[0]}]{self.RESET}"
        msg = record.getMessage()
        extra = ""
        if hasattr(record, "scan_id"):
            extra += f" scan={record.scan_id[:8]}"
        if hasattr(record, "candidate_id"):
            extra += f" cand={record.candidate_id[:8]}"
        return f"{prefix} {record.name.split('.')[-1]}: {msg}{extra}"


def setup_logging(
    verbose: bool = False,
    json_output: bool = False,
    log_file: Optional[str] = None,
) -> None:
    """Configure the root logger for PathSift."""
    level = logging.DEBUG if verbose else logging.INFO
    root = logging.getLogger()
    root.setLevel(level)
    root.handlers.clear()

    # Console handler
    ch = logging.StreamHandler()
    ch.setLevel(level)
    ch.setFormatter(JsonFormatter() if json_output else ConsoleFormatter())
    root.addHandler(ch)

    # File handler (JSON always)
    if log_file:
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(JsonFormatter())
        root.addHandler(fh)

    # Silence noisy third-party libraries
    for lib in ("aiohttp", "asyncio", "sqlalchemy", "urllib3"):
        logging.getLogger(lib).setLevel(logging.WARNING)


class ScanTimeline:
    """Records structured timeline events for a scan session."""

    def __init__(self, scan_id: str):
        self.scan_id = scan_id
        self.events: list[dict] = []
        self._logger = logging.getLogger("pathsift.timeline")

    def event(self, event_type: str, **kwargs) -> None:
        entry = {
            "ts": time.time(),
            "scan_id": self.scan_id,
            "event": event_type,
            **redact(kwargs),
        }
        self.events.append(entry)
        self._logger.info(
            f"[TIMELINE] {event_type}",
            extra={"scan_id": self.scan_id, **kwargs},
        )

    def stage_start(self, stage: int, description: str, candidate_id: str) -> None:
        self.event("stage_start", stage=stage, description=description,
                   candidate_id=candidate_id)

    def stage_end(self, stage: int, results: int, candidate_id: str) -> None:
        self.event("stage_end", stage=stage, result_count=results,
                   candidate_id=candidate_id)

    def finding(self, candidate_id: str, status: str, vuln_type: str,
                confidence: float, param: str) -> None:
        self.event("finding", candidate_id=candidate_id, status=status,
                   vuln_type=vuln_type, confidence=confidence, param=param)

    def rate_limit(self, host: str, backoff: float) -> None:
        self.event("rate_limit", host=host, backoff_seconds=backoff)

    def budget_exhausted(self, candidate_id: str, used: int) -> None:
        self.event("budget_exhausted", candidate_id=candidate_id, requests_used=used)

    def to_json(self) -> str:
        return json.dumps(self.events, indent=2)
