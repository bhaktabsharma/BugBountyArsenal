"""
SQLReconX v4 — Core Data Models
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from enum import Enum
import uuid


# ─────────────────────────────────────────────
#  Candidate State Machine
# ─────────────────────────────────────────────
class CandidateState(str, Enum):
    DISCOVERED         = "DISCOVERED"
    NORMALIZED         = "NORMALIZED"
    DEDUPLICATED       = "DEDUPLICATED"
    PRIORITIZED        = "PRIORITIZED"
    BASELINED          = "BASELINED"
    DETECTION          = "DETECTION"
    INTERESTING        = "INTERESTING"
    CONFIRMATION       = "CONFIRMATION"
    VERIFICATION       = "VERIFICATION"
    CONFIRMED          = "CONFIRMED"
    HIGH_CONFIDENCE    = "HIGH_CONFIDENCE"
    FALSE_POSITIVE     = "FALSE_POSITIVE"
    UNSTABLE           = "UNSTABLE"
    BLOCKED            = "BLOCKED"
    RATE_LIMITED       = "RATE_LIMITED"
    TIMEOUT            = "TIMEOUT"
    ERROR              = "ERROR"
    NEEDS_MANUAL_REVIEW = "NEEDS_MANUAL_REVIEW"
    SKIPPED            = "SKIPPED"
    COMPLETED          = "COMPLETED"
    FP_ANALYSIS        = "FP_ANALYSIS"
    CONFIRMING         = "CONFIRMING"
    QUEUED             = "QUEUED"
    BASELINING         = "BASELINING"


class FindingStatus(str, Enum):
    NOT_INTERESTING    = "NOT_INTERESTING"
    POTENTIAL          = "POTENTIAL"
    INTERESTING        = "INTERESTING"
    HIGH_CONFIDENCE    = "HIGH_CONFIDENCE"
    CONFIRMED          = "CONFIRMED"
    FALSE_POSITIVE     = "FALSE_POSITIVE"
    NEEDS_MANUAL_REVIEW = "NEEDS_MANUAL_REVIEW"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH     = "high"
    MEDIUM   = "medium"
    LOW      = "low"
    INFO     = "info"


# ─────────────────────────────────────────────
#  Candidate
# ─────────────────────────────────────────────
@dataclass
class Candidate:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    scan_id: str = ""
    target: str = ""
    endpoint: str = ""
    parameter: str = ""
    location: str = "query"      # query | post | json | xml | header | cookie
    original_value: str = ""
    method: str = "GET"
    state: CandidateState = CandidateState.DISCOVERED
    priority_score: int = 0
    priority_reasons: List[str] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def transition(self, new_state: CandidateState, reason: str = "") -> "StateTransition":
        old = self.state
        self.state = new_state
        self.updated_at = datetime.now(timezone.utc).isoformat()
        return StateTransition(
            candidate_id=self.id,
            from_state=old,
            to_state=new_state,
            reason=reason,
        )


@dataclass
class StateTransition:
    candidate_id: str
    from_state: CandidateState
    to_state: CandidateState
    reason: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# ─────────────────────────────────────────────
#  Baseline
# ─────────────────────────────────────────────
@dataclass
class BaselineResult:
    stable: bool
    reason: str = ""
    samples: List[str] = field(default_factory=list)
    status: int = 0
    avg_response_time: float = 0.0
    stdev_response_time: float = 0.0
    normalized_body: str = ""
    body_length_variance: float = 0.0
    similarity_score: float = 1.0      # how similar baseline samples are to each other
    noise_level: str = "low"          # low | medium | high


# ─────────────────────────────────────────────
#  HTTP Evidence
# ─────────────────────────────────────────────
@dataclass
class RequestRecord:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    candidate_id: str = ""
    method: str = ""
    url: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    payload: str = ""
    stage: str = ""    # baseline | detection | confirmation | verification
    sent_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class ResponseRecord:
    request_id: str = ""
    status_code: int = 0
    headers: Dict[str, str] = field(default_factory=dict)
    body_raw: str = ""
    body_normalized: str = ""
    elapsed_s: float = 0.0
    received_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# ─────────────────────────────────────────────
#  Detection
# ─────────────────────────────────────────────
@dataclass
class DetectionResult:
    detector: str
    status: str            # not_interesting | interesting | unstable_target | disabled | error
    confidence: float
    evidence: Dict[str, Any] = field(default_factory=dict)
    payload_used: str = ""
    db_type: str = "unknown"
    requests_made: int = 0


# ─────────────────────────────────────────────
#  False Positive Analysis
# ─────────────────────────────────────────────
@dataclass
class FPAnalysis:
    is_fp: bool
    fp_type: str = ""          # waf_block | rate_limit | instability | cache | session | auth
    confidence: float = 0.0
    evidence: Dict[str, Any] = field(default_factory=dict)
    explanation: str = ""


# ─────────────────────────────────────────────
#  Confirmation
# ─────────────────────────────────────────────
@dataclass
class ConfirmationResult:
    confirmed: bool
    confidence: float
    reproducibility_ratio: float    # 0.0 – 1.0  (rounds confirmed / rounds attempted)
    contributing_factors: List[str] = field(default_factory=list)
    degrading_factors: List[str] = field(default_factory=list)
    evidence: Dict[str, Any] = field(default_factory=dict)
    final_status: FindingStatus = FindingStatus.NOT_INTERESTING


# ─────────────────────────────────────────────
#  Extraction
# ─────────────────────────────────────────────
@dataclass
class ExtractionResult:
    db_version: str = ""
    current_db: str = ""
    current_user: str = ""
    tables: List[str] = field(default_factory=list)
    columns: Dict[str, List[str]] = field(default_factory=dict)
    data_samples: Dict[str, List[Dict]] = field(default_factory=dict)


# ─────────────────────────────────────────────
#  Finding
# ─────────────────────────────────────────────
@dataclass
class Finding:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    scan_id: str = ""
    target: str = ""
    endpoint: str = ""
    parameter: str = ""
    injection_point: str = "query"   # query | post | json | xml | header | cookie | second_order
    injection_type: str = ""         # detector name
    db_type: str = "unknown"
    confidence: float = 0.0
    severity: str = "medium"
    status: FindingStatus = FindingStatus.POTENTIAL
    evidence: Dict[str, Any] = field(default_factory=dict)
    contributing_factors: List[str] = field(default_factory=list)
    degrading_factors: List[str] = field(default_factory=list)
    payload: str = ""
    extraction: Optional[ExtractionResult] = None
    waf_detected: Optional[str] = None
    remediation: str = ""
    technical_detail: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    reproducibility: float = 0.0
    requests_made: int = 0

    def __post_init__(self):
        if not self.remediation:
            self.remediation = self._get_remediation()
        if not self.severity:
            self.severity = self._calc_severity()

    def _calc_severity(self) -> str:
        if self.confidence >= 0.90:
            return Severity.CRITICAL.value
        elif self.confidence >= 0.75:
            return Severity.HIGH.value
        elif self.confidence >= 0.50:
            return Severity.MEDIUM.value
        else:
            return Severity.LOW.value

    def _get_remediation(self) -> str:
        REMEDIATIONS = {
            "error_based":       "Use parameterized queries (prepared statements). Never concatenate user input into SQL strings.",
            "boolean":           "Use parameterized queries. Implement strict input validation and allowlist expected value formats.",
            "time_based":        "Use parameterized queries. Set strict query timeouts at the database layer.",
            "union":             "Use parameterized queries. Apply least-privilege to DB accounts; avoid SELECT * patterns.",
            "stacked":           "Use parameterized queries. Disable stacked/batched queries unless explicitly required.",
            "oob":               "Use parameterized queries. Restrict outbound network access from the database host.",
            "second_order":      "Sanitize data on both write and retrieval. Use parameterized queries throughout the stack.",
            "header_injection":  "Validate all HTTP header values before use in SQL. Never trust client-supplied headers.",
            "json_injection":    "Validate and sanitize all JSON payload fields before building SQL queries.",
            "xml_injection":     "Use parameterized queries for XML-sourced values. Disable external entity processing (XXE).",
            "post_body":         "Use parameterized queries for all POST field values.",
        }
        return REMEDIATIONS.get(
            self.injection_type,
            "Use parameterized queries and comprehensive input validation throughout the application."
        )


# ─────────────────────────────────────────────
#  WAF Event
# ─────────────────────────────────────────────
@dataclass
class WAFEvent:
    scan_id: str = ""
    candidate_id: str = ""
    waf_vendor: str = ""
    confidence: float = 0.0
    detected_via: str = ""
    bypass_tips: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
