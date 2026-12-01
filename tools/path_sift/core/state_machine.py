"""
core/state_machine.py – State enums for Scan and Candidate objects.
Each candidate progresses through these states during the pipeline.
"""
from enum import Enum


class ScanState(str, Enum):
    CREATED = "created"
    RUNNING = "running"
    PAUSED = "paused"
    CANCELLING = "cancelling"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    FAILED = "failed"


class CandidateState(str, Enum):
    CREATED = "created"
    SCORING = "scoring"
    BASELINE = "baseline"
    WAF_CHECK = "waf_check"
    TESTING = "testing"
    FP_ANALYSIS = "fp_analysis"
    CONFIRMING = "confirming"
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    FALSE_POSITIVE = "false_positive"
    MANUAL_REVIEW = "manual_review"
    SKIPPED = "skipped"
    ERROR = "error"
    COMPLETED = "completed"


class FindingStatus(str, Enum):
    POTENTIAL = "potential"
    HIGH_CONFIDENCE = "high_confidence"
    CONFIRMED = "confirmed"
    NEEDS_MANUAL_REVIEW = "needs_manual_review"
    FALSE_POSITIVE = "false_positive"
    VERIFIED = "verified"


class FindingSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
