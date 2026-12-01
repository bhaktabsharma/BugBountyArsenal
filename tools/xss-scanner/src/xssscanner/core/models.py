"""Core data models for the XSS Scanner.

Design note (v0.2.0 upgrade): the original models represented one TestCase
per *target URL*, which meant only the first parameter that happened to
reflect ever got tested or reported — a URL like `?q=..&search=..&id=..`
would silently drop two of its three parameters. TestCase is now scoped to
a single (target, parameter, location) triple, and the engine expands a
Target into one TestCase per parameter before running the pipeline.

Design note (v0.3.0 upgrade — Phase 1, "platform" architecture): introduces
a proper Candidate -> TestCase -> Probe -> Observation/Evidence hierarchy
instead of one flat mutable object per parameter:

  Candidate   — a normalized (method, url-shape, parameter, location), with
                a stable identity independent of the *value* currently
                sitting in that parameter and independent of which scan
                found it. `?q=1` and `?q=2` are the same candidate.
  TestCase    — one candidate's pipeline execution *within a given scan*.
                Re-running the same candidate in a later/resumed scan
                produces a second TestCase linked to the same Candidate —
                this is what "a candidate can produce multiple test cases"
                means here, rather than fabricating multiple test cases
                out of a single run.
  Probe       — one discrete HTTP or browser request/action performed
                during a TestCase's run (the baseline request, the
                reflection-marker request, each payload attempt, each
                browser validation attempt, the reproducibility recheck).
  Observation — one raw captured artifact produced by a Probe (an HTTP
                response summary, a browser console event, a DOM
                snapshot, a screenshot). A single Probe can yield several
                Observations (browser probes commonly do).
  Evidence    — an interpreted signal derived from one or more
                Observations (e.g. "reflection confirmed", "breakout
                confirmed", "browser executed", "WAF interference"),
                referencing the Observations that produced it. This is a
                structured, persisted counterpart to the `evidence` dict
                TestCase already carried — the dict remains the fast path
                scoring reads from; Evidence rows are synthesized from it
                at pipeline finalization for audit trail / reporting.

TestCase itself is UNCHANGED in shape from v0.2.0 (all existing code that
reads tc.evidence / tc.state / tc.context keeps working) — this is
additive, not a rename-and-break.
"""
import hashlib
from enum import Enum
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
from datetime import datetime, timezone


class FindingState(str, Enum):
    NEW = "new"
    BASELINED = "baselined"
    REFLECTION_FOUND = "reflection_found"
    CONTEXT_IDENTIFIED = "context_identified"
    PAYLOAD_SELECTED = "payload_selected"
    POTENTIAL_XSS = "potential_xss"
    BROWSER_VALIDATED = "browser_validated"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    BLOCKED = "blocked"
    UNSTABLE = "unstable"
    NEEDS_MANUAL_REVIEW = "needs_manual_review"


# Terminal states where the pipeline stops early WITHOUT running any further steps.
TERMINAL_STATES = (
    FindingState.CONFIRMED,
    FindingState.FALSE_POSITIVE,
    FindingState.BLOCKED,
    FindingState.UNSTABLE,
)

# States that the pipeline normally treats as terminal but where we want
# the scoring step to still run, because a parameter that initially showed
# no reflection might still have evidence that upgrades its confidence
# (e.g. context_detail from a previous partial run). Currently unused but
# reserved for future use in stored/DOM XSS pipelines.
RESCORE_STATES: tuple = ()

# States worth writing into a report (i.e. not "nothing interesting").
REPORTABLE_STATES = (
    FindingState.REFLECTION_FOUND,
    FindingState.CONTEXT_IDENTIFIED,
    FindingState.PAYLOAD_SELECTED,
    FindingState.POTENTIAL_XSS,
    FindingState.BROWSER_VALIDATED,
    FindingState.CONFIRMED,
    FindingState.NEEDS_MANUAL_REVIEW,
    FindingState.BLOCKED,
)


class ParamLocation(str, Enum):
    QUERY = "query"        # URL query string parameter (primary, fully supported incl. browser validation)
    FORM = "form"          # application/x-www-form-urlencoded POST body parameter
    JSON_BODY = "json_body"  # application/json POST body parameter


class ScanState(str, Enum):
    CREATED = "created"
    QUEUED = "queued"
    RUNNING = "running"
    PAUSED = "paused"
    RESUMING = "resuming"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


SCAN_TERMINAL_STATES = (ScanState.COMPLETED, ScanState.FAILED, ScanState.CANCELLED)


class ProbeStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    BLOCKED = "blocked"
    NEEDS_REVIEW = "needs_review"


class ProbePhase(str, Enum):
    BASELINE = "baseline"
    REFLECTION = "reflection"
    PAYLOAD = "payload"
    BROWSER = "browser"
    CONFIRMATION = "confirmation"


class ObservationKind(str, Enum):
    HTTP_RESPONSE = "http_response"
    BROWSER_EXECUTION = "browser_execution"
    BROWSER_SCREENSHOT = "browser_screenshot"


class EvidenceKind(str, Enum):
    REFLECTION = "reflection"
    BREAKOUT = "breakout"
    BROWSER_EXECUTION = "browser_execution"
    REPRODUCIBILITY = "reproducibility"
    WAF_INTERFERENCE = "waf_interference"
    INSTABILITY = "instability"
    CSP = "csp"


class Target(BaseModel):
    """A single scan target as supplied by the user (one URL/request)."""
    url: str
    method: str = "GET"
    headers: Dict[str, str] = Field(default_factory=dict)
    cookies: Dict[str, str] = Field(default_factory=dict)
    body_template: Optional[Dict[str, Any]] = None  # base form/json body; injected param overrides one key
    parameters: List[str] = Field(default_factory=list)   # param names to test (auto-detected if empty)
    location: ParamLocation = ParamLocation.QUERY


def candidate_identity(method: str, url: str, parameter: str, location: "ParamLocation | str") -> str:
    """Stable identity for a Candidate, independent of scan and independent
    of whatever value currently sits in `parameter` — used so `?q=1` and
    `?q=2` are recognised as the same candidate, and so the same candidate
    tested across two different scans (e.g. a resumed scan) can be linked
    together rather than treated as unrelated.
    """
    from urllib.parse import urlparse, urlunparse
    parsed = urlparse(url)
    # Strip query/fragment — the *shape* of the endpoint (scheme+host+path)
    # plus which parameter/location is being tested is the identity; the
    # concrete values in the URL are not.
    shape = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
    loc = location.value if hasattr(location, "value") else str(location)
    raw = f"{method.upper()}|{shape}|{parameter}|{loc}"
    return hashlib.sha256(raw.encode()).hexdigest()[:20]


class Candidate(BaseModel):
    """A normalized (method, url-shape, parameter, location) unit worth
    testing. See module docstring for how this relates to TestCase."""
    id: str
    scan_id: str
    target: Target
    parameter: str
    location: ParamLocation = ParamLocation.QUERY
    priority: int = 50          # 0-100, set by parameter intelligence (Phase 1b); 50 = no signal yet
    param_role: str = "unknown"  # set by parameter intelligence (Phase 1b)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Probe(BaseModel):
    """One discrete HTTP or browser request/action performed while running
    a TestCase."""
    id: str
    test_case_id: int
    scan_id: str
    phase: ProbePhase
    status: ProbeStatus = ProbeStatus.COMPLETED
    payload: Optional[str] = None
    request_summary: str = ""     # e.g. "GET /search?q=<marker>"
    observation_ids: List[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Observation(BaseModel):
    """One raw captured artifact from a Probe."""
    id: str
    probe_id: str
    test_case_id: int
    kind: ObservationKind
    summary: str
    data: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Evidence(BaseModel):
    """An interpreted signal derived from one or more Observations."""
    id: str
    test_case_id: int
    candidate_id: Optional[str] = None
    kind: EvidenceKind
    detail: Dict[str, Any] = Field(default_factory=dict)
    observation_ids: List[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class TestCase(BaseModel):
    """One (target, parameter, location) unit of work as it moves through the pipeline."""
    __test__ = False  # not a pytest test class, just named TestCase in the domain sense

    id: int
    scan_id: str
    candidate_id: Optional[str] = None
    target: Target
    parameter: str
    location: ParamLocation = ParamLocation.QUERY
    marker: str = ""  # unique per-test-case correlation marker, set by the engine

    # Parameter intelligence — copied from the Candidate at engine dispatch time
    param_role: str = "unknown"   # search_query | redirect_url | callback | content_field | etc.
    priority: int = 50            # 0-100

    state: FindingState = FindingState.NEW
    context: Optional[str] = None
    context_detail: Dict[str, Any] = Field(default_factory=dict)
    reflection_evidence: Optional[Dict[str, Any]] = None
    payload_used: Optional[str] = None
    payload_technique: Optional[str] = None
    payloads_tried: List[str] = Field(default_factory=list)
    confidence_score: int = 0
    evidence: Dict[str, Any] = Field(default_factory=dict)
    screenshot_path: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: Optional[datetime] = None

    # Granular sub-records accumulated during the pipeline run (in-memory;
    # persisted by the engine as they're created). Not required for scoring
    # — scoring still reads `evidence`/`context`/etc above — these exist
    # for audit trail and reporting detail.
    probes: List[Probe] = Field(default_factory=list)
    evidence_records: List[Evidence] = Field(default_factory=list)


class Finding(BaseModel):
    id: int
    scan_id: str
    candidate_id: Optional[str] = None
    test_case_id: int
    url: str
    parameter: str
    location: str
    xss_type: str = "reflected"
    confidence: int
    confirmed: bool
    state: str
    context: Optional[str] = None
    payload: Optional[str] = None
    payloads_tried: List[str] = Field(default_factory=list)
    evidence: Dict[str, Any] = Field(default_factory=dict)
    screenshot_path: Optional[str] = None
    reproduction_curl: Optional[str] = None
    contributing_test_case_ids: List[int] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
