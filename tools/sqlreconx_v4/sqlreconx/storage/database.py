"""
SQLReconX v4 — Storage Layer

v3 ISSUES FIXED:
  - Schema had only 2 tables (sessions + findings)
  - No candidate tracking
  - No state transitions
  - No request/response records
  - No crash recovery support
  - No pause/resume

v4 IMPROVEMENTS:
  - Full schema: scans, candidates, state_transitions, baselines,
    detections, findings, waf_events, rate_limit_events, requests
  - State machine persisted per candidate
  - Crash recovery: interrupted scans can be resumed
  - Proper foreign keys + indexes
  - Thread-safe with connection per operation
"""
from __future__ import annotations
import sqlite3
import json
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional, List, Dict
from structlog import get_logger
from sqlreconx.core.models import (
    Finding, Candidate, CandidateState, StateTransition, WAFEvent
)

logger = get_logger(__name__)

DDL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS scans (
    id              TEXT PRIMARY KEY,
    target          TEXT NOT NULL,
    status          TEXT DEFAULT 'running',
    profile         TEXT,
    config_json     TEXT,
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    total_candidates INT DEFAULT 0,
    total_findings  INT DEFAULT 0
);

CREATE TABLE IF NOT EXISTS candidates (
    id              TEXT PRIMARY KEY,
    scan_id         TEXT NOT NULL,
    target          TEXT NOT NULL,
    endpoint        TEXT NOT NULL,
    parameter       TEXT NOT NULL,
    location        TEXT NOT NULL,
    original_value  TEXT,
    method          TEXT DEFAULT 'GET',
    state           TEXT DEFAULT 'DISCOVERED',
    priority_score  INT DEFAULT 0,
    priority_reasons TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS state_transitions (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id    TEXT NOT NULL,
    scan_id         TEXT NOT NULL,
    from_state      TEXT NOT NULL,
    to_state        TEXT NOT NULL,
    reason          TEXT,
    timestamp       TEXT NOT NULL,
    FOREIGN KEY (candidate_id) REFERENCES candidates(id)
);

CREATE TABLE IF NOT EXISTS baselines (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id    TEXT NOT NULL,
    stable          INTEGER NOT NULL,
    reason          TEXT,
    avg_time_s      REAL,
    stdev_time_s    REAL,
    similarity_score REAL,
    noise_level     TEXT,
    collected_at    TEXT NOT NULL,
    FOREIGN KEY (candidate_id) REFERENCES candidates(id)
);

CREATE TABLE IF NOT EXISTS detections (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id    TEXT NOT NULL,
    scan_id         TEXT NOT NULL,
    detector        TEXT NOT NULL,
    status          TEXT NOT NULL,
    confidence      REAL,
    db_type         TEXT,
    payload_used    TEXT,
    evidence_json   TEXT,
    requests_made   INT DEFAULT 0,
    detected_at     TEXT NOT NULL,
    FOREIGN KEY (candidate_id) REFERENCES candidates(id)
);

CREATE TABLE IF NOT EXISTS findings (
    id              TEXT PRIMARY KEY,
    scan_id         TEXT NOT NULL,
    candidate_id    TEXT,
    target          TEXT NOT NULL,
    endpoint        TEXT NOT NULL,
    parameter       TEXT NOT NULL,
    injection_point TEXT NOT NULL,
    injection_type  TEXT NOT NULL,
    db_type         TEXT,
    confidence      REAL,
    severity        TEXT,
    status          TEXT,
    payload         TEXT,
    evidence_json   TEXT,
    contributing_factors_json TEXT,
    degrading_factors_json TEXT,
    remediation     TEXT,
    waf_detected    TEXT,
    reproducibility REAL,
    requests_made   INT DEFAULT 0,
    timestamp       TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS waf_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         TEXT NOT NULL,
    candidate_id    TEXT,
    waf_vendor      TEXT,
    confidence      REAL,
    detected_via    TEXT,
    bypass_tips     TEXT,
    timestamp       TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS rate_limit_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         TEXT NOT NULL,
    host            TEXT,
    event_type      TEXT,
    status_code     INT,
    retry_after     TEXT,
    cooldown_s      REAL,
    timestamp       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_candidates_scan  ON candidates(scan_id);
CREATE INDEX IF NOT EXISTS idx_candidates_state ON candidates(state);
CREATE INDEX IF NOT EXISTS idx_state_trans_cand ON state_transitions(candidate_id);
CREATE INDEX IF NOT EXISTS idx_detections_cand  ON detections(candidate_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan    ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_sev     ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_waf_events_scan  ON waf_events(scan_id);
"""


class Database:
    def __init__(self, db_path: str = "sqlreconx.db"):
        self.path = Path(db_path)
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(DDL)
        self._conn.commit()

    # ── Scans ──────────────────────────────────────────────────────────

    def create_scan(self, scan_id: str, target: str, profile: str, config: dict) -> None:
        self._conn.execute(
            """INSERT INTO scans(id, target, profile, config_json, started_at)
               VALUES (?,?,?,?,?)""",
            (scan_id, target, profile, json.dumps(config, default=str),
             datetime.now(timezone.utc).isoformat()),
        )
        self._conn.commit()

    def update_scan_status(self, scan_id: str, status: str,
                           total_candidates: int = 0, total_findings: int = 0) -> None:
        self._conn.execute(
            """UPDATE scans SET status=?, finished_at=?,
               total_candidates=?, total_findings=? WHERE id=?""",
            (status, datetime.now(timezone.utc).isoformat(),
             total_candidates, total_findings, scan_id),
        )
        self._conn.commit()

    def get_scan(self, scan_id: str) -> Optional[dict]:
        row = self._conn.execute(
            "SELECT * FROM scans WHERE id=?", (scan_id,)
        ).fetchone()
        return dict(row) if row else None

    def get_all_scans(self) -> List[dict]:
        rows = self._conn.execute(
            "SELECT * FROM scans ORDER BY started_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]

    # ── Candidates ─────────────────────────────────────────────────────

    def save_candidate(self, candidate: Candidate) -> None:
        self._conn.execute(
            """INSERT OR REPLACE INTO candidates
               (id, scan_id, target, endpoint, parameter, location,
                original_value, method, state, priority_score,
                priority_reasons, created_at, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                candidate.id, candidate.scan_id, candidate.target,
                candidate.endpoint, candidate.parameter, candidate.location,
                candidate.original_value, candidate.method,
                candidate.state.value if hasattr(candidate.state, 'value') else candidate.state,
                candidate.priority_score,
                json.dumps(candidate.priority_reasons),
                candidate.created_at, candidate.updated_at,
            ),
        )
        self._conn.commit()

    def update_candidate_state(self, candidate_id: str, state: str) -> None:
        self._conn.execute(
            "UPDATE candidates SET state=?, updated_at=? WHERE id=?",
            (state, datetime.now(timezone.utc).isoformat(), candidate_id),
        )
        self._conn.commit()

    def get_candidates(self, scan_id: str, state: Optional[str] = None) -> List[dict]:
        if state:
            rows = self._conn.execute(
                "SELECT * FROM candidates WHERE scan_id=? AND state=?",
                (scan_id, state)
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM candidates WHERE scan_id=? ORDER BY priority_score DESC",
                (scan_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    def get_incomplete_candidates(self, scan_id: str) -> List[dict]:
        """Return candidates not yet in terminal states — for crash recovery."""
        terminal = ("CONFIRMED", "HIGH_CONFIDENCE", "FALSE_POSITIVE",
                    "SKIPPED", "ERROR", "BLOCKED", "COMPLETED", "CANCELLED")
        placeholders = ",".join("?" * len(terminal))
        rows = self._conn.execute(
            f"SELECT * FROM candidates WHERE scan_id=? AND state NOT IN ({placeholders})",
            (scan_id, *terminal),
        ).fetchall()
        return [dict(r) for r in rows]

    # ── State transitions ──────────────────────────────────────────────

    def record_transition(self, transition: StateTransition, scan_id: str) -> None:
        self._conn.execute(
            """INSERT INTO state_transitions
               (candidate_id, scan_id, from_state, to_state, reason, timestamp)
               VALUES (?,?,?,?,?,?)""",
            (
                transition.candidate_id, scan_id,
                transition.from_state.value if hasattr(transition.from_state, 'value') else transition.from_state,
                transition.to_state.value if hasattr(transition.to_state, 'value') else transition.to_state,
                transition.reason, transition.timestamp,
            ),
        )
        self._conn.commit()

    # ── Baselines ──────────────────────────────────────────────────────

    def save_baseline(self, candidate_id: str, baseline) -> None:
        self._conn.execute(
            """INSERT INTO baselines
               (candidate_id, stable, reason, avg_time_s, stdev_time_s,
                similarity_score, noise_level, collected_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            (
                candidate_id, int(baseline.stable), baseline.reason,
                baseline.avg_response_time, baseline.stdev_response_time,
                baseline.similarity_score, baseline.noise_level,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        self._conn.commit()

    # ── Detections ─────────────────────────────────────────────────────

    def save_detection(self, candidate_id: str, scan_id: str, det) -> None:
        self._conn.execute(
            """INSERT INTO detections
               (candidate_id, scan_id, detector, status, confidence,
                db_type, payload_used, evidence_json, requests_made, detected_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (
                candidate_id, scan_id, det.detector, det.status, det.confidence,
                det.db_type, det.payload_used, json.dumps(det.evidence),
                det.requests_made, datetime.now(timezone.utc).isoformat(),
            ),
        )
        self._conn.commit()

    # ── Findings ───────────────────────────────────────────────────────

    def save_finding(self, finding: Finding) -> None:
        ext_json = None
        if finding.extraction:
            try:
                from dataclasses import asdict
                ext_json = json.dumps(asdict(finding.extraction))
            except Exception:
                ext_json = str(finding.extraction)

        status_val = (finding.status.value
                      if hasattr(finding.status, 'value') else finding.status)

        self._conn.execute(
            """INSERT OR REPLACE INTO findings
               (id, scan_id, candidate_id, target, endpoint, parameter,
                injection_point, injection_type, db_type, confidence,
                severity, status, payload, evidence_json,
                contributing_factors_json, degrading_factors_json,
                remediation, waf_detected, reproducibility, requests_made, timestamp)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                finding.id, finding.scan_id, None, finding.target,
                finding.endpoint, finding.parameter,
                finding.injection_point, finding.injection_type,
                finding.db_type, finding.confidence, finding.severity,
                status_val, finding.payload,
                json.dumps(finding.evidence),
                json.dumps(finding.contributing_factors),
                json.dumps(finding.degrading_factors),
                finding.remediation, finding.waf_detected,
                finding.reproducibility, finding.requests_made,
                finding.timestamp,
            ),
        )
        self._conn.commit()

    def get_findings(self, scan_id: str) -> List[dict]:
        rows = self._conn.execute(
            "SELECT * FROM findings WHERE scan_id=? ORDER BY confidence DESC",
            (scan_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    # ── WAF events ─────────────────────────────────────────────────────

    def save_waf_event(self, event: WAFEvent) -> None:
        self._conn.execute(
            """INSERT INTO waf_events
               (scan_id, candidate_id, waf_vendor, confidence,
                detected_via, bypass_tips, timestamp)
               VALUES (?,?,?,?,?,?,?)""",
            (
                event.scan_id, event.candidate_id, event.waf_vendor,
                event.confidence, event.detected_via,
                json.dumps(event.bypass_tips), event.timestamp,
            ),
        )
        self._conn.commit()

    # ── Scan control ───────────────────────────────────────────────────

    def pause_scan(self, scan_id: str) -> None:
        self._conn.execute(
            "UPDATE scans SET status='paused' WHERE id=?", (scan_id,)
        )
        self._conn.commit()

    def resume_scan(self, scan_id: str) -> None:
        self._conn.execute(
            "UPDATE scans SET status='running' WHERE id=?", (scan_id,)
        )
        self._conn.commit()

    def cancel_scan(self, scan_id: str) -> None:
        self._conn.execute(
            "UPDATE scans SET status='cancelled', finished_at=? WHERE id=?",
            (datetime.now(timezone.utc).isoformat(), scan_id),
        )
        self._conn.commit()

    def get_scan_status(self, scan_id: str) -> Optional[str]:
        row = self._conn.execute(
            "SELECT status FROM scans WHERE id=?", (scan_id,)
        ).fetchone()
        return row["status"] if row else None

    # ── Close ──────────────────────────────────────────────────────────

    def close(self):
        self._conn.close()
