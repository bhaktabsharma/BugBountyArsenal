"""SQLAlchemy ORM models backing the SQLite persistence layer.

The original README documented a full schema ("scans / test_cases /
findings / evidence" tables, crash recovery, deduplication, audit trail)
but `database.py` was a stub whose `save_test_case` was `pass`. Nothing was
ever written to disk. This module defines the schema that database.py now
actually uses.

v0.3.0 (Phase 1 — "platform" architecture): adds the candidates / probes /
observations / evidence tables backing the new data model, scan
state-machine columns on `scans` (state, pause_requested, paused_at,
resumed_at, cancelled_at), and a `schema_meta` version marker. See
database.py's `_migrate()` for how an existing v0.2.0 database gets these
new columns/tables added in place — `Base.metadata.create_all` alone only
creates whole new tables, it does not add columns to a table that already
exists, so a plain create_all against an old database file would leave
`candidate_id` (etc.) missing and cause write failures. Nothing here ever
drops or rewrites existing rows.
"""
from datetime import datetime, timezone
import json
from sqlalchemy import String, Integer, DateTime, Text, Boolean, ForeignKey
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

CURRENT_SCHEMA_VERSION = 2


class Base(DeclarativeBase):
    pass


class SchemaMeta(Base):
    __tablename__ = "schema_meta"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    version: Mapped[int] = mapped_column(Integer, default=CURRENT_SCHEMA_VERSION)


class ScanRecord(Base):
    __tablename__ = "scans"

    scan_id: Mapped[str] = mapped_column(String, primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    config_json: Mapped[str] = mapped_column(Text, default="{}")

    # Scan state machine (v0.3.0). `state` holds a ScanState value as a
    # string. `pause_requested` is the cooperative flag the engine checks
    # between candidates — asyncio tasks already in flight are allowed to
    # finish rather than being killed mid-request.
    state: Mapped[str] = mapped_column(String, default="created")
    pause_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    paused_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    resumed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    candidates_json: Mapped[str] = mapped_column(Text, default="[]")

    test_cases: Mapped[list["TestCaseRecord"]] = relationship(back_populates="scan", cascade="all, delete-orphan")


class CandidateRecord(Base):
    __tablename__ = "candidates"

    # Stable, scan-independent identity (see core.models.candidate_identity)
    # — the SAME row is shared/updated across multiple scans that happen to
    # test the same (method, url-shape, parameter, location), which is what
    # lets resume/re-scan link related TestCases together instead of
    # treating every run as unrelated.
    id: Mapped[str] = mapped_column(String, primary_key=True)
    url: Mapped[str] = mapped_column(Text)
    method: Mapped[str] = mapped_column(String, default="GET")
    parameter: Mapped[str] = mapped_column(String)
    location: Mapped[str] = mapped_column(String, default="query")
    priority: Mapped[int] = mapped_column(Integer, default=50)
    param_role: Mapped[str] = mapped_column(String, default="unknown")
    first_seen_scan_id: Mapped[str] = mapped_column(String)
    last_seen_scan_id: Mapped[str] = mapped_column(String)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))


class TestCaseRecord(Base):
    __tablename__ = "test_cases"

    # NOTE: `record_id` (not `id`) is the primary key. TestCase.id is a
    # small integer that restarts at 1 for every new ScanEngine instance
    # (i.e. every scan run) — using it directly as a SQL primary key meant
    # a second scan's test case #1 would silently overwrite the first
    # scan's test case #1 via session.merge(). record_id is scan-scoped
    # ("{scan_id}:{id}") so it stays globally unique across scans.
    record_id: Mapped[str] = mapped_column(String, primary_key=True)
    id: Mapped[int] = mapped_column(Integer)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.scan_id"))
    candidate_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    url: Mapped[str] = mapped_column(Text)
    parameter: Mapped[str] = mapped_column(String)
    location: Mapped[str] = mapped_column(String, default="query")
    state: Mapped[str] = mapped_column(String)
    context: Mapped[str | None] = mapped_column(String, nullable=True)
    payload_used: Mapped[str | None] = mapped_column(Text, nullable=True)
    payloads_tried_json: Mapped[str] = mapped_column(Text, default="[]")
    confidence_score: Mapped[int] = mapped_column(Integer, default=0)
    evidence_json: Mapped[str] = mapped_column(Text, default="{}")
    screenshot_path: Mapped[str | None] = mapped_column(String, nullable=True)
    dedup_key: Mapped[str] = mapped_column(String, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

    scan: Mapped["ScanRecord"] = relationship(back_populates="test_cases")

    def evidence(self) -> dict:
        try:
            return json.loads(self.evidence_json)
        except (json.JSONDecodeError, TypeError):
            return {}


class ProbeRecord(Base):
    __tablename__ = "probes"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    test_case_record_id: Mapped[str] = mapped_column(String, index=True)
    scan_id: Mapped[str] = mapped_column(String, index=True)
    phase: Mapped[str] = mapped_column(String)
    status: Mapped[str] = mapped_column(String, default="completed")
    payload: Mapped[str | None] = mapped_column(Text, nullable=True)
    request_summary: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))


class ObservationRecord(Base):
    __tablename__ = "observations"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    probe_id: Mapped[str] = mapped_column(String, index=True)
    test_case_record_id: Mapped[str] = mapped_column(String, index=True)
    kind: Mapped[str] = mapped_column(String)
    summary: Mapped[str] = mapped_column(Text, default="")
    data_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))


class EvidenceRecord(Base):
    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    test_case_record_id: Mapped[str] = mapped_column(String, index=True)
    candidate_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String)
    detail_json: Mapped[str] = mapped_column(Text, default="{}")
    observation_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))
