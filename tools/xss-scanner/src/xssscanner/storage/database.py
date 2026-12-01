import hashlib
import json
import logging
from datetime import datetime, timezone
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from ..core.models import TestCase, Candidate, Probe, Observation, Evidence, ScanState
from .models_orm import (
    Base, ScanRecord, TestCaseRecord, CandidateRecord, ProbeRecord,
    ObservationRecord, EvidenceRecord, CURRENT_SCHEMA_VERSION,
)

logger = logging.getLogger(__name__)


def _dedup_key(url: str, parameter: str, location: str) -> str:
    return hashlib.sha256(f"{url}|{parameter}|{location}".encode()).hexdigest()[:16]


# Columns added after the initial v0.2.0 schema. Each entry is
# (table, column, ddl_type_and_default) — applied with `ALTER TABLE ADD
# COLUMN`, which SQLite supports for simple column additions. Wrapped in
# try/except per-statement in `_migrate()` so re-running it (every startup)
# against an already-migrated database is a safe no-op, and so a partially
# up-to-date database (e.g. interrupted mid-migration) still converges.
_MIGRATIONS_V2 = [
    ("scans", "state", "TEXT DEFAULT 'completed'"),
    ("scans", "pause_requested", "BOOLEAN DEFAULT 0"),
    ("scans", "paused_at", "DATETIME"),
    ("scans", "resumed_at", "DATETIME"),
    ("scans", "cancelled_at", "DATETIME"),
    ("scans", "candidates_json", "TEXT DEFAULT '[]'"),
    ("test_cases", "candidate_id", "TEXT"),
    ("test_cases", "payloads_tried_json", "TEXT DEFAULT '[]'"),
]


class Database:
    """SQLite-backed persistence.

    v0.2.0: the original `save_test_case` was a no-op ("In production,
    persist to DB using ORM models. pass") despite the README describing a
    full schema with crash recovery and deduplication. This is that
    implementation.

    v0.3.0: adds the Candidate/Probe/Observation/Evidence tables, a real
    scan state machine (CREATED -> RUNNING -> PAUSED/COMPLETED/FAILED/
    CANCELLED), and a migration routine so an existing v0.2.0
    `scan_results.db` gets the new columns/tables added in place -- never
    dropped or rewritten.
    """

    def __init__(self, db_url: str = "sqlite+aiosqlite:///scan_results.db"):
        self.engine = create_async_engine(db_url, echo=False)
        self.session_factory = async_sessionmaker(self.engine, expire_on_commit=False)
        self._initialized = False

    async def init(self):
        if self._initialized:
            return
        async with self.engine.begin() as conn:
            # WAL mode lets a `pause`/`status`/`cancel` invocation (a
            # separate OS process) read and write the same database file
            # concurrently with a scan that's actively running, instead of
            # hitting "database is locked".
            await conn.execute(text("PRAGMA journal_mode=WAL"))
            await conn.run_sync(Base.metadata.create_all)
            await self._migrate(conn)
        self._initialized = True

    async def _migrate(self, conn):
        for table, column, ddl in _MIGRATIONS_V2:
            try:
                await conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}"))
            except Exception:
                pass  # column already exists -- migration already applied, nothing to do

        result = await conn.execute(text("SELECT version FROM schema_meta WHERE id = 1"))
        row = result.first()
        if row is None:
            await conn.execute(text(
                f"INSERT OR IGNORE INTO schema_meta (id, version) VALUES (1, {CURRENT_SCHEMA_VERSION})"
            ))
        elif row[0] < CURRENT_SCHEMA_VERSION:
            await conn.execute(text(
                f"UPDATE schema_meta SET version = {CURRENT_SCHEMA_VERSION} WHERE id = 1"
            ))

    # ---- scan lifecycle / state machine --------------------------------

    async def start_scan(self, scan_id: str, config_dict: dict | None = None):
        await self.init()
        async with self.session_factory() as session:
            existing = await session.get(ScanRecord, scan_id)
            if existing:
                return
            session.add(ScanRecord(
                scan_id=scan_id, config_json=json.dumps(config_dict or {}),
                state=ScanState.RUNNING.value,
            ))
            await session.commit()

    async def set_scan_candidates(self, scan_id: str, candidates: list[Candidate]):
        """Snapshot the resolved candidate list for a scan, used by resume
        to know the full intended workload versus what's already done.
        Stores the *full* Target (headers/cookies/body_template included,
        not just the URL) so a `resume` invocation from a separate process
        can reconstruct exactly what to send without the user re-passing
        every original flag."""
        await self.init()
        snapshot = [
            {"candidate_id": c.id, "target": c.target.model_dump(mode="json"),
             "parameter": c.parameter,
             "location": c.location.value if hasattr(c.location, "value") else c.location}
            for c in candidates
        ]
        async with self.session_factory() as session:
            record = await session.get(ScanRecord, scan_id)
            if record:
                record.candidates_json = json.dumps(snapshot)
                await session.commit()

    async def get_scan_candidates(self, scan_id: str) -> list[dict]:
        await self.init()
        async with self.session_factory() as session:
            record = await session.get(ScanRecord, scan_id)
            if not record or not record.candidates_json:
                return []
            try:
                return json.loads(record.candidates_json)
            except json.JSONDecodeError:
                return []

    async def get_completed_candidate_ids(self, scan_id: str) -> set[str]:
        """Candidates that already have a persisted TestCase result for this
        scan -- used to compute the pending subset on resume."""
        await self.init()
        async with self.session_factory() as session:
            result = await session.execute(
                select(TestCaseRecord.candidate_id).where(
                    TestCaseRecord.scan_id == scan_id, TestCaseRecord.candidate_id.is_not(None)
                )
            )
            return {row[0] for row in result.all() if row[0]}

    async def set_scan_state(self, scan_id: str, state: ScanState):
        await self.init()
        async with self.session_factory() as session:
            record = await session.get(ScanRecord, scan_id)
            if not record:
                return
            record.state = state.value
            now = datetime.now(timezone.utc)
            if state == ScanState.PAUSED:
                record.paused_at = now
            elif state == ScanState.RUNNING and record.resumed_at is None and record.paused_at is not None:
                record.resumed_at = now
            elif state == ScanState.CANCELLED:
                record.cancelled_at = now
            await session.commit()

    async def request_pause(self, scan_id: str) -> bool:
        """Called by a separate `xss-scanner pause` invocation. Returns
        False if the scan doesn't exist or is already in a terminal state."""
        await self.init()
        async with self.session_factory() as session:
            record = await session.get(ScanRecord, scan_id)
            if not record or record.state in (ScanState.COMPLETED.value, ScanState.FAILED.value,
                                               ScanState.CANCELLED.value):
                return False
            record.pause_requested = True
            await session.commit()
            return True

    async def request_cancel(self, scan_id: str) -> bool:
        await self.init()
        async with self.session_factory() as session:
            record = await session.get(ScanRecord, scan_id)
            if not record or record.state in (ScanState.COMPLETED.value, ScanState.FAILED.value,
                                               ScanState.CANCELLED.value):
                return False
            record.pause_requested = True  # reuse the same cooperative stop signal
            record.state = ScanState.CANCELLED.value
            record.cancelled_at = datetime.now(timezone.utc)
            await session.commit()
            return True

    async def is_pause_requested(self, scan_id: str) -> bool:
        await self.init()
        async with self.session_factory() as session:
            record = await session.get(ScanRecord, scan_id)
            return bool(record and record.pause_requested)

    async def clear_pause_flag(self, scan_id: str):
        await self.init()
        async with self.session_factory() as session:
            record = await session.get(ScanRecord, scan_id)
            if record:
                record.pause_requested = False
                await session.commit()

    async def get_scan_status(self, scan_id: str) -> dict | None:
        await self.init()
        async with self.session_factory() as session:
            record = await session.get(ScanRecord, scan_id)
            if not record:
                return None
            result = await session.execute(
                select(TestCaseRecord.state).where(TestCaseRecord.scan_id == scan_id)
            )
            states = [row[0] for row in result.all()]
            total_candidates = len(json.loads(record.candidates_json or "[]"))
            return {
                "scan_id": scan_id,
                "state": record.state,
                "started_at": record.started_at.isoformat() if record.started_at else None,
                "finished_at": record.finished_at.isoformat() if record.finished_at else None,
                "paused_at": record.paused_at.isoformat() if record.paused_at else None,
                "candidates_total": total_candidates,
                "test_cases_completed": len(states),
                "test_cases_pending": max(0, total_candidates - len(states)),
                "state_breakdown": {s: states.count(s) for s in set(states)},
            }

    async def get_scan_config(self, scan_id: str) -> dict | None:
        await self.init()
        async with self.session_factory() as session:
            record = await session.get(ScanRecord, scan_id)
            if not record or not record.config_json:
                return None
            try:
                return json.loads(record.config_json)
            except json.JSONDecodeError:
                return None

    async def finish_scan(self, scan_id: str, state: ScanState = ScanState.COMPLETED):
        async with self.session_factory() as session:
            record = await session.get(ScanRecord, scan_id)
            if record:
                record.finished_at = datetime.now(timezone.utc)
                record.state = state.value
                await session.commit()

    # ---- candidates ------------------------------------------------------

    async def upsert_candidate(self, candidate: Candidate):
        await self.init()
        location = candidate.location.value if hasattr(candidate.location, "value") else str(candidate.location)
        async with self.session_factory() as session:
            existing = await session.get(CandidateRecord, candidate.id)
            now = datetime.now(timezone.utc)
            if existing:
                existing.url = candidate.target.url
                existing.last_seen_scan_id = candidate.scan_id
                existing.priority = candidate.priority
                existing.param_role = candidate.param_role
                existing.updated_at = now
            else:
                session.add(CandidateRecord(
                    id=candidate.id, url=candidate.target.url, method=candidate.target.method,
                    parameter=candidate.parameter, location=location,
                    priority=candidate.priority, param_role=candidate.param_role,
                    first_seen_scan_id=candidate.scan_id, last_seen_scan_id=candidate.scan_id,
                    created_at=now, updated_at=now,
                ))
            await session.commit()

    # ---- test cases / probes / observations / evidence -------------------

    async def save_test_case(self, tc: TestCase):
        await self.init()
        location = tc.location.value if hasattr(tc.location, "value") else str(tc.location)
        dedup = _dedup_key(tc.target.url, tc.parameter, location)
        async with self.session_factory() as session:
            record = TestCaseRecord(
                record_id=f"{tc.scan_id}:{tc.id}",
                id=tc.id,
                scan_id=tc.scan_id,
                candidate_id=tc.candidate_id,
                url=tc.target.url,
                parameter=tc.parameter,
                location=location,
                state=tc.state.value if hasattr(tc.state, "value") else str(tc.state),
                context=tc.context,
                payload_used=tc.payload_used,
                payloads_tried_json=json.dumps(_json_safe(tc.payloads_tried)),
                confidence_score=tc.confidence_score,
                evidence_json=json.dumps(_json_safe(tc.evidence)),
                screenshot_path=tc.screenshot_path,
                dedup_key=dedup,
            )
            # merge() so re-saving the same primary key (e.g. a re-run scan
            # id reused by mistake) updates rather than raises a PK conflict
            await session.merge(record)
            await session.commit()
        logger.debug(f"Persisted test case {tc.id} ({tc.parameter}) state={tc.state}")

    async def save_probe(self, probe: Probe):
        await self.init()
        async with self.session_factory() as session:
            await session.merge(ProbeRecord(
                id=probe.id, test_case_record_id=f"{probe.scan_id}:{probe.test_case_id}",
                scan_id=probe.scan_id, phase=probe.phase.value, status=probe.status.value,
                payload=probe.payload, request_summary=probe.request_summary,
            ))
            await session.commit()

    async def save_observation(self, obs: Observation, scan_id: str):
        await self.init()
        async with self.session_factory() as session:
            await session.merge(ObservationRecord(
                id=obs.id, probe_id=obs.probe_id,
                test_case_record_id=f"{scan_id}:{obs.test_case_id}",
                kind=obs.kind.value, summary=obs.summary,
                data_json=json.dumps(_json_safe(obs.data)),
            ))
            await session.commit()

    async def save_evidence(self, ev: Evidence, scan_id: str):
        await self.init()
        async with self.session_factory() as session:
            await session.merge(EvidenceRecord(
                id=ev.id, test_case_record_id=f"{scan_id}:{ev.test_case_id}",
                candidate_id=ev.candidate_id, kind=ev.kind.value,
                detail_json=json.dumps(_json_safe(ev.detail)),
                observation_ids_json=json.dumps(ev.observation_ids),
            ))
            await session.commit()

    async def already_tested(self, url: str, parameter: str, location: str = "query") -> bool:
        """Used for crash-recovery resume: skip a (url, parameter, location)
        combination that already has a saved result."""
        await self.init()
        dedup = _dedup_key(url, parameter, location)
        async with self.session_factory() as session:
            result = await session.execute(
                select(TestCaseRecord.id).where(TestCaseRecord.dedup_key == dedup)
            )
            return result.first() is not None

    async def load_test_cases_for_scan(self, scan_id: str) -> list[TestCase]:
        """Reconstructs TestCase objects from persisted rows — used by the
        `status`/`report`/`export` CLI subcommands, which run as a separate
        process after (or during) a scan and have no in-memory state from
        the run itself. The full Target (headers/cookies/body_template) is
        recovered by joining back to the scan's candidate snapshot; a
        TestCase row whose candidate_id doesn't match anything in the
        snapshot (e.g. a pre-v0.3.0 row) falls back to a bare Target built
        from just the stored URL.
        """
        await self.init()
        from .models_orm import TestCaseRecord as _TCR
        snapshot = {c["candidate_id"]: c for c in await self.get_scan_candidates(scan_id)}

        async with self.session_factory() as session:
            result = await session.execute(select(_TCR).where(_TCR.scan_id == scan_id))
            rows = result.scalars().all()

        test_cases = []
        for row in rows:
            cand = snapshot.get(row.candidate_id)
            if cand:
                from ..core.models import Target as _Target
                target = _Target(**cand["target"])
            else:
                from ..core.models import Target as _Target
                target = _Target(url=row.url)
            evidence = row.evidence()
            try:
                payloads_tried = json.loads(row.payloads_tried_json or "[]")
            except json.JSONDecodeError:
                payloads_tried = []
            test_cases.append(TestCase(
                id=row.id, scan_id=row.scan_id, candidate_id=row.candidate_id, target=target,
                parameter=row.parameter, location=row.location, state=row.state, context=row.context,
                payload_used=row.payload_used, confidence_score=row.confidence_score,
                evidence=evidence, payloads_tried=payloads_tried,
                screenshot_path=row.screenshot_path, created_at=row.created_at,
            ))
        return test_cases

    async def close(self):
        await self.engine.dispose()


def _json_safe(obj):
    """Evidence dicts can contain non-JSON-serializable values (e.g. httpx
    Headers objects slipping in); coerce anything odd to a string rather
    than let json.dumps raise mid-scan."""
    try:
        json.dumps(obj)
        return obj
    except TypeError:
        return json.loads(json.dumps(obj, default=str))
