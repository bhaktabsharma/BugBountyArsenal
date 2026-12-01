import sqlite3
import pytest
from xssscanner.storage.database import Database
from xssscanner.core.models import (
    Candidate, Target, ParamLocation, ScanState, candidate_identity,
)


@pytest.fixture
def db_path(tmp_path):
    return f"sqlite+aiosqlite:///{tmp_path}/test.db", str(tmp_path / "test.db")


@pytest.mark.asyncio
async def test_migration_preserves_existing_data_and_adds_new_columns(db_path):
    """Regression test: a plain Base.metadata.create_all() only creates
    whole new tables — it does NOT add new columns to a table that already
    exists. An existing v0.2.0 database file must gain the v0.3.0 columns
    without losing any of its existing rows."""
    url, path = db_path
    con = sqlite3.connect(path)
    cur = con.cursor()
    cur.execute("""CREATE TABLE scans (
        scan_id TEXT PRIMARY KEY, started_at DATETIME, finished_at DATETIME, config_json TEXT
    )""")
    cur.execute("""CREATE TABLE test_cases (
        record_id TEXT PRIMARY KEY, id INTEGER, scan_id TEXT, url TEXT, parameter TEXT,
        location TEXT, state TEXT, context TEXT, payload_used TEXT, confidence_score INTEGER,
        evidence_json TEXT, screenshot_path TEXT, dedup_key TEXT, created_at DATETIME
    )""")
    cur.execute("INSERT INTO scans VALUES ('legacy-1', '2026-01-01T00:00:00', '2026-01-01T00:01:00', '{}')")
    cur.execute("INSERT INTO test_cases VALUES "
                "('legacy-1:1', 1, 'legacy-1', 'https://old.example/x?q=1', 'q', 'query', "
                "'confirmed', 'html_text', '<svg onload=alert(1)>', 90, '{}', NULL, 'deadbeef', '2026-01-01T00:00:30')")
    con.commit()
    con.close()

    db = Database(url)
    await db.init()  # runs the migration
    await db.close()

    con = sqlite3.connect(path)
    cur = con.cursor()
    cur.execute("SELECT scan_id, state FROM scans")
    scans = cur.fetchall()
    assert scans == [("legacy-1", "completed")]

    cur.execute("SELECT id, url, payload_used, candidate_id FROM test_cases")
    rows = cur.fetchall()
    assert rows == [(1, "https://old.example/x?q=1", "<svg onload=alert(1)>", None)]

    cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = {r[0] for r in cur.fetchall()}
    assert {"candidates", "probes", "observations", "evidence", "schema_meta"}.issubset(tables)
    con.close()


@pytest.mark.asyncio
async def test_candidate_snapshot_round_trip_preserves_full_target(db_path):
    """Regression test: resume needs the FULL target (headers/cookies/
    body_template), not just the URL, to reconstruct requests without the
    user re-supplying every original CLI flag."""
    url, _ = db_path
    db = Database(url)
    scan_id = "scan-1"
    await db.start_scan(scan_id)

    target = Target(url="https://example.test/x?q=1", headers={"X-Test": "1"}, cookies={"session": "abc"})
    cid = candidate_identity("GET", target.url, "q", ParamLocation.QUERY)
    candidate = Candidate(id=cid, scan_id=scan_id, target=target, parameter="q")
    await db.set_scan_candidates(scan_id, [candidate])

    snapshot = await db.get_scan_candidates(scan_id)
    assert len(snapshot) == 1
    restored = Target(**snapshot[0]["target"])
    assert restored.headers == {"X-Test": "1"}
    assert restored.cookies == {"session": "abc"}
    await db.close()


@pytest.mark.asyncio
async def test_pause_request_and_clear(db_path):
    url, _ = db_path
    db = Database(url)
    scan_id = "scan-1"
    await db.start_scan(scan_id)

    assert await db.is_pause_requested(scan_id) is False
    assert await db.request_pause(scan_id) is True
    assert await db.is_pause_requested(scan_id) is True
    await db.clear_pause_flag(scan_id)
    assert await db.is_pause_requested(scan_id) is False
    await db.close()


@pytest.mark.asyncio
async def test_pause_refused_on_terminal_scan(db_path):
    url, _ = db_path
    db = Database(url)
    scan_id = "scan-1"
    await db.start_scan(scan_id)
    await db.finish_scan(scan_id, ScanState.COMPLETED)

    assert await db.request_pause(scan_id) is False
    await db.close()


@pytest.mark.asyncio
async def test_cancel_sets_terminal_state_immediately(db_path):
    url, _ = db_path
    db = Database(url)
    scan_id = "scan-1"
    await db.start_scan(scan_id)

    assert await db.request_cancel(scan_id) is True
    status = await db.get_scan_status(scan_id)
    assert status["state"] == ScanState.CANCELLED.value
    await db.close()


@pytest.mark.asyncio
async def test_scan_status_unknown_scan_returns_none(db_path):
    url, _ = db_path
    db = Database(url)
    status = await db.get_scan_status("does-not-exist")
    assert status is None
    await db.close()
