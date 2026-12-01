from datetime import timezone
from xssscanner.cli import _parse_dt


def test_parse_dt_adds_utc_to_naive_string():
    """Regression test: SQLite (via SQLAlchemy's default DateTime type)
    strips timezone info on the round trip — a value stored as tz-aware
    UTC comes back as a naive isoformat string. Parsing it with plain
    datetime.fromisoformat() and then subtracting it from a fresh
    datetime.now(timezone.utc) (as report generators do to compute scan
    duration) raised `TypeError: can't subtract offset-naive and
    offset-aware datetimes`."""
    dt = _parse_dt("2026-01-01T12:00:00")
    assert dt.tzinfo is not None
    assert dt.tzinfo == timezone.utc


def test_parse_dt_preserves_existing_tzinfo():
    dt = _parse_dt("2026-01-01T12:00:00+00:00")
    assert dt.tzinfo is not None


def test_parse_dt_none_without_default():
    assert _parse_dt(None) is None


def test_parse_dt_none_with_default_now():
    dt = _parse_dt(None, default_now=True)
    assert dt is not None
    assert dt.tzinfo is not None


def test_parse_dt_result_is_subtractable_from_aware_now():
    from datetime import datetime
    dt = _parse_dt("2026-01-01T12:00:00")
    now = datetime.now(timezone.utc)
    duration = (now - dt).total_seconds()  # must not raise
    assert duration > 0
