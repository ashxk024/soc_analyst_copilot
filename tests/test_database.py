import sqlite3
from datetime import UTC, datetime

import pytest

from soc_copilot.database import SCHEMA_VERSION, EventStore
from soc_copilot.exceptions import DatabaseError
from soc_copilot.models import (
    IngestionStats,
    NormalizedEvent,
    Outcome,
    SourceFormat,
    SourceType,
)


def make_event(raw: str, **overrides) -> NormalizedEvent:
    values = dict(
        source_type=SourceType.LINUX,
        source_format=SourceFormat.TEXT,
        source_file="auth.log",
        line_number=1,
        raw=raw,
        message=raw,
        timestamp=datetime(2026, 11, 28, 8, 0, tzinfo=UTC),
        host="web01",
        username="root",
        source_ip="203.0.113.45",
        outcome=Outcome.FAILURE,
    )
    values.update(overrides)
    return NormalizedEvent(**values)


def test_initialize_creates_schema_and_is_idempotent(store):
    store.initialize()
    with sqlite3.connect(store.db_path) as connection:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        version = connection.execute("PRAGMA user_version").fetchone()[0]
    assert {"events", "ingestion_runs"} <= tables
    assert version == SCHEMA_VERSION


def test_initialize_rejects_newer_schema(tmp_path):
    db_path = tmp_path / "future.db"
    with sqlite3.connect(db_path) as connection:
        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    with pytest.raises(DatabaseError, match="newer"):
        EventStore(db_path).initialize()


def test_insert_events_skips_duplicates(store):
    events = [make_event("line one"), make_event("line two")]
    assert store.insert_events(events) == 2
    assert store.insert_events([make_event("line one"), make_event("line three")]) == 1
    assert store.count_events() == 3


def test_same_raw_text_from_different_source_types_is_not_a_duplicate(store):
    store.insert_events([make_event("same")])
    inserted = store.insert_events([make_event("same", source_type=SourceType.GENERIC)])
    assert inserted == 1


def test_insert_empty_list(store):
    assert store.insert_events([]) == 0


def test_event_round_trip(store):
    store.insert_events([make_event("roundtrip", event_id="4625", process_name="sshd")])
    row = store.query_events(limit=1)[0]
    assert row["timestamp"] == "2026-11-28T08:00:00.000000Z"
    assert row["source_type"] == "linux"
    assert row["outcome"] == "failure"
    assert row["event_id"] == "4625"
    assert row["process_name"] == "sshd"


def test_missing_timestamp_is_stored_as_null(store):
    store.insert_events([make_event("no time", timestamp=None)])
    assert store.query_events()[0]["timestamp"] is None


def test_query_filters_are_case_insensitive(store):
    store.insert_events(
        [
            make_event("a", host="WEB01"),
            make_event("b", host="db01", username="postgres"),
        ]
    )
    assert len(store.query_events(host="web01")) == 1
    assert store.query_events(username="postgres")[0]["host"] == "db01"
    assert store.query_events(host="nope") == []


def test_query_orders_newest_first(store):
    store.insert_events(
        [
            make_event("old", timestamp=datetime(2026, 1, 1, tzinfo=UTC)),
            make_event("new", timestamp=datetime(2026, 6, 1, tzinfo=UTC)),
            make_event("none", timestamp=None),
        ]
    )
    assert [row["raw"] for row in store.query_events()] == ["new", "old", "none"]


def test_query_rejects_unknown_filter(store):
    with pytest.raises(ValueError):
        store.query_events(message="x")


def test_statistics(store):
    store.insert_events(
        [
            make_event("1"),
            make_event("2"),
            make_event("3", source_type=SourceType.WINDOWS, host="dc01", outcome=Outcome.SUCCESS),
        ]
    )
    store.record_ingestion_run(IngestionStats(source_file="auth.log", format_name="linux_syslog"))
    stats = store.get_statistics()

    assert stats["total_events"] == 3
    assert dict(stats["by_source_type"]) == {"linux": 2, "windows": 1}
    assert dict(stats["by_outcome"]) == {"failure": 2, "success": 1}
    assert stats["top_hosts"][0] == ("web01", 2)
    assert stats["ingestion_runs"] == 1
    assert store.recent_ingestion_runs()[0]["format_name"] == "linux_syslog"


def test_unwritable_location_raises_database_error(tmp_path):
    blocker = tmp_path / "file.txt"
    blocker.write_text("x")
    with pytest.raises(DatabaseError):
        EventStore(blocker / "sub" / "db.sqlite").initialize()
