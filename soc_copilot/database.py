"""SQLite schema, connection handling and the event repository."""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from soc_copilot.exceptions import DatabaseError
from soc_copilot.ingestion.timeutils import format_timestamp
from soc_copilot.models import EventRecord, IngestionStats, NormalizedEvent

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 2

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    event_hash    TEXT    NOT NULL UNIQUE,
    timestamp     TEXT,
    source_type   TEXT    NOT NULL,
    source_format TEXT    NOT NULL,
    source_file   TEXT    NOT NULL,
    line_number   INTEGER NOT NULL,
    event_id      TEXT,
    host          TEXT,
    username      TEXT,
    source_ip     TEXT,
    process_name  TEXT,
    outcome       TEXT    NOT NULL DEFAULT 'unknown',
    message       TEXT    NOT NULL,
    raw           TEXT    NOT NULL,
    ingested_at   TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp);
CREATE INDEX IF NOT EXISTS idx_events_host      ON events (host);
CREATE INDEX IF NOT EXISTS idx_events_username  ON events (username);
CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events (source_ip);
CREATE INDEX IF NOT EXISTS idx_events_event_id  ON events (event_id);

CREATE TABLE IF NOT EXISTS ingestion_runs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    source_file      TEXT    NOT NULL,
    format_name      TEXT    NOT NULL,
    status           TEXT    NOT NULL,
    records_seen     INTEGER NOT NULL,
    parsed           INTEGER NOT NULL,
    inserted         INTEGER NOT NULL,
    duplicates       INTEGER NOT NULL,
    failed           INTEGER NOT NULL,
    error_message    TEXT,
    duration_seconds REAL    NOT NULL,
    completed_at     TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id      TEXT    NOT NULL UNIQUE,
    dedup_key     TEXT    NOT NULL UNIQUE,
    rule_id       TEXT    NOT NULL,
    rule_name     TEXT    NOT NULL,
    title         TEXT    NOT NULL,
    description   TEXT    NOT NULL,
    severity      TEXT    NOT NULL,
    severity_rank INTEGER NOT NULL,
    status        TEXT    NOT NULL DEFAULT 'new',
    host          TEXT,
    username      TEXT,
    source_ip     TEXT,
    first_seen    TEXT,
    last_seen     TEXT,
    event_count   INTEGER NOT NULL,
    evidence      TEXT    NOT NULL,
    mitre         TEXT    NOT NULL DEFAULT '[]',
    created_at    TEXT    NOT NULL,
    updated_at    TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity_rank);
CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts (last_seen);

CREATE TABLE IF NOT EXISTS alert_events (
    alert_id     TEXT    NOT NULL,
    event_row_id INTEGER NOT NULL,
    PRIMARY KEY (alert_id, event_row_id)
);

CREATE TABLE IF NOT EXISTS incidents (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id   TEXT    NOT NULL UNIQUE,
    title         TEXT    NOT NULL,
    severity      TEXT    NOT NULL,
    severity_rank INTEGER NOT NULL,
    status        TEXT    NOT NULL DEFAULT 'open',
    first_seen    TEXT,
    last_seen     TEXT,
    summary       TEXT    NOT NULL,
    entities      TEXT    NOT NULL,
    patterns      TEXT    NOT NULL,
    mitre         TEXT    NOT NULL,
    created_at    TEXT    NOT NULL,
    updated_at    TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id TEXT NOT NULL,
    alert_id    TEXT NOT NULL,
    PRIMARY KEY (incident_id, alert_id)
);

CREATE TABLE IF NOT EXISTS ai_analyses (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT    NOT NULL,
    target_id   TEXT    NOT NULL,
    provider    TEXT    NOT NULL,
    model       TEXT    NOT NULL,
    sanitized   INTEGER NOT NULL,
    created_at  TEXT    NOT NULL,
    result      TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_target ON ai_analyses (target_type, target_id);

CREATE TABLE IF NOT EXISTS ai_usage (
    day      TEXT    NOT NULL,
    provider TEXT    NOT NULL,
    requests INTEGER NOT NULL,
    PRIMARY KEY (day, provider)
);
"""

_INSERT_EVENT_SQL = """
INSERT OR IGNORE INTO events (
    event_hash, timestamp, source_type, source_format, source_file, line_number,
    event_id, host, username, source_ip, process_name, outcome, message, raw, ingested_at
) VALUES (
    :event_hash, :timestamp, :source_type, :source_format, :source_file, :line_number,
    :event_id, :host, :username, :source_ip, :process_name, :outcome, :message, :raw,
    :ingested_at
)
"""

_EVENT_FILTER_COLUMNS = ("host", "username", "source_ip", "event_id", "source_type", "outcome")


def utc_now() -> str:
    return format_timestamp(datetime.now(UTC))


def event_to_row(event: NormalizedEvent, ingested_at: str) -> dict[str, Any]:
    return {
        "event_hash": event.event_hash,
        "timestamp": format_timestamp(event.timestamp) if event.timestamp else None,
        "source_type": str(event.source_type),
        "source_format": str(event.source_format),
        "source_file": event.source_file,
        "line_number": event.line_number,
        "event_id": event.event_id,
        "host": event.host,
        "username": event.username,
        "source_ip": event.source_ip,
        "process_name": event.process_name,
        "outcome": str(event.outcome),
        "message": event.message,
        "raw": event.raw,
        "ingested_at": ingested_at,
    }


def placeholders(count: int) -> str:
    return ",".join("?" for _ in range(count))


class SqliteDatabase:
    """Connection handling shared by every repository class."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a connection inside a transaction: commit on success, roll back on error."""
        try:
            connection = sqlite3.connect(self.db_path, timeout=10)
        except sqlite3.Error as exc:
            raise DatabaseError(f"cannot open database {self.db_path}: {exc}") from exc

        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        except sqlite3.Error as exc:
            raise DatabaseError(f"database operation failed: {exc}") from exc
        finally:
            connection.close()

    def initialize(self) -> None:
        """Create or upgrade tables and indexes. Safe to call on every start."""
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise DatabaseError(f"cannot create database folder: {exc}") from exc

        with self.connect() as connection:
            current_version = connection.execute("PRAGMA user_version").fetchone()[0]
            if current_version > SCHEMA_VERSION:
                raise DatabaseError(
                    f"database schema version {current_version} is newer than this "
                    f"application supports ({SCHEMA_VERSION})"
                )
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript(SCHEMA_SQL)
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        logger.debug("Database ready at %s", self.db_path)

    def ping(self) -> bool:
        try:
            with self.connect() as connection:
                connection.execute("SELECT 1").fetchone()
            return True
        except DatabaseError:
            return False


class EventStore(SqliteDatabase):
    """Repository for normalized events and ingestion history."""

    def insert_events(self, events: Iterable[NormalizedEvent]) -> int:
        """Insert events, skipping ones whose hash already exists. Returns inserted count."""
        ingested_at = utc_now()
        rows = [event_to_row(event, ingested_at) for event in events]
        if not rows:
            return 0
        with self.connect() as connection:
            cursor = connection.executemany(_INSERT_EVENT_SQL, rows)
            return cursor.rowcount

    def record_ingestion_run(self, stats: IngestionStats) -> None:
        with self.connect() as connection:
            connection.execute(
                """
                INSERT INTO ingestion_runs (
                    source_file, format_name, status, records_seen, parsed, inserted,
                    duplicates, failed, error_message, duration_seconds, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    stats.source_file, stats.format_name, stats.status, stats.records_seen,
                    stats.parsed, stats.inserted, stats.duplicates, stats.failed,
                    stats.error_message, round(stats.duration_seconds, 4), utc_now(),
                ),
            )

    def count_events(self) -> int:
        with self.connect() as connection:
            return connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def query_events(
        self, limit: int = 20, text: str | None = None, offset: int = 0, **filters: str | None
    ) -> list[dict[str, Any]]:
        """Return the newest events, optionally filtered by exact column values and free text."""
        unknown = set(filters) - set(_EVENT_FILTER_COLUMNS)
        if unknown:
            raise ValueError(f"unsupported filter(s): {sorted(unknown)}")

        clauses: list[str] = []
        params: list[Any] = []
        for column, value in filters.items():
            if value is not None:
                clauses.append(f"{column} = ? COLLATE NOCASE")
                params.append(value)
        if text:
            clauses.append("message LIKE ?")
            params.append(f"%{text}%")

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT * FROM events {where} "
            "ORDER BY timestamp IS NULL, timestamp DESC, id DESC LIMIT ? OFFSET ?"
        )
        params.extend([max(1, limit), max(0, offset)])
        with self.connect() as connection:
            return [dict(row) for row in connection.execute(sql, params)]

    def fetch_events(self, after_id: int = 0, limit: int | None = None) -> list[EventRecord]:
        """Events in chronological order, as typed records for the detection engine."""
        sql = "SELECT * FROM events WHERE id > ? ORDER BY timestamp IS NULL, timestamp, id"
        params: list[Any] = [after_id]
        if limit:
            sql += " LIMIT ?"
            params.append(limit)
        with self.connect() as connection:
            return [EventRecord.from_row(row) for row in connection.execute(sql, params)]

    def get_events_by_ids(self, row_ids: Sequence[int]) -> list[EventRecord]:
        if not row_ids:
            return []
        records: list[EventRecord] = []
        with self.connect() as connection:
            for start in range(0, len(row_ids), 500):
                chunk = list(row_ids[start:start + 500])
                rows = connection.execute(
                    f"SELECT * FROM events WHERE id IN ({placeholders(len(chunk))})", chunk
                )
                records.extend(EventRecord.from_row(row) for row in rows)
        return sorted(records, key=lambda record: (record.timestamp is None, record.timestamp, record.id))

    def events_for_entities(
        self,
        start: str,
        end: str,
        hosts: Sequence[str] = (),
        usernames: Sequence[str] = (),
        source_ips: Sequence[str] = (),
        limit: int = 200,
    ) -> list[EventRecord]:
        """Events in [start, end] that involve any of the given hosts, users or IPs."""
        conditions: list[str] = []
        params: list[Any] = [start, end]
        for column, values in (("host", hosts), ("username", usernames), ("source_ip", source_ips)):
            if values:
                conditions.append(f"{column} COLLATE NOCASE IN ({placeholders(len(values))})")
                params.extend(values)
        if not conditions:
            return []
        sql = (
            "SELECT * FROM events WHERE timestamp BETWEEN ? AND ? "
            f"AND ({' OR '.join(conditions)}) ORDER BY timestamp, id LIMIT ?"
        )
        params.append(limit)
        with self.connect() as connection:
            return [EventRecord.from_row(row) for row in connection.execute(sql, params)]

    def get_statistics(self, top_n: int = 5) -> dict[str, Any]:
        with self.connect() as connection:
            def grouped(column: str, limit: int | None = None) -> list[tuple[str, int]]:
                sql = (
                    f"SELECT {column} AS value, COUNT(*) AS total FROM events "
                    f"WHERE {column} IS NOT NULL GROUP BY {column} ORDER BY total DESC, value"
                )
                if limit:
                    sql += f" LIMIT {int(limit)}"
                return [(row["value"], row["total"]) for row in connection.execute(sql)]

            time_range = connection.execute(
                "SELECT MIN(timestamp) AS first_seen, MAX(timestamp) AS last_seen FROM events"
            ).fetchone()
            return {
                "total_events": connection.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                "events_without_timestamp": connection.execute(
                    "SELECT COUNT(*) FROM events WHERE timestamp IS NULL"
                ).fetchone()[0],
                "first_seen": time_range["first_seen"],
                "last_seen": time_range["last_seen"],
                "by_source_type": grouped("source_type"),
                "by_outcome": grouped("outcome"),
                "top_hosts": grouped("host", top_n),
                "top_users": grouped("username", top_n),
                "top_source_ips": grouped("source_ip", top_n),
                "top_event_ids": grouped("event_id", top_n),
                "ingestion_runs": connection.execute(
                    "SELECT COUNT(*) FROM ingestion_runs"
                ).fetchone()[0],
            }

    def recent_ingestion_runs(self, limit: int = 5) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM ingestion_runs ORDER BY id DESC LIMIT ?", (limit,)
            )
            return [dict(row) for row in rows]
