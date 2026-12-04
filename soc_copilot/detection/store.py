"""SQLite repository for alerts."""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

from soc_copilot.database import SqliteDatabase, placeholders, utc_now
from soc_copilot.detection.models import ALERT_STATUSES, Alert, AlertCandidate, Severity
from soc_copilot.exceptions import NotFoundError
from soc_copilot.ingestion.timeutils import format_timestamp


class AlertStore(SqliteDatabase):
    def upsert_alerts(self, candidates: Iterable[AlertCandidate]) -> tuple[int, int]:
        """Insert new alerts and refresh existing ones. Returns (new, updated)."""
        new = updated = 0
        now = utc_now()
        with self.connect() as connection:
            for candidate in candidates:
                existing = connection.execute(
                    "SELECT alert_id, event_count, severity_rank, last_seen FROM alerts WHERE dedup_key = ?",
                    (candidate.dedup_key,),
                ).fetchone()
                first_seen = format_timestamp(candidate.first_seen) if candidate.first_seen else None
                last_seen = format_timestamp(candidate.last_seen) if candidate.last_seen else None

                if existing is None:
                    connection.execute(
                        """
                        INSERT INTO alerts (
                            alert_id, dedup_key, rule_id, rule_name, title, description, severity,
                            severity_rank, host, username, source_ip, first_seen, last_seen,
                            event_count, evidence, mitre, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            candidate.alert_id, candidate.dedup_key, candidate.rule_id,
                            candidate.rule_name, candidate.title, candidate.description,
                            str(candidate.severity), candidate.severity.rank, candidate.host,
                            candidate.username, candidate.source_ip, first_seen, last_seen,
                            len(candidate.event_ids), json.dumps(candidate.evidence, default=str),
                            json.dumps(candidate.mitre_techniques), now, now,
                        ),
                    )
                    new += 1
                else:
                    changed = (
                        existing["event_count"] != len(candidate.event_ids)
                        or existing["severity_rank"] != candidate.severity.rank
                        or existing["last_seen"] != last_seen
                    )
                    if changed:
                        connection.execute(
                            """
                            UPDATE alerts SET title = ?, description = ?, severity = ?,
                                severity_rank = ?, last_seen = ?, event_count = ?, evidence = ?,
                                mitre = ?, updated_at = ?
                            WHERE dedup_key = ?
                            """,
                            (
                                candidate.title, candidate.description, str(candidate.severity),
                                candidate.severity.rank, last_seen, len(candidate.event_ids),
                                json.dumps(candidate.evidence, default=str),
                                json.dumps(candidate.mitre_techniques), now, candidate.dedup_key,
                            ),
                        )
                        updated += 1

                connection.executemany(
                    "INSERT OR IGNORE INTO alert_events (alert_id, event_row_id) VALUES (?, ?)",
                    [(candidate.alert_id, event_id) for event_id in candidate.event_ids],
                )
        return new, updated

    def list_alerts(
        self,
        limit: int = 50,
        min_severity: Severity | None = None,
        status: str | None = None,
        rule_id: str | None = None,
        host: str | None = None,
        text: str | None = None,
    ) -> list[Alert]:
        clauses: list[str] = []
        params: list[Any] = []
        if min_severity is not None:
            clauses.append("severity_rank >= ?")
            params.append(min_severity.rank)
        for column, value in (("status", status), ("rule_id", rule_id)):
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)
        if host:
            clauses.append("host = ? COLLATE NOCASE")
            params.append(host)
        if text:
            clauses.append("(title LIKE ? OR description LIKE ? OR username LIKE ? OR source_ip LIKE ?)")
            params.extend([f"%{text}%"] * 4)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, limit))
        with self.connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM alerts {where} "
                "ORDER BY last_seen IS NULL, last_seen DESC, severity_rank DESC LIMIT ?",
                params,
            ).fetchall()
        return [Alert.from_row(row) for row in rows]

    def all_alerts(self) -> list[Alert]:
        with self.connect() as connection:
            rows = connection.execute("SELECT * FROM alerts ORDER BY first_seen, id").fetchall()
            links = connection.execute("SELECT alert_id, event_row_id FROM alert_events").fetchall()
        event_map: dict[str, list[int]] = {}
        for link in links:
            event_map.setdefault(link["alert_id"], []).append(link["event_row_id"])
        return [Alert.from_row(row, sorted(event_map.get(row["alert_id"], []))) for row in rows]

    def get_alert(self, alert_id: str) -> Alert:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            if row is None:
                raise NotFoundError(f"alert {alert_id} not found")
            event_ids = [
                r[0] for r in connection.execute(
                    "SELECT event_row_id FROM alert_events WHERE alert_id = ? ORDER BY event_row_id",
                    (alert_id,),
                )
            ]
        return Alert.from_row(row, event_ids)

    def get_alerts(self, alert_ids: list[str]) -> list[Alert]:
        return [self.get_alert(alert_id) for alert_id in alert_ids]

    def update_status(self, alert_id: str, status: str) -> Alert:
        if status not in ALERT_STATUSES:
            raise ValueError(f"status must be one of {ALERT_STATUSES}")
        with self.connect() as connection:
            cursor = connection.execute(
                "UPDATE alerts SET status = ?, updated_at = ? WHERE alert_id = ?",
                (status, utc_now(), alert_id),
            )
            if cursor.rowcount == 0:
                raise NotFoundError(f"alert {alert_id} not found")
        return self.get_alert(alert_id)

    def severity_counts(self) -> dict[str, int]:
        counts = {str(severity): 0 for severity in Severity}
        with self.connect() as connection:
            for row in connection.execute("SELECT severity, COUNT(*) FROM alerts GROUP BY severity"):
                counts[row[0]] = row[1]
        return counts

    def status_counts(self) -> dict[str, int]:
        with self.connect() as connection:
            return {
                row[0]: row[1]
                for row in connection.execute("SELECT status, COUNT(*) FROM alerts GROUP BY status")
            }

    def alerts_for_events(self, event_ids: list[int]) -> dict[int, list[str]]:
        """Map event row ids to the alert ids that reference them."""
        result: dict[int, list[str]] = {}
        if not event_ids:
            return result
        with self.connect() as connection:
            for start in range(0, len(event_ids), 500):
                chunk = event_ids[start:start + 500]
                rows = connection.execute(
                    f"SELECT event_row_id, alert_id FROM alert_events "
                    f"WHERE event_row_id IN ({placeholders(len(chunk))})",
                    chunk,
                )
                for row in rows:
                    result.setdefault(row[0], []).append(row[1])
        return result
