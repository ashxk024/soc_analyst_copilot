"""SQLite repository for incidents."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from soc_copilot.database import SqliteDatabase, utc_now
from soc_copilot.detection.models import Severity
from soc_copilot.exceptions import NotFoundError
from soc_copilot.ingestion.timeutils import format_timestamp
from soc_copilot.investigation.models import INCIDENT_STATUSES, Incident


class IncidentStore(SqliteDatabase):
    def replace_incidents(self, incidents: Sequence[Incident]) -> tuple[int, int]:
        """Upsert the current correlation output; drop incidents that no longer exist.

        Analyst-controlled fields (status, created_at) survive re-correlation.
        Returns (new, removed).
        """
        now = utc_now()
        new = 0
        with self.connect() as connection:
            existing = {row[0] for row in connection.execute("SELECT incident_id FROM incidents")}
            for incident in incidents:
                values = (
                    incident.title, str(incident.severity), incident.severity.rank,
                    format_timestamp(incident.first_seen) if incident.first_seen else None,
                    format_timestamp(incident.last_seen) if incident.last_seen else None,
                    incident.summary, json.dumps(incident.entities), json.dumps(incident.patterns),
                    json.dumps(incident.mitre_techniques),
                )
                if incident.incident_id in existing:
                    connection.execute(
                        """
                        UPDATE incidents SET title = ?, severity = ?, severity_rank = ?, first_seen = ?,
                            last_seen = ?, summary = ?, entities = ?, patterns = ?, mitre = ?, updated_at = ?
                        WHERE incident_id = ?
                        """,
                        (*values, now, incident.incident_id),
                    )
                else:
                    connection.execute(
                        """
                        INSERT INTO incidents (title, severity, severity_rank, first_seen, last_seen,
                            summary, entities, patterns, mitre, incident_id, status, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)
                        """,
                        (*values, incident.incident_id, now, now),
                    )
                    new += 1
                connection.execute("DELETE FROM incident_alerts WHERE incident_id = ?", (incident.incident_id,))
                connection.executemany(
                    "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (?, ?)",
                    [(incident.incident_id, alert_id) for alert_id in incident.alert_ids],
                )

            stale = existing - {i.incident_id for i in incidents}
            for incident_id in stale:
                connection.execute("DELETE FROM incidents WHERE incident_id = ?", (incident_id,))
                connection.execute("DELETE FROM incident_alerts WHERE incident_id = ?", (incident_id,))
        return new, len(stale)

    def _alert_ids(self, connection: Any, incident_id: str) -> list[str]:
        return [
            row[0] for row in connection.execute(
                "SELECT ia.alert_id FROM incident_alerts ia JOIN alerts a ON a.alert_id = ia.alert_id "
                "WHERE ia.incident_id = ? ORDER BY a.first_seen, a.alert_id",
                (incident_id,),
            )
        ]

    def list_incidents(
        self,
        limit: int = 50,
        status: str | None = None,
        min_severity: Severity | None = None,
        text: str | None = None,
    ) -> list[Incident]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if min_severity is not None:
            clauses.append("severity_rank >= ?")
            params.append(min_severity.rank)
        if text:
            clauses.append("(title LIKE ? OR summary LIKE ? OR entities LIKE ?)")
            params.extend([f"%{text}%"] * 3)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, limit))
        with self.connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM incidents {where} ORDER BY severity_rank DESC, last_seen DESC LIMIT ?",
                params,
            ).fetchall()
            return [Incident.from_row(row, self._alert_ids(connection, row["incident_id"])) for row in rows]

    def get_incident(self, incident_id: str) -> Incident:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"incident {incident_id} not found")
            return Incident.from_row(row, self._alert_ids(connection, incident_id))

    def update_status(self, incident_id: str, status: str) -> Incident:
        if status not in INCIDENT_STATUSES:
            raise ValueError(f"status must be one of {INCIDENT_STATUSES}")
        with self.connect() as connection:
            cursor = connection.execute(
                "UPDATE incidents SET status = ?, updated_at = ? WHERE incident_id = ?",
                (status, utc_now(), incident_id),
            )
            if cursor.rowcount == 0:
                raise NotFoundError(f"incident {incident_id} not found")
        return self.get_incident(incident_id)

    def count(self) -> int:
        with self.connect() as connection:
            return connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]

    def status_counts(self) -> dict[str, int]:
        with self.connect() as connection:
            return {row[0]: row[1] for row in connection.execute(
                "SELECT status, COUNT(*) FROM incidents GROUP BY status")}
