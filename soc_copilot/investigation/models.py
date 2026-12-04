"""Data structures for incidents and timelines."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

from soc_copilot.detection.models import Severity
from soc_copilot.ingestion.timeutils import parse_iso_timestamp

INCIDENT_STATUSES = ("open", "investigating", "contained", "closed", "false_positive")


@dataclass(slots=True)
class Incident:
    incident_id: str
    title: str
    severity: Severity
    summary: str
    alert_ids: list[str]
    entities: dict[str, list[str]]
    patterns: list[str]
    mitre_techniques: list[str]
    first_seen: datetime | None
    last_seen: datetime | None
    status: str = "open"
    created_at: str = ""
    updated_at: str = ""

    @classmethod
    def from_row(cls, row: Mapping[str, Any], alert_ids: list[str]) -> Incident:
        return cls(
            incident_id=row["incident_id"],
            title=row["title"],
            severity=Severity(row["severity"]),
            summary=row["summary"],
            alert_ids=alert_ids,
            entities=json.loads(row["entities"]),
            patterns=json.loads(row["patterns"]),
            mitre_techniques=json.loads(row["mitre"]),
            first_seen=parse_iso_timestamp(row["first_seen"]) if row["first_seen"] else None,
            last_seen=parse_iso_timestamp(row["last_seen"]) if row["last_seen"] else None,
            status=row["status"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": str(self.severity),
            "status": self.status,
            "summary": self.summary,
            "alert_ids": self.alert_ids,
            "entities": self.entities,
            "patterns": self.patterns,
            "mitre_techniques": self.mitre_techniques,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(slots=True)
class TimelineEntry:
    """One observed log event in an incident timeline. 'kind' says why it is included."""

    event_row_id: int
    timestamp: str | None
    host: str | None
    username: str | None
    source_ip: str | None
    source_type: str
    event_id: str | None
    outcome: str
    summary: str
    kind: str
    alert_ids: list[str] = field(default_factory=list)
    severity: str | None = None
    mitre_techniques: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class CorrelationResult:
    alerts_considered: int = 0
    incidents: int = 0
    new_incidents: int = 0
    removed_incidents: int = 0
