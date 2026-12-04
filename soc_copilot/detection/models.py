"""Data structures for detection results."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

from soc_copilot.ingestion.timeutils import parse_iso_timestamp

ALERT_STATUSES = ("new", "acknowledged", "investigating", "resolved", "false_positive")


class Severity(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)

    @classmethod
    def from_rank(cls, rank: int) -> Severity:
        members = list(cls)
        return members[max(0, min(rank, len(members) - 1))]

    def raised(self, steps: int = 1) -> Severity:
        return Severity.from_rank(self.rank + steps)


@dataclass(slots=True)
class AlertCandidate:
    """A rule match, before it is stored. Identical matches share a dedup_key."""

    rule_id: str
    rule_name: str
    title: str
    description: str
    severity: Severity
    event_ids: list[int]
    dedup_parts: tuple[str, ...]
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    host: str | None = None
    username: str | None = None
    source_ip: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    mitre_techniques: list[str] = field(default_factory=list)

    @property
    def dedup_key(self) -> str:
        material = "|".join((self.rule_id, *self.dedup_parts))
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    @property
    def alert_id(self) -> str:
        return "ALR-" + self.dedup_key[:12].upper()


@dataclass(slots=True)
class Alert:
    """An alert as stored in the database."""

    alert_id: str
    rule_id: str
    rule_name: str
    title: str
    description: str
    severity: Severity
    status: str
    host: str | None
    username: str | None
    source_ip: str | None
    first_seen: datetime | None
    last_seen: datetime | None
    event_count: int
    evidence: dict[str, Any]
    mitre_techniques: list[str]
    created_at: str
    updated_at: str
    event_ids: list[int] = field(default_factory=list)

    @classmethod
    def from_row(cls, row: Mapping[str, Any], event_ids: list[int] | None = None) -> Alert:
        return cls(
            alert_id=row["alert_id"],
            rule_id=row["rule_id"],
            rule_name=row["rule_name"],
            title=row["title"],
            description=row["description"],
            severity=Severity(row["severity"]),
            status=row["status"],
            host=row["host"],
            username=row["username"],
            source_ip=row["source_ip"],
            first_seen=parse_iso_timestamp(row["first_seen"]) if row["first_seen"] else None,
            last_seen=parse_iso_timestamp(row["last_seen"]) if row["last_seen"] else None,
            event_count=row["event_count"],
            evidence=json.loads(row["evidence"]),
            mitre_techniques=json.loads(row["mitre"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            event_ids=event_ids or [],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "title": self.title,
            "description": self.description,
            "severity": str(self.severity),
            "status": self.status,
            "host": self.host,
            "username": self.username,
            "source_ip": self.source_ip,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "event_count": self.event_count,
            "evidence": self.evidence,
            "mitre_techniques": self.mitre_techniques,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "event_ids": self.event_ids,
        }


@dataclass(slots=True)
class DetectionRunResult:
    events_scanned: int = 0
    candidates: int = 0
    new_alerts: int = 0
    updated_alerts: int = 0
    by_rule: dict[str, int] = field(default_factory=dict)
    rule_errors: dict[str, str] = field(default_factory=dict)
