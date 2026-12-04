"""Core data structures shared across the application."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any


class SourceType(StrEnum):
    WINDOWS = "windows"
    LINUX = "linux"
    GENERIC = "generic"


class SourceFormat(StrEnum):
    JSON = "json"
    TEXT = "text"


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


def compute_event_hash(source_type: str, raw: str) -> str:
    """Stable fingerprint of an event, used to skip re-imported duplicates."""
    return hashlib.sha256(f"{source_type}|{raw}".encode("utf-8")).hexdigest()


@dataclass(slots=True)
class NormalizedEvent:
    """A single security event converted into the common schema."""

    source_type: SourceType
    source_format: SourceFormat
    source_file: str
    line_number: int
    raw: str
    message: str
    timestamp: datetime | None = None
    event_id: str | None = None
    host: str | None = None
    username: str | None = None
    source_ip: str | None = None
    process_name: str | None = None
    outcome: Outcome = Outcome.UNKNOWN
    event_hash: str = field(init=False)

    def __post_init__(self) -> None:
        self.event_hash = compute_event_hash(self.source_type, self.raw)


@dataclass(slots=True, frozen=True)
class EventRecord:
    """An event as read back from the database (has a row id, timestamp as datetime)."""

    id: int
    timestamp: datetime | None
    source_type: str
    source_format: str
    source_file: str
    line_number: int
    event_id: str | None
    host: str | None
    username: str | None
    source_ip: str | None
    process_name: str | None
    outcome: str
    message: str
    raw: str

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> EventRecord:
        timestamp_text = row["timestamp"]
        timestamp = None
        if timestamp_text:
            timestamp = datetime.fromisoformat(timestamp_text.replace("Z", "+00:00"))
        return cls(
            id=row["id"],
            timestamp=timestamp,
            source_type=row["source_type"],
            source_format=row["source_format"],
            source_file=row["source_file"],
            line_number=row["line_number"],
            event_id=row["event_id"],
            host=row["host"],
            username=row["username"],
            source_ip=row["source_ip"],
            process_name=row["process_name"],
            outcome=row["outcome"],
            message=row["message"],
            raw=row["raw"],
        )

    def short_description(self, limit: int = 160) -> str:
        text = " ".join(self.message.split())
        return text if len(text) <= limit else text[: limit - 3] + "..."


@dataclass(slots=True)
class ParseError:
    """A record that could not be parsed. Parsers yield these instead of raising."""

    line_number: int
    reason: str
    raw: str


ParseResult = NormalizedEvent | ParseError


@dataclass(slots=True)
class IngestionStats:
    source_file: str
    format_name: str
    records_seen: int = 0
    parsed: int = 0
    inserted: int = 0
    duplicates: int = 0
    failed: int = 0
    status: str = "completed"
    error_message: str | None = None
    duration_seconds: float = 0.0
    sample_errors: list[ParseError] = field(default_factory=list)
