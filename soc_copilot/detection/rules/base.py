"""Base class and shared helpers for detection rules."""

from __future__ import annotations

import ntpath
from abc import ABC, abstractmethod
from collections.abc import Sequence
from typing import ClassVar

from soc_copilot.detection.models import AlertCandidate, Severity
from soc_copilot.models import EventRecord

WINDOWS_LOGON_FAILURE_IDS = {"4625", "4771", "4776"}
WINDOWS_LOGON_SUCCESS_IDS = {"4624"}


class DetectionRule(ABC):
    """A rule inspects chronologically sorted events and returns alert candidates."""

    rule_id: ClassVar[str]
    name: ClassVar[str]
    description: ClassVar[str]
    default_severity: ClassVar[Severity]
    mitre_techniques: ClassVar[tuple[str, ...]] = ()

    @abstractmethod
    def evaluate(self, events: Sequence[EventRecord]) -> list[AlertCandidate]:
        """Return zero or more alert candidates for the given events."""

    def candidate(
        self,
        title: str,
        description: str,
        events: Sequence[EventRecord],
        dedup_parts: tuple[str, ...],
        severity: Severity | None = None,
        evidence: dict | None = None,
        mitre: Sequence[str] | None = None,
        host: str | None = None,
        username: str | None = None,
        source_ip: str | None = None,
    ) -> AlertCandidate:
        timestamps = [e.timestamp for e in events if e.timestamp is not None]
        first = events[0]
        return AlertCandidate(
            rule_id=self.rule_id,
            rule_name=self.name,
            title=title,
            description=description,
            severity=severity or self.default_severity,
            event_ids=[e.id for e in events],
            dedup_parts=dedup_parts,
            first_seen=min(timestamps) if timestamps else None,
            last_seen=max(timestamps) if timestamps else None,
            host=host if host is not None else first.host,
            username=username if username is not None else first.username,
            source_ip=source_ip if source_ip is not None else first.source_ip,
            evidence=evidence or {},
            mitre_techniques=list(mitre if mitre is not None else self.mitre_techniques),
        )


def is_auth_failure(event: EventRecord) -> bool:
    if event.outcome != "failure":
        return False
    if event.source_type == "windows":
        return event.event_id in WINDOWS_LOGON_FAILURE_IDS
    return True


def is_logon_success(event: EventRecord) -> bool:
    if event.outcome != "success" or not event.source_ip:
        return False
    if event.source_type == "windows":
        return event.event_id in WINDOWS_LOGON_SUCCESS_IDS
    return "accepted" in event.message.lower() or "logged on" in event.message.lower()


def process_basename(path: str | None) -> str | None:
    if not path:
        return None
    return ntpath.basename(path.strip().strip('"')).lower() or None
