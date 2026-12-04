"""Data structure holding everything an incident report needs."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from soc_copilot.detection.models import Alert
from soc_copilot.investigation.models import Incident, TimelineEntry
from soc_copilot.mitre import Technique


@dataclass(slots=True)
class IncidentReport:
    incident: Incident
    alerts: list[Alert]
    timeline: list[TimelineEntry]
    techniques: list[Technique]
    playbook_steps: list[str]
    analysis: dict[str, Any] | None
    generated_at: datetime
