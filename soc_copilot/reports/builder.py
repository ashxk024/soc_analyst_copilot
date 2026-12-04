"""Assembles incident reports from the stores and writes them to disk."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from soc_copilot.ai.store import AnalysisStore
from soc_copilot.database import EventStore
from soc_copilot.detection.store import AlertStore
from soc_copilot.exceptions import ReportError
from soc_copilot.investigation.store import IncidentStore
from soc_copilot.investigation.timeline import build_timeline
from soc_copilot.mitre import describe, investigation_steps
from soc_copilot.reports.models import IncidentReport
from soc_copilot.reports.pdf import render_pdf
from soc_copilot.reports.text import render_text

REPORT_FORMATS = ("txt", "pdf")

__all__ = [
    "REPORT_FORMATS",
    "IncidentReport",
    "build_incident_report",
    "render_pdf",
    "render_text",
    "write_report",
]


def build_incident_report(
    incident_id: str,
    events: EventStore,
    alerts: AlertStore,
    incidents: IncidentStore,
    analyses: AnalysisStore,
    generated_at: datetime | None = None,
) -> IncidentReport:
    incident = incidents.get_incident(incident_id)
    return IncidentReport(
        incident=incident,
        alerts=alerts.get_alerts(incident.alert_ids),
        timeline=build_timeline(incident, events, alerts),
        techniques=describe(incident.mitre_techniques),
        playbook_steps=investigation_steps(incident.mitre_techniques),
        analysis=analyses.latest("incident", incident_id),
        generated_at=generated_at or datetime.now(UTC),
    )


def write_report(report: IncidentReport, fmt: str, output_dir: Path | str) -> Path:
    if fmt not in REPORT_FORMATS:
        raise ReportError(f"Unsupported report format '{fmt}' (choose from {', '.join(REPORT_FORMATS)})")
    data = render_pdf(report) if fmt == "pdf" else render_text(report).encode("utf-8")
    path = Path(output_dir) / f"{report.incident.incident_id}.{fmt}"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    except OSError as exc:
        raise ReportError(f"Could not write {path}: {exc}") from exc
    return path
