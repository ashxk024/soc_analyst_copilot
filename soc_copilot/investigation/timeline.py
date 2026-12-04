"""Builds a chronological timeline of observed events for an incident."""

from __future__ import annotations

from datetime import timedelta

from soc_copilot.database import EventStore
from soc_copilot.detection.models import Alert
from soc_copilot.detection.store import AlertStore
from soc_copilot.ingestion.timeutils import format_timestamp
from soc_copilot.investigation.models import Incident, TimelineEntry


def build_timeline(
    incident: Incident,
    events: EventStore,
    alerts: AlertStore,
    padding_minutes: int = 15,
    context_limit: int = 150,
) -> list[TimelineEntry]:
    """Alert evidence events plus surrounding events that involve the same hosts, users or IPs.

    Every entry is an observed log event; 'kind' marks whether it triggered an alert
    ('alert_evidence') or was added for context ('context').
    """
    incident_alerts: list[Alert] = alerts.get_alerts(incident.alert_ids)
    evidence_ids = {event_id for alert in incident_alerts for event_id in alert.event_ids}
    records = {record.id: record for record in events.get_events_by_ids(sorted(evidence_ids))}

    if incident.first_seen and incident.last_seen:
        padding = timedelta(minutes=padding_minutes)
        context = events.events_for_entities(
            format_timestamp(incident.first_seen - padding),
            format_timestamp(incident.last_seen + padding),
            hosts=incident.entities.get("hosts", []),
            usernames=incident.entities.get("users", []),
            source_ips=incident.entities.get("source_ips", []),
            limit=context_limit,
        )
        for record in context:
            records.setdefault(record.id, record)

    alerts_by_id = {alert.alert_id: alert for alert in incident_alerts}
    links = alerts.alerts_for_events(list(records))
    entries: list[TimelineEntry] = []
    for record in sorted(records.values(), key=lambda r: (r.timestamp is None, r.timestamp, r.id)):
        linked = [alert_id for alert_id in links.get(record.id, []) if alert_id in alerts_by_id]
        linked_alerts = [alerts_by_id[alert_id] for alert_id in linked]
        severity = max((a.severity for a in linked_alerts), key=lambda s: s.rank, default=None)
        techniques: list[str] = []
        for alert in linked_alerts:
            techniques.extend(t for t in alert.mitre_techniques if t not in techniques)
        entries.append(TimelineEntry(
            event_row_id=record.id,
            timestamp=record.timestamp.isoformat() if record.timestamp else None,
            host=record.host,
            username=record.username,
            source_ip=record.source_ip,
            source_type=record.source_type,
            event_id=record.event_id,
            outcome=record.outcome,
            summary=record.short_description(),
            kind="alert_evidence" if record.id in evidence_ids else "context",
            alert_ids=linked,
            severity=str(severity) if severity else None,
            mitre_techniques=techniques,
        ))
    return entries
