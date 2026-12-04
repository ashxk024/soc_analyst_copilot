"""Builds the compact, referenceable evidence text that is sent to the model."""

from __future__ import annotations

import json
from collections.abc import Sequence

from soc_copilot.detection.models import Alert
from soc_copilot.knowledge.models import KnowledgeChunk
from soc_copilot.models import EventRecord

MAX_MESSAGE_CHARS = 400


def _clip(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def format_event(event: EventRecord, message_chars: int = MAX_MESSAGE_CHARS) -> str:
    timestamp = event.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC") if event.timestamp else "no timestamp"
    fields = [
        f"[E{event.id}] {timestamp}",
        f"source={event.source_type}",
        f"event_id={event.event_id or '-'}",
        f"host={event.host or '-'}",
        f"user={event.username or '-'}",
        f"ip={event.source_ip or '-'}",
        f"process={event.process_name or '-'}",
        f"outcome={event.outcome}",
    ]
    return " | ".join(fields) + f"\n    message: {_clip(event.message, message_chars)}"


def format_events(events: Sequence[EventRecord], limit: int = 25) -> str:
    if not events:
        return "(no events)"
    shown = list(events)
    lines = [format_event(event) for event in shown[:limit]]
    if len(shown) > limit:
        lines.append(f"... {len(shown) - limit} more events omitted")
    return "\n".join(lines)


def format_alert(alert: Alert) -> str:
    data = {
        "alert_id": alert.alert_id,
        "rule": f"{alert.rule_id} {alert.rule_name}",
        "title": alert.title,
        "severity": str(alert.severity),
        "description": alert.description,
        "host": alert.host,
        "user": alert.username,
        "source_ip": alert.source_ip,
        "first_seen": alert.first_seen.isoformat() if alert.first_seen else None,
        "last_seen": alert.last_seen.isoformat() if alert.last_seen else None,
        "event_count": alert.event_count,
        "rule_evidence": alert.evidence,
        "mitre": alert.mitre_techniques,
    }
    return json.dumps(data, indent=1, default=str)


def format_knowledge(chunks: Sequence[KnowledgeChunk], chars: int = 700) -> str:
    if not chunks:
        return "(none)"
    return "\n".join(
        f"[K{index}] {chunk.title} ({chunk.source})\n{_clip(chunk.text, chars)}"
        for index, chunk in enumerate(chunks, 1)
    )


def knowledge_ref_map(chunks: Sequence[KnowledgeChunk]) -> dict[str, KnowledgeChunk]:
    return {f"K{index}": chunk for index, chunk in enumerate(chunks, 1)}


def entities_of(events: Sequence[EventRecord]) -> dict[str, set[str]]:
    """Hosts and usernames that the sanitizer must replace before cloud processing."""
    hosts = {e.host for e in events if e.host}
    users = {e.username for e in events if e.username}
    return {"host": hosts, "user": users}
