"""Report text shared by the TXT and PDF renderers, so both formats always agree."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from soc_copilot.reports.models import IncidentReport

REPORT_TITLE = "Incident Investigation Report"
PRODUCT_NAME = "SOC Analyst Copilot"
DISCLAIMER = "Detections and AI output are investigative aids and require analyst validation."
NO_AI_NOTE = "No AI investigation has been run for this incident."

TITLE_OVERVIEW = "Incident overview"
TITLE_PATTERNS = "Detected patterns (rule-based)"
TITLE_ALERTS = "Alerts"
TITLE_MITRE = "MITRE ATT&CK mapping"
TITLE_TIMELINE = "Observed timeline"
TITLE_PLAYBOOK = "Playbook investigation steps (MITRE-based)"
TITLE_AI = "AI-assisted analysis"
TITLE_NOTES = "Notes"

TIMELINE_LEGEND = "(* = event referenced by an alert; others are context events)"
NONE_ITEM = "(none)"

AI_LIST_GROUPS = (
    ("Possible benign explanations", "benign_explanations"),
    ("Attack stages", "attack_stages"),
    ("Recommended actions", "recommended_actions"),
    ("Open questions", "open_questions"),
)


# Formatting helpers

def format_generated(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M:%S") + " UTC"


def _iso(moment: datetime | None) -> str:
    return moment.isoformat() if moment else "-"


def _joined(values: list[str]) -> str:
    return ", ".join(values) if values else "-"


# Overview

def overview_rows(report: IncidentReport) -> list[tuple[str, str]]:
    incident = report.incident
    entities = incident.entities
    return [
        ("Incident ID", incident.incident_id),
        ("Title", incident.title),
        ("Severity", str(incident.severity).upper()),
        ("Status", incident.status),
        ("First seen", _iso(incident.first_seen)),
        ("Last seen", _iso(incident.last_seen)),
        ("Hosts", _joined(entities.get("hosts", []))),
        ("Users", _joined(entities.get("users", []))),
        ("Source IPs", _joined(entities.get("source_ips", []))),
    ]


def pattern_items(report: IncidentReport) -> list[str]:
    return list(report.incident.patterns) or [NONE_ITEM]


def alert_items(report: IncidentReport) -> list[str]:
    return [
        f"{a.alert_id} [{str(a.severity).upper()}] {a.rule_id} {a.title} "
        f"({a.event_count} events, {_iso(a.first_seen)})"
        for a in report.alerts
    ] or [NONE_ITEM]


def mitre_items(report: IncidentReport) -> list[str]:
    return [
        f"{t.technique_id} {t.name} ({t.tactic}) {t.url}" for t in report.techniques
    ] or [NONE_ITEM]


def playbook_items(report: IncidentReport) -> list[str]:
    return list(report.playbook_steps) or [NONE_ITEM]


# Timeline

@dataclass(frozen=True, slots=True)
class TimelineRow:
    from_alert: bool
    text: str


def timeline_rows(report: IncidentReport) -> list[TimelineRow]:
    rows = []
    for entry in report.timeline:
        when = entry.timestamp[:19].replace("T", " ") if entry.timestamp else "-"
        text = (f"{when} [E{entry.event_row_id}] {entry.host or '-'} {entry.username or '-'} "
                f"{entry.source_ip or '-'}: {entry.summary}")
        rows.append(TimelineRow(entry.kind == "alert_evidence", text))
    return rows


# AI analysis

@dataclass(slots=True)
class AIContent:
    header: str
    assessment: str
    summary: str
    groups: list[tuple[str, list[str]]] = field(default_factory=list)


def _evidence_item(item: dict[str, Any]) -> str:
    refs = ", ".join(f"E{ref}" for ref in item.get("event_refs", []))
    return f"{item['statement']} [refs: {refs}]" if refs else item["statement"]


def ai_content(report: IncidentReport) -> AIContent | None:
    record = report.analysis
    if not record:
        return None
    result = record["result"]
    routing = result.get("routing", {})
    created = str(record.get("created_at", ""))[:19].replace("T", " ")
    header = (f"Analysis #{record['id']} by {record['provider']} / {record['model']} "
              f"(mode: {routing.get('mode', '-')}, cloud-sanitized: "
              f"{'yes' if record.get('sanitized') else 'no'}, {created} UTC)")
    assessment = (f"{str(result.get('assessment', 'needs_investigation')).replace('_', ' ')} "
                  f"(confidence: {result.get('confidence', '-')})")

    evidence = [_evidence_item(item) for item in result.get("observed_evidence", [])]
    hypotheses = [f"({item['confidence']}) {item['statement']}" for item in result.get("hypotheses", [])]
    groups = [
        ("Observed evidence (verified against logs)", evidence or [NONE_ITEM]),
        ("AI hypotheses (NOT confirmed)", hypotheses or [NONE_ITEM]),
    ]
    groups += [(title, list(result[key])) for title, key in AI_LIST_GROUPS if result.get(key)]
    cited = [f"{s['ref']} {s['title']} ({s['source']})"
             for s in result.get("knowledge_sources", []) if s.get("cited")]
    if cited:
        groups.append(("Knowledge base sources cited", cited))
    if result.get("guardrail_notes"):
        groups.append(("Guardrail corrections", list(result["guardrail_notes"])))
    return AIContent(header, assessment, result.get("executive_summary") or "(no summary)", groups)


# Notes

def note_items(report: IncidentReport) -> list[str]:
    record = report.analysis
    if not record:
        return [NO_AI_NOTE]
    routing = record["result"].get("routing", {})
    notes = [f"AI fallback used: {error}" for error in routing.get("fallback_errors", [])]
    if routing.get("knowledge_note"):
        notes.append(f"Knowledge base: {routing['knowledge_note']}")
    return notes or [NONE_ITEM]
