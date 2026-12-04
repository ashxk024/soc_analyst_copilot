"""AI-assisted incident investigation with evidence references and deterministic playbook actions."""

from __future__ import annotations

import json
from typing import Any

from soc_copilot.ai.analyzer import knowledge_sources, retrieve_knowledge
from soc_copilot.ai.context import format_event, format_knowledge, knowledge_ref_map
from soc_copilot.ai.prompts import PromptLibrary
from soc_copilot.ai.router import AIRouter
from soc_copilot.ai.store import AnalysisStore
from soc_copilot.ai.validation import (
    INCIDENT_LIST_FIELDS,
    INCIDENT_TEXT_FIELDS,
    extract_json_object,
    validate_analysis,
)
from soc_copilot.database import EventStore
from soc_copilot.detection.store import AlertStore
from soc_copilot.investigation.store import IncidentStore
from soc_copilot.investigation.timeline import build_timeline
from soc_copilot.mitre import describe, investigation_steps

MAX_TIMELINE_EVENTS_IN_PROMPT = 40


def mitre_summary(technique_ids: list[str]) -> list[dict[str, str]]:
    return [
        {"technique_id": t.technique_id, "name": t.name, "tactic": t.tactic, "url": t.url}
        for t in describe(technique_ids)
    ]


class IncidentInvestigator:
    def __init__(
        self,
        router: AIRouter,
        prompts: PromptLibrary,
        events: EventStore,
        alerts: AlertStore,
        incidents: IncidentStore,
        analyses: AnalysisStore,
        knowledge: Any = None,
        knowledge_k: int = 4,
    ) -> None:
        self.router = router
        self.prompts = prompts
        self.events = events
        self.alerts = alerts
        self.incidents = incidents
        self.analyses = analyses
        self.knowledge = knowledge
        self.knowledge_k = knowledge_k

    def investigate(self, incident_id: str, mode: str | None = None) -> dict[str, Any]:
        incident = self.incidents.get_incident(incident_id)
        incident_alerts = self.alerts.get_alerts(incident.alert_ids)
        timeline = build_timeline(incident, self.events, self.alerts)

        evidence_first = sorted(timeline, key=lambda e: e.kind != "alert_evidence")
        prompt_ids = {entry.event_row_id for entry in evidence_first[:MAX_TIMELINE_EVENTS_IN_PROMPT]}
        prompt_events = self.events.get_events_by_ids(sorted(prompt_ids))
        timeline_text = "\n".join(format_event(event, 250) for event in prompt_events)

        techniques = describe(incident.mitre_techniques)
        chunks, knowledge_note = retrieve_knowledge(
            self.knowledge,
            f"{incident.title}. " + " ".join(f"{t.name} {t.tactic}" for t in techniques),
            self.knowledge_k,
        )
        alerts_text = "\n".join(
            f"- {a.alert_id} [{a.severity}] {a.rule_id} {a.title} (events: {', '.join(f'E{i}' for i in a.event_ids[:15])})"
            for a in incident_alerts
        )
        prompt = self.prompts.render(
            "incident_investigation",
            incident=json.dumps({
                "incident_id": incident.incident_id, "title": incident.title,
                "severity": str(incident.severity), "summary": incident.summary,
                "patterns": incident.patterns, "entities": incident.entities,
            }, indent=1),
            alerts=alerts_text,
            timeline=timeline_text or "(no events)",
            mitre="\n".join(f"- {t.technique_id} {t.name} ({t.tactic})" for t in techniques) or "(none)",
            knowledge=format_knowledge(chunks),
        )
        entities = {
            "host": set(incident.entities.get("hosts", [])) | {e.host for e in prompt_events if e.host},
            "user": set(incident.entities.get("users", [])) | {e.username for e in prompt_events if e.username},
        }
        routed = self.router.generate(
            self.prompts.get("system"), prompt, mode=mode, complexity="high", known_entities=entities,
        )
        result = validate_analysis(
            extract_json_object(routed.response.text),
            allowed_event_ids=prompt_ids,
            allowed_knowledge_refs=set(knowledge_ref_map(chunks)),
            text_fields=INCIDENT_TEXT_FIELDS,
            list_fields=INCIDENT_LIST_FIELDS,
        )
        result["playbook_actions"] = investigation_steps(incident.mitre_techniques)
        result["mitre"] = mitre_summary(incident.mitre_techniques)
        result["knowledge_sources"] = knowledge_sources(chunks, result["knowledge_refs"])
        result["evidence_event_ids"] = sorted(prompt_ids)
        result["routing"] = {
            "mode": routed.mode,
            "fallback_errors": routed.fallback_errors,
            "redacted_secrets": routed.redacted_secrets,
            "knowledge_note": knowledge_note,
            "duration_seconds": round(routed.response.duration_seconds, 2),
        }
        return self.analyses.save(
            "incident", incident_id, routed.provider, routed.model, routed.sanitized, result
        )
