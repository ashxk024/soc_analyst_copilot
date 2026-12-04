"""AI alert analysis: evidence + knowledge -> model -> validated, stored explanation."""

from __future__ import annotations

import logging
from typing import Any

from soc_copilot.ai.context import (
    entities_of,
    format_alert,
    format_events,
    format_knowledge,
    knowledge_ref_map,
)
from soc_copilot.ai.prompts import PromptLibrary
from soc_copilot.ai.router import AIRouter
from soc_copilot.ai.store import AnalysisStore
from soc_copilot.ai.validation import (
    ALERT_LIST_FIELDS,
    ALERT_TEXT_FIELDS,
    extract_json_object,
    validate_analysis,
)
from soc_copilot.database import EventStore
from soc_copilot.detection.store import AlertStore
from soc_copilot.exceptions import KnowledgeBaseError
from soc_copilot.knowledge.models import KnowledgeChunk
from soc_copilot.knowledge.store import KnowledgeBase
from soc_copilot.mitre import describe

logger = logging.getLogger(__name__)


def retrieve_knowledge(
    knowledge: KnowledgeBase | None, query: str, k: int
) -> tuple[list[KnowledgeChunk], str | None]:
    """Retrieval is best effort: analysis continues without context if the KB is unavailable."""
    if knowledge is None:
        return [], "knowledge base not configured"
    try:
        return knowledge.search(query, k=k, min_score=0.3), None
    except KnowledgeBaseError as exc:
        logger.warning("Knowledge retrieval skipped: %s", exc)
        return [], f"knowledge retrieval unavailable: {exc}"


def knowledge_sources(chunks: list[KnowledgeChunk], cited: list[str]) -> list[dict[str, Any]]:
    refs = knowledge_ref_map(chunks)
    return [
        {"ref": ref, "title": chunk.title, "source": chunk.source, "score": chunk.score,
         "cited": ref in cited}
        for ref, chunk in refs.items()
    ]


class AlertAnalyzer:
    def __init__(
        self,
        router: AIRouter,
        prompts: PromptLibrary,
        events: EventStore,
        alerts: AlertStore,
        analyses: AnalysisStore,
        knowledge: KnowledgeBase | None = None,
        knowledge_k: int = 3,
    ) -> None:
        self.router = router
        self.prompts = prompts
        self.events = events
        self.alerts = alerts
        self.analyses = analyses
        self.knowledge = knowledge
        self.knowledge_k = knowledge_k

    def analyze_alert(self, alert_id: str, mode: str | None = None) -> dict[str, Any]:
        alert = self.alerts.get_alert(alert_id)
        events = self.events.get_events_by_ids(alert.event_ids)

        techniques = " ".join(t.name for t in describe(alert.mitre_techniques))
        chunks, knowledge_note = retrieve_knowledge(
            self.knowledge, f"{alert.rule_name}. {alert.title}. {techniques}", self.knowledge_k
        )

        prompt = self.prompts.render(
            "alert_analysis",
            alert=format_alert(alert),
            events=format_events(events),
            knowledge=format_knowledge(chunks),
        )
        routed = self.router.generate(
            self.prompts.get("system"), prompt, mode=mode, complexity="normal",
            known_entities=entities_of(events),
        )

        result = validate_analysis(
            extract_json_object(routed.response.text),
            allowed_event_ids={e.id for e in events},
            allowed_knowledge_refs=set(knowledge_ref_map(chunks)),
            text_fields=ALERT_TEXT_FIELDS,
            list_fields=ALERT_LIST_FIELDS,
        )
        result["knowledge_sources"] = knowledge_sources(chunks, result["knowledge_refs"])
        result["evidence_event_ids"] = [e.id for e in events]
        result["routing"] = {
            "mode": routed.mode,
            "fallback_errors": routed.fallback_errors,
            "redacted_secrets": routed.redacted_secrets,
            "knowledge_note": knowledge_note,
            "duration_seconds": round(routed.response.duration_seconds, 2),
        }
        return self.analyses.save("alert", alert_id, routed.provider, routed.model, routed.sanitized, result)
