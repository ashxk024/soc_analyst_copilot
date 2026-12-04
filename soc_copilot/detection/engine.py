"""Runs detection rules over stored events and persists the resulting alerts."""

from __future__ import annotations

import logging
from collections.abc import Sequence

from soc_copilot.database import EventStore
from soc_copilot.detection.models import AlertCandidate, DetectionRunResult
from soc_copilot.detection.rules.base import DetectionRule
from soc_copilot.detection.store import AlertStore
from soc_copilot.models import EventRecord

logger = logging.getLogger(__name__)


class DetectionEngine:
    def __init__(self, rules: Sequence[DetectionRule]) -> None:
        self.rules = list(rules)

    def evaluate(
        self, events: Sequence[EventRecord], result: DetectionRunResult | None = None
    ) -> list[AlertCandidate]:
        """Run every rule. A failing rule is logged and skipped; the others still run."""
        result = result or DetectionRunResult()
        candidates: list[AlertCandidate] = []
        for rule in self.rules:
            try:
                matches = rule.evaluate(events)
            except Exception as exc:  # noqa: BLE001 - one broken rule must not stop detection
                logger.exception("Rule %s failed", rule.rule_id)
                result.rule_errors[rule.rule_id] = str(exc)
                continue
            result.by_rule[rule.rule_id] = len(matches)
            candidates.extend(matches)
        return candidates


class DetectionService:
    def __init__(self, events: EventStore, alerts: AlertStore, engine: DetectionEngine) -> None:
        self.events = events
        self.alerts = alerts
        self.engine = engine

    def run(self) -> DetectionRunResult:
        """Evaluate all stored events. Re-running is safe: duplicate alerts are merged."""
        result = DetectionRunResult()
        events = self.events.fetch_events()
        result.events_scanned = len(events)
        candidates = self.engine.evaluate(events, result)
        result.candidates = len(candidates)
        result.new_alerts, result.updated_alerts = self.alerts.upsert_alerts(candidates)
        logger.info(
            "Detection: %d events, %d candidates, %d new alerts, %d updated",
            result.events_scanned, result.candidates, result.new_alerts, result.updated_alerts,
        )
        return result
