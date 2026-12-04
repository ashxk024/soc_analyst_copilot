"""Groups related alerts into potential incidents using shared entities and time proximity."""

from __future__ import annotations

import hashlib
import ipaddress
import logging
from collections import defaultdict
from collections.abc import Sequence
from datetime import timedelta

from soc_copilot.detection.models import Alert, Severity
from soc_copilot.detection.store import AlertStore
from soc_copilot.investigation.models import CorrelationResult, Incident
from soc_copilot.investigation.store import IncidentStore
from soc_copilot.mitre import describe

logger = logging.getLogger(__name__)

# Accounts that appear everywhere would glue unrelated alerts together
GENERIC_ACCOUNTS = {"system", "local service", "network service", "anonymous logon", "-"}


class UnionFind:
    """Disjoint-set structure: merge groups in near-constant time."""

    def __init__(self, items: Sequence[str]) -> None:
        self.parent = {item: item for item in items}

    def find(self, item: str) -> str:
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, a: str, b: str) -> None:
        root_a, root_b = self.find(a), self.find(b)
        if root_a != root_b:
            self.parent[max(root_a, root_b)] = min(root_a, root_b)

    def groups(self) -> dict[str, list[str]]:
        result: dict[str, list[str]] = defaultdict(list)
        for item in self.parent:
            result[self.find(item)].append(item)
        return result


def _useful_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (address.is_loopback or address.is_unspecified)


def alert_entities(alert: Alert) -> set[tuple[str, str]]:
    entities: set[tuple[str, str]] = set()
    if alert.host:
        entities.add(("host", alert.host.lower()))
    if alert.username and alert.username.lower() not in GENERIC_ACCOUNTS and not alert.username.endswith("$"):
        entities.add(("user", alert.username.lower()))
    if alert.source_ip and _useful_ip(alert.source_ip):
        entities.add(("ip", alert.source_ip))
    for event_id in alert.event_ids:
        entities.add(("event", str(event_id)))
    return entities


def correlate_alerts(alerts: Sequence[Alert], window: timedelta) -> list[list[Alert]]:
    """Alerts sharing an entity are linked when they occur within `window` of each other."""
    by_id = {alert.alert_id: alert for alert in alerts}
    union_find = UnionFind(list(by_id))
    by_entity: dict[tuple[str, str], list[Alert]] = defaultdict(list)
    for alert in alerts:
        for entity in alert_entities(alert):
            by_entity[entity].append(alert)

    for members in by_entity.values():
        timed = sorted((a for a in members if a.first_seen), key=lambda a: a.first_seen)
        untimed = [a for a in members if not a.first_seen]
        for previous, current in zip(timed, timed[1:]):
            previous_end = previous.last_seen or previous.first_seen
            if current.first_seen - previous_end <= window:
                union_find.union(previous.alert_id, current.alert_id)
        for alert in untimed:
            union_find.union(alert.alert_id, members[0].alert_id)

    groups = [[by_id[i] for i in ids] for ids in union_find.groups().values()]
    for group in groups:
        group.sort(key=lambda a: (a.first_seen is None, a.first_seen, a.alert_id))
    return groups


def detect_patterns(alerts: Sequence[Alert]) -> list[str]:
    """Describe recognisable multi-stage sequences in chronological alert order."""
    rules = [a.rule_id for a in alerts]
    techniques = {t for a in alerts for t in a.mitre_techniques}
    patterns: list[str] = []

    def first_index(prefix: str) -> int | None:
        return next((i for i, rule in enumerate(rules) if rule.startswith(prefix)), None)

    if "AUTH-001" in rules and "AUTH-002" in rules:
        patterns.append("Repeated failed logins followed by a successful logon from the same source")
    auth_success, execution, persistence = first_index("AUTH-002"), first_index("EXEC"), first_index("PERS")
    if auth_success is not None and execution is not None and execution > auth_success:
        patterns.append("Suspicious execution after a successful logon by the same entity")
    if execution is not None and persistence is not None and persistence > execution:
        patterns.append("Account persistence after suspicious execution")
    if any(t.startswith("T1003") for t in techniques):
        patterns.append("Credential dumping activity")
    if "T1105" in techniques:
        patterns.append("Tool or payload download")
    if "TI-001" in rules:
        patterns.append("Communication with infrastructure listed in threat intelligence")
    hosts = {a.host.lower() for a in alerts if a.host}
    if len(hosts) > 1:
        patterns.append(f"Activity spans {len(hosts)} hosts")
    return patterns


def tactic_sequence(alerts: Sequence[Alert]) -> list[str]:
    sequence: list[str] = []
    for alert in alerts:
        for technique in describe(alert.mitre_techniques):
            if technique.tactic not in sequence:
                sequence.append(technique.tactic)
    return sequence


def build_incident(alerts: list[Alert]) -> Incident:
    anchor = alerts[0].alert_id
    incident_id = "INC-" + hashlib.sha256(anchor.encode()).hexdigest()[:10].upper()
    severity = max((a.severity for a in alerts), key=lambda s: s.rank)
    if len({a.rule_id for a in alerts}) >= 3:
        severity = severity.raised()

    patterns = detect_patterns(alerts)
    mitre: list[str] = []
    for alert in alerts:
        for technique in alert.mitre_techniques:
            if technique not in mitre:
                mitre.append(technique)

    entities = {
        "hosts": sorted({a.host for a in alerts if a.host}),
        "users": sorted({a.username for a in alerts if a.username}),
        "source_ips": sorted({a.source_ip for a in alerts if a.source_ip}),
    }
    timestamps_first = [a.first_seen for a in alerts if a.first_seen]
    timestamps_last = [a.last_seen or a.first_seen for a in alerts if a.first_seen]
    first_seen = min(timestamps_first) if timestamps_first else None
    last_seen = max(timestamps_last) if timestamps_last else None

    focus = entities["hosts"][0] if len(entities["hosts"]) == 1 else (
        entities["source_ips"][0] if entities["source_ips"] else "multiple entities")
    headline = patterns[0] if patterns else max(alerts, key=lambda a: a.severity.rank).title
    counts = defaultdict(int)
    for alert in alerts:
        counts[str(alert.severity)] += 1
    severity_text = ", ".join(f"{counts[str(s)]} {s}" for s in reversed(list(Severity)) if counts[str(s)])
    stages = " -> ".join(tactic_sequence(alerts)) or "n/a"
    summary = (
        f"{len(alerts)} related alert(s) ({severity_text}) between "
        f"{first_seen:%Y-%m-%d %H:%M} and {last_seen:%Y-%m-%d %H:%M} UTC. " if first_seen and last_seen
        else f"{len(alerts)} related alert(s) ({severity_text}). "
    ) + (
        f"Hosts: {', '.join(entities['hosts']) or '-'}; users: {', '.join(entities['users']) or '-'}; "
        f"source IPs: {', '.join(entities['source_ips']) or '-'}. Observed tactic order: {stages}."
    )
    return Incident(
        incident_id=incident_id,
        title=f"{headline} ({focus})",
        severity=severity,
        summary=summary,
        alert_ids=[a.alert_id for a in alerts],
        entities=entities,
        patterns=patterns,
        mitre_techniques=mitre,
        first_seen=first_seen,
        last_seen=last_seen,
    )


class CorrelationService:
    def __init__(
        self,
        alerts: AlertStore,
        incidents: IncidentStore,
        window_minutes: int = 120,
        min_single_alert_severity: Severity = Severity.HIGH,
    ) -> None:
        self.alerts = alerts
        self.incidents = incidents
        self.window = timedelta(minutes=window_minutes)
        self.min_single_alert_severity = min_single_alert_severity

    def run(self) -> CorrelationResult:
        alerts = [a for a in self.alerts.all_alerts() if a.status != "false_positive"]
        result = CorrelationResult(alerts_considered=len(alerts))
        incidents = [
            build_incident(group)
            for group in correlate_alerts(alerts, self.window)
            if len(group) > 1 or group[0].severity.rank >= self.min_single_alert_severity.rank
        ]
        result.incidents = len(incidents)
        result.new_incidents, result.removed_incidents = self.incidents.replace_incidents(incidents)
        logger.info("Correlation: %d alerts -> %d incidents", len(alerts), len(incidents))
        return result
