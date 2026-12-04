"""Events involving IP addresses listed in threat intelligence."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Sequence

from soc_copilot.detection.models import AlertCandidate, Severity
from soc_copilot.detection.rules.base import DetectionRule
from soc_copilot.detection.threat_intel import ThreatIntel, ThreatIntelEntry
from soc_copilot.models import EventRecord

_IPV4_IN_TEXT = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class ThreatIntelIpRule(DetectionRule):
    rule_id = "TI-001"
    name = "Known malicious IP address"
    description = "An event's source IP, or an IP in its message, matches threat intelligence."
    default_severity = Severity.HIGH
    mitre_techniques = ("T1071",)

    def __init__(self, intel: ThreatIntel) -> None:
        self.intel = intel

    def evaluate(self, events: Sequence[EventRecord]) -> list[AlertCandidate]:
        if not len(self.intel):
            return []
        groups: dict[tuple[str, str], list[EventRecord]] = defaultdict(list)
        entries: dict[str, ThreatIntelEntry] = {}
        locations: dict[str, set[str]] = defaultdict(set)

        for event in events:
            for address, location in self._addresses(event):
                entry = self.intel.lookup(address)
                if entry is None:
                    continue
                key = (address, event.host or "?")
                if not groups[key] or groups[key][-1].id != event.id:
                    groups[key].append(event)
                entries[address] = entry
                locations[address].add(location)

        candidates: list[AlertCandidate] = []
        for (address, host), matched in groups.items():
            entry = entries[address]
            where = " and ".join(sorted(locations[address]))
            candidates.append(
                self.candidate(
                    f"Threat intel match: {address} on {host}",
                    f"{len(matched)} event(s) on {host} reference {address} ({where}), which "
                    f"matches indicator {entry.indicator}: {entry.description}. Intelligence "
                    "feeds can be outdated; verify the indicator before acting.",
                    matched,
                    dedup_parts=(address, host),
                    severity=entry.severity,
                    evidence={
                        "ip": address,
                        "indicator": entry.indicator,
                        "intel_description": entry.description,
                        "seen_in": sorted(locations[address]),
                        "event_count": len(matched),
                    },
                    host=None if host == "?" else host,
                    source_ip=address,
                )
            )
        return candidates

    @staticmethod
    def _addresses(event: EventRecord) -> list[tuple[str, str]]:
        found: list[tuple[str, str]] = []
        if event.source_ip:
            found.append((event.source_ip, "source IP"))
        for address in _IPV4_IN_TEXT.findall(event.message):
            if address != event.source_ip:
                found.append((address, "message text"))
        return found
