"""Suspicious PowerShell usage: obfuscation, hidden windows, download cradles, credential tools."""

from __future__ import annotations

import re
from collections.abc import Sequence

from soc_copilot.detection.models import AlertCandidate, Severity
from soc_copilot.detection.rules.base import DetectionRule
from soc_copilot.models import EventRecord

POWERSHELL_EVENT_IDS = {"4103", "4104"}

INDICATORS: dict[str, re.Pattern[str]] = {
    "encoded_command": re.compile(
        r"-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{16,}|FromBase64String", re.IGNORECASE
    ),
    "hidden_or_bypass": re.compile(
        r"-w(?:indowstyle)?\s+hidden|-nop(?:rofile)?\b|-(?:ep|executionpolicy)\s+bypass",
        re.IGNORECASE,
    ),
    "download": re.compile(
        r"DownloadString|DownloadFile|Net\.WebClient|Invoke-WebRequest|\biwr\b|"
        r"Start-BitsTransfer|Invoke-RestMethod",
        re.IGNORECASE,
    ),
    "dynamic_execution": re.compile(r"\bIEX\b|Invoke-Expression", re.IGNORECASE),
    "credential_access": re.compile(r"mimikatz|sekurlsa|Invoke-Mimikatz|lsadump", re.IGNORECASE),
    "amsi_bypass": re.compile(r"AmsiUtils|amsiInitFailed|AmsiScanBuffer", re.IGNORECASE),
}

_TECHNIQUES_BY_INDICATOR = {
    "encoded_command": "T1027",
    "download": "T1105",
    "credential_access": "T1003.001",
    "amsi_bypass": "T1027",
}


def is_powershell_event(event: EventRecord) -> bool:
    if event.event_id in POWERSHELL_EVENT_IDS and event.source_type == "windows":
        return True
    process = (event.process_name or "").lower()
    return "powershell" in process or "pwsh" in process


class SuspiciousPowerShellRule(DetectionRule):
    rule_id = "EXEC-001"
    name = "Suspicious PowerShell activity"
    description = "PowerShell command lines or script blocks with known attacker tradecraft."
    default_severity = Severity.MEDIUM
    mitre_techniques = ("T1059.001",)

    def evaluate(self, events: Sequence[EventRecord]) -> list[AlertCandidate]:
        candidates: list[AlertCandidate] = []
        for event in events:
            if not is_powershell_event(event):
                continue
            matched = {
                name: match.group(0)
                for name, pattern in INDICATORS.items()
                if (match := pattern.search(event.message))
            }
            if not matched:
                continue
            candidates.append(self._build(event, matched))
        return candidates

    def _build(self, event: EventRecord, matched: dict[str, str]) -> AlertCandidate:
        if (
            "credential_access" in matched
            or "amsi_bypass" in matched
            or {"download", "dynamic_execution"} <= matched.keys()
            or len(matched) >= 3
        ):
            severity = Severity.CRITICAL
        elif len(matched) == 2:
            severity = Severity.HIGH
        else:
            severity = Severity.MEDIUM

        mitre = ["T1059.001"]
        for name in matched:
            technique = _TECHNIQUES_BY_INDICATOR.get(name)
            if technique and technique not in mitre:
                mitre.append(technique)

        indicator_list = ", ".join(sorted(matched))
        return self.candidate(
            f"Suspicious PowerShell on {event.host or 'unknown host'} ({indicator_list})",
            f"PowerShell activity (event {event.event_id or 'n/a'}) matched {len(matched)} "
            f"suspicious indicator(s): {indicator_list}. Legitimate admin scripts can use some "
            "of these options, so review the full command and its parent process.",
            [event],
            dedup_parts=(str(event.id),),
            severity=severity,
            evidence={"indicators": matched, "event_id": event.event_id},
            mitre=mitre,
        )
