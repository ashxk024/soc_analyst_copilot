"""Unusual process execution: known attacker tools, abused system binaries, risky sudo commands."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from soc_copilot.detection.models import AlertCandidate, Severity
from soc_copilot.detection.rules.base import DetectionRule, process_basename
from soc_copilot.models import EventRecord

PROCESS_CREATION_IDS = {"4688"}
_COMMAND_LINE = re.compile(r"Process Command Line:\s*(.+)")
_CREATOR = re.compile(r"Creator Process Name:\s*(.+)")
_SUDO_COMMAND = re.compile(r"COMMAND=(.+)$")
_DOWNLOAD_TO_TEMP = re.compile(
    r"\b(?:wget|curl)\b.*(?:https?://|ftp://).*|\b(?:wget|curl)\b.*\s(?:-O|-o)\s*/(?:tmp|dev/shm)",
    re.IGNORECASE,
)
_REVERSE_SHELL = re.compile(r"\b(?:nc|ncat|netcat)\b.*\s-e\s|/dev/tcp/|bash\s+-i\s+>&", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class ProcessSignature:
    severity: Severity
    reason: str
    techniques: tuple[str, ...]


SUSPICIOUS_PROCESSES: dict[str, ProcessSignature] = {
    "ntdsutil.exe": ProcessSignature(Severity.HIGH, "AD database utility, used to dump NTDS.dit", ("T1003.003",)),
    "mimikatz.exe": ProcessSignature(Severity.CRITICAL, "credential theft tool", ("T1003.001",)),
    "procdump.exe": ProcessSignature(Severity.HIGH, "memory dump tool often aimed at LSASS", ("T1003.001",)),
    "procdump64.exe": ProcessSignature(Severity.HIGH, "memory dump tool often aimed at LSASS", ("T1003.001",)),
    "vssadmin.exe": ProcessSignature(Severity.HIGH, "shadow copy management (deletion or NTDS copy)", ("T1490", "T1003.003")),
    "psexec.exe": ProcessSignature(Severity.HIGH, "remote service execution tool", ("T1569.002",)),
    "psexesvc.exe": ProcessSignature(Severity.HIGH, "PsExec service binary", ("T1569.002",)),
    "mshta.exe": ProcessSignature(Severity.HIGH, "HTML application host abused to run scripts", ("T1218",)),
    "certutil.exe": ProcessSignature(Severity.MEDIUM, "certificate tool abused to download/decode files", ("T1105", "T1218")),
    "bitsadmin.exe": ProcessSignature(Severity.MEDIUM, "BITS client abused to download files", ("T1105",)),
    "regsvr32.exe": ProcessSignature(Severity.MEDIUM, "COM registration binary abused to run code", ("T1218",)),
    "rundll32.exe": ProcessSignature(Severity.LOW, "DLL loader frequently abused by malware", ("T1218",)),
    "wmic.exe": ProcessSignature(Severity.MEDIUM, "WMI command line used for remote execution", ("T1569.002",)),
    "whoami.exe": ProcessSignature(Severity.LOW, "user discovery command", ("T1033",)),
}

_CRITICAL_COMMAND_LINES = re.compile(
    r"ntdsutil.*\bifm\b|vssadmin.*delete\s+shadows|sekurlsa|lsass", re.IGNORECASE
)
_OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
_SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}


class UnusualProcessRule(DetectionRule):
    rule_id = "EXEC-002"
    name = "Unusual process execution"
    description = "Execution of attacker tools, abused system binaries or risky shell commands."
    default_severity = Severity.MEDIUM

    def evaluate(self, events: Sequence[EventRecord]) -> list[AlertCandidate]:
        candidates: list[AlertCandidate] = []
        for event in events:
            if event.source_type == "windows" and event.event_id in PROCESS_CREATION_IDS:
                candidate = self._check_windows(event)
            elif event.source_type == "linux" and (event.process_name or "").lower() == "sudo":
                candidate = self._check_sudo(event)
            else:
                candidate = None
            if candidate:
                candidates.append(candidate)
        return candidates

    def _check_windows(self, event: EventRecord) -> AlertCandidate | None:
        image = process_basename(event.process_name)
        command_match = _COMMAND_LINE.search(event.message)
        command_line = command_match.group(1).strip() if command_match else ""
        creator_match = _CREATOR.search(event.message)
        parent = process_basename(creator_match.group(1)) if creator_match else None

        if parent in _OFFICE_PARENTS and image in _SHELLS:
            return self.candidate(
                f"Office application {parent} spawned {image} on {event.host}",
                "A document-handling application started a command interpreter, a common "
                "sign of a malicious macro or exploit.",
                [event], dedup_parts=(str(event.id),), severity=Severity.HIGH,
                evidence={"parent": parent, "image": image, "command_line": command_line},
                mitre=["T1059.001"],
            )

        signature = SUSPICIOUS_PROCESSES.get(image or "")
        if signature is None:
            return None
        severity = signature.severity
        if _CRITICAL_COMMAND_LINES.search(command_line):
            severity = Severity.CRITICAL
        return self.candidate(
            f"{image} executed on {event.host or 'unknown host'}",
            f"{image} ({signature.reason}) was started by {event.username or 'an unknown user'}. "
            "Administrators may run this tool legitimately; confirm it was expected.",
            [event], dedup_parts=(str(event.id),), severity=severity,
            evidence={"image": event.process_name, "parent": parent,
                      "command_line": command_line, "reason": signature.reason},
            mitre=list(signature.techniques),
        )

    def _check_sudo(self, event: EventRecord) -> AlertCandidate | None:
        match = _SUDO_COMMAND.search(event.message)
        if not match or event.outcome != "success":
            return None
        command = match.group(1).strip()
        if _REVERSE_SHELL.search(command):
            severity, reason, mitre = Severity.CRITICAL, "possible reverse shell", ["T1548.003", "T1071"]
        elif _DOWNLOAD_TO_TEMP.search(command):
            severity, reason, mitre = Severity.MEDIUM, "file download with root privileges", ["T1548.003", "T1105"]
        else:
            return None
        return self.candidate(
            f"Risky sudo command by {event.username} on {event.host}: {reason}",
            f"User '{event.username}' ran '{command}' as root via sudo ({reason}).",
            [event], dedup_parts=(str(event.id),), severity=severity,
            evidence={"command": command, "reason": reason},
            mitre=mitre,
        )
