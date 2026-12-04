"""Account activity: new accounts, privileged group changes, root-equivalent users, lockouts."""

from __future__ import annotations

import re
from collections.abc import Sequence

from soc_copilot.detection.models import AlertCandidate, Severity
from soc_copilot.detection.rules.base import DetectionRule
from soc_copilot.models import EventRecord

_LINUX_NEW_USER = re.compile(r"new user: name=(?P<name>[^,\s]+),\s*UID=(?P<uid>\d+)")
_WINDOWS_ACCOUNT_EVENTS: dict[str, tuple[Severity, str, list[str]]] = {
    "4720": (Severity.MEDIUM, "A user account was created", ["T1136.001"]),
    "4728": (Severity.HIGH, "A member was added to a security-enabled global group", ["T1098"]),
    "4732": (Severity.HIGH, "A member was added to a security-enabled local group", ["T1098"]),
    "4756": (Severity.HIGH, "A member was added to a security-enabled universal group", ["T1098"]),
    "4740": (Severity.LOW, "A user account was locked out", ["T1110"]),
}
_CREATOR_ACCOUNT = re.compile(r"Subject:.*?Account Name:\s*(\S+)", re.DOTALL)


class AccountActivityRule(DetectionRule):
    rule_id = "PERS-001"
    name = "Suspicious account activity"
    description = "Account creation, privileged group changes and account lockouts."
    default_severity = Severity.MEDIUM

    def evaluate(self, events: Sequence[EventRecord]) -> list[AlertCandidate]:
        candidates: list[AlertCandidate] = []
        for event in events:
            if event.source_type == "windows" and event.event_id in _WINDOWS_ACCOUNT_EVENTS:
                candidates.append(self._windows(event))
            elif event.source_type == "linux":
                match = _LINUX_NEW_USER.search(event.message)
                if match:
                    candidates.append(self._linux_new_user(event, match))
        return candidates

    def _windows(self, event: EventRecord) -> AlertCandidate:
        severity, summary, mitre = _WINDOWS_ACCOUNT_EVENTS[event.event_id]
        creator_match = _CREATOR_ACCOUNT.search(event.message)
        actor = creator_match.group(1) if creator_match else None
        return self.candidate(
            f"{summary}: {event.username or 'unknown'} on {event.host}",
            f"Windows event {event.event_id}: {summary.lower()} (target account "
            f"'{event.username}', performed by '{actor or 'unknown'}').",
            [event], dedup_parts=(str(event.id),), severity=severity,
            evidence={"event_id": event.event_id, "target_account": event.username, "actor": actor},
            mitre=mitre,
        )

    def _linux_new_user(self, event: EventRecord, match: re.Match[str]) -> AlertCandidate:
        uid = int(match["uid"])
        root_equivalent = uid == 0
        return self.candidate(
            f"New {'root-equivalent (UID 0) ' if root_equivalent else ''}user "
            f"'{match['name']}' created on {event.host}",
            f"A local account '{match['name']}' was created with UID {uid}."
            + (" UID 0 grants full root privileges and is a common backdoor technique."
               if root_equivalent else ""),
            [event], dedup_parts=(str(event.id),),
            severity=Severity.CRITICAL if root_equivalent else Severity.MEDIUM,
            evidence={"new_user": match["name"], "uid": uid},
            mitre=["T1136.001"],
            username=match["name"],
        )
