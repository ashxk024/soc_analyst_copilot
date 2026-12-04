"""Authentication rules: repeated failures, password spraying, success after failures."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import timedelta

from soc_copilot.detection.models import AlertCandidate, Severity
from soc_copilot.detection.rules.base import DetectionRule, is_auth_failure, is_logon_success
from soc_copilot.models import EventRecord


def _cluster_by_time(events: list[EventRecord], window: timedelta) -> list[list[EventRecord]]:
    """Split time-sorted events into bursts; a burst lasts at most `window` from its first event."""
    clusters: list[list[EventRecord]] = []
    for event in events:
        if clusters and event.timestamp - clusters[-1][0].timestamp <= window:
            clusters[-1].append(event)
        else:
            clusters.append([event])
    return clusters


class RepeatedFailedLoginRule(DetectionRule):
    rule_id = "AUTH-001"
    name = "Repeated failed logins"
    description = "Many failed logons from one source within a short time window."
    default_severity = Severity.MEDIUM
    mitre_techniques = ("T1110",)

    def __init__(self, threshold: int = 5, window_seconds: int = 300, spray_users: int = 3) -> None:
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)
        self.spray_users = spray_users

    def evaluate(self, events: Sequence[EventRecord]) -> list[AlertCandidate]:
        groups: dict[str, list[EventRecord]] = defaultdict(list)
        for event in events:
            if event.timestamp is None or not is_auth_failure(event):
                continue
            key = event.source_ip or f"{event.host or '?'}/{event.username or '?'}"
            groups[key].append(event)

        candidates: list[AlertCandidate] = []
        for key, failures in groups.items():
            for burst in _cluster_by_time(failures, self.window):
                if len(burst) < self.threshold:
                    continue
                candidates.append(self._build(key, burst))
        return candidates

    def _build(self, key: str, burst: list[EventRecord]) -> AlertCandidate:
        usernames = sorted({e.username for e in burst if e.username})
        hosts = sorted({e.host for e in burst if e.host})
        is_spray = len(usernames) >= self.spray_users
        severity = self.default_severity
        if is_spray or len(burst) >= 2 * self.threshold:
            severity = Severity.HIGH

        source_ip = burst[0].source_ip
        origin = f"source IP {source_ip}" if source_ip else f"{key}"
        title = (
            f"Possible password spraying from {origin}" if is_spray
            else f"{len(burst)} failed logins from {origin}"
        )
        seconds = int((burst[-1].timestamp - burst[0].timestamp).total_seconds())
        description = (
            f"{len(burst)} failed authentication attempts from {origin} within {seconds} seconds "
            f"against {len(usernames)} account(s) on {len(hosts)} host(s)."
        )
        mitre = ["T1110", "T1110.003"] if is_spray else ["T1110"]
        return self.candidate(
            title, description, burst,
            dedup_parts=(key, str(burst[0].id)),
            severity=severity,
            evidence={
                "failed_attempts": len(burst),
                "window_seconds": seconds,
                "targeted_users": usernames,
                "hosts": hosts,
                "threshold": self.threshold,
            },
            mitre=mitre,
            username=usernames[0] if len(usernames) == 1 else None,
            host=hosts[0] if len(hosts) == 1 else None,
        )


class SuccessAfterFailuresRule(DetectionRule):
    rule_id = "AUTH-002"
    name = "Successful login after repeated failures"
    description = "A successful logon from a source that just produced several failed logons."
    default_severity = Severity.HIGH
    mitre_techniques = ("T1110", "T1078")

    def __init__(self, min_failures: int = 3, window_seconds: int = 900) -> None:
        self.min_failures = min_failures
        self.window = timedelta(seconds=window_seconds)

    def evaluate(self, events: Sequence[EventRecord]) -> list[AlertCandidate]:
        failures_by_ip: dict[str, list[EventRecord]] = defaultdict(list)
        candidates: list[AlertCandidate] = []

        for event in events:
            if event.timestamp is None or not event.source_ip:
                continue
            if is_auth_failure(event):
                failures_by_ip[event.source_ip].append(event)
                continue
            if not is_logon_success(event):
                continue

            recent = [
                f for f in failures_by_ip[event.source_ip]
                if timedelta(0) <= event.timestamp - f.timestamp <= self.window
            ]
            if len(recent) < self.min_failures:
                continue
            failed_users = sorted({f.username for f in recent if f.username})
            candidates.append(
                self.candidate(
                    f"Successful login for {event.username or 'unknown user'} after "
                    f"{len(recent)} failures from {event.source_ip}",
                    f"Account '{event.username}' logged on to {event.host} from "
                    f"{event.source_ip} after {len(recent)} failed attempts from the same source. "
                    "This may indicate a successful brute-force attack; it may also be a user "
                    "who mistyped a password several times.",
                    [*recent, event],
                    dedup_parts=(event.source_ip, str(event.id)),
                    evidence={
                        "prior_failures": len(recent),
                        "failed_usernames": failed_users,
                        "successful_username": event.username,
                        "success_event_id": event.id,
                    },
                    host=event.host,
                    username=event.username,
                    source_ip=event.source_ip,
                )
            )
        return candidates
