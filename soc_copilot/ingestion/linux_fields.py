"""Syslog line layouts and field extraction from Linux authentication messages."""

from __future__ import annotations

import re
from dataclasses import dataclass

from soc_copilot.ingestion.fields import clean_value, normalize_ip
from soc_copilot.models import Outcome

# Classic syslog: "Nov 28 08:15:02 web01 sshd[1234]: message"
BSD_SYSLOG_LINE = re.compile(
    r"^(?P<month>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<program>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<message>.*)$"
)
# Modern rsyslog / journald forwarding: "2026-11-28T08:15:02.123456+00:00 web01 sshd[1234]: ..."
ISO_SYSLOG_LINE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(?P<host>\S+)\s+(?P<program>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<message>.*)$"
)

_IP = r"(?P<ip>[0-9A-Fa-f:.]+)"
_AUTH_PATTERNS: tuple[tuple[re.Pattern[str], Outcome], ...] = (
    (re.compile(rf"Failed \S+ for (?:invalid user )?(?P<user>\S+) from {_IP}"), Outcome.FAILURE),
    (re.compile(rf"Accepted \S+ for (?P<user>\S+) from {_IP}"), Outcome.SUCCESS),
    (re.compile(rf"Invalid user (?P<user>\S*) from {_IP}"), Outcome.FAILURE),
    (re.compile(r"authentication failure;.*?rhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?"),
     Outcome.FAILURE),
    (re.compile(rf"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) "
                rf"from {_IP}"), Outcome.FAILURE),
    (re.compile(rf"Disconnected from (?:authenticating |invalid )?user (?P<user>\S+) {_IP}"),
     Outcome.UNKNOWN),
    (re.compile(rf"Connection closed by (?:authenticating |invalid )?user (?P<user>\S+) {_IP}"),
     Outcome.UNKNOWN),
    (re.compile(rf"Connection closed by {_IP}"), Outcome.UNKNOWN),
    (re.compile(r"^\s*(?P<user>\S+) : .*(?:incorrect password attempts?|NOT in sudoers)"),
     Outcome.FAILURE),
    (re.compile(r"^\s*(?P<user>\S+) : .*COMMAND="), Outcome.SUCCESS),
    (re.compile(r"session opened for user (?P<user>[^\s(]+)"), Outcome.SUCCESS),
    (re.compile(r"session closed for user (?P<user>[^\s(]+)"), Outcome.UNKNOWN),
    (re.compile(r"new user: name=(?P<user>[^,\s]+)"), Outcome.SUCCESS),
    (re.compile(r"FAILED su for (?P<user>\S+)"), Outcome.FAILURE),
)


@dataclass(slots=True)
class AuthDetails:
    username: str | None = None
    source_ip: str | None = None
    outcome: Outcome = Outcome.UNKNOWN


def extract_auth_details(message: str) -> AuthDetails:
    """Return username, source IP and outcome from the first matching auth pattern."""
    for pattern, outcome in _AUTH_PATTERNS:
        match = pattern.search(message)
        if match is None:
            continue
        groups = match.groupdict()
        return AuthDetails(
            username=clean_value(groups.get("user")),
            source_ip=normalize_ip(groups.get("ip")),
            outcome=outcome,
        )
    return AuthDetails()
