"""Field extraction from Windows Security event message text."""

from __future__ import annotations

import re
from typing import Any

from soc_copilot.ingestion.fields import clean_value, normalize_ip
from soc_copilot.models import Outcome

# Ordered by priority: the account an event is *about* beats the account that logged it.
_ACCOUNT_SECTIONS = (
    "New Logon:",
    "Account For Which Logon Failed:",
    "Target Account:",
    "New Account:",
    "Account That Was Locked Out:",
    "Account Whose Credentials Were Used:",
    "Target Subject:",
    "Subject:",
)
_IP_FIELDS = ("Source Network Address", "Client Address", "Network Address")
_PROCESS_FIELDS = ("New Process Name", "Process Name", "Application Name")


def _field_pattern(field_name: str) -> re.Pattern[str]:
    return re.compile(rf"^[ \t]*{re.escape(field_name)}:[ \t]*(.*?)[ \t]*$", re.MULTILINE)


_ACCOUNT_NAME = _field_pattern("Account Name")
_IP_PATTERNS = [_field_pattern(name) for name in _IP_FIELDS]
_PROCESS_PATTERNS = [_field_pattern(name) for name in _PROCESS_FIELDS]


def _search_first(patterns: list[re.Pattern[str]], text: str) -> str | None:
    for pattern in patterns:
        for match in pattern.finditer(text):
            value = clean_value(match.group(1))
            if value is not None:
                return value
    return None


def extract_username(message: str) -> str | None:
    for section in _ACCOUNT_SECTIONS:
        start = message.find(section)
        if start == -1:
            continue
        match = _ACCOUNT_NAME.search(message, start + len(section))
        if match:
            value = clean_value(match.group(1))
            if value is not None:
                return value
    return None


def extract_source_ip(message: str) -> str | None:
    for pattern in _IP_PATTERNS:
        for match in pattern.finditer(message):
            address = normalize_ip(match.group(1))
            if address is not None:
                return address
    return None


def extract_process_name(message: str) -> str | None:
    return _search_first(_PROCESS_PATTERNS, message)


def outcome_from_keywords(keywords: Any) -> Outcome:
    """Map 'Audit Success' / 'Audit Failure' keywords (string or list) to an Outcome."""
    if isinstance(keywords, (list, tuple)):
        text = " ".join(str(item) for item in keywords)
    elif isinstance(keywords, str):
        text = keywords
    else:
        return Outcome.UNKNOWN

    lowered = text.lower()
    if "audit failure" in lowered or lowered.strip() == "failure":
        return Outcome.FAILURE
    if "audit success" in lowered or lowered.strip() == "success":
        return Outcome.SUCCESS
    return Outcome.UNKNOWN
