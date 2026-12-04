"""Generic helpers for cleaning field values pulled out of log records."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from typing import Any

_EMPTY_MARKERS = {"", "-", "n/a", "na", "null", "none", "(null)", "unknown"}


def clean_value(value: Any) -> str | None:
    """Return a trimmed string, or None for empty, placeholder or non-scalar values."""
    if value is None or isinstance(value, (dict, list, tuple, set, bool)):
        return None
    text = str(value).strip()
    if text.lower() in _EMPTY_MARKERS:
        return None
    return text


def normalize_ip(value: Any) -> str | None:
    """Validate an IP address. IPv4-mapped IPv6 (::ffff:10.0.0.5) is reduced to IPv4."""
    text = clean_value(value)
    if text is None:
        return None
    text = text.strip("[]")
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


def lookup(record: Mapping[str, Any], key: str) -> Any:
    """Read a key, following dots into nested mappings ('host.name')."""
    if key in record:
        return record[key]
    current: Any = record
    for part in key.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def first_value(record: Mapping[str, Any], keys: Iterable[str]) -> str | None:
    """Return the first non-empty cleaned value among the candidate keys."""
    for key in keys:
        value = clean_value(lookup(record, key))
        if value is not None:
            return value
    return None


def first_raw(record: Mapping[str, Any], keys: Iterable[str]) -> Any:
    """Like first_value but returns the original object (useful for timestamps and lists)."""
    for key in keys:
        value = lookup(record, key)
        if value not in (None, "", [], {}):
            return value
    return None
