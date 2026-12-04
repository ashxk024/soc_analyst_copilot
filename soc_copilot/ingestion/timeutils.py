"""Timestamp parsing. Every parsed timestamp is returned as a timezone-aware UTC datetime."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
_DOTNET_DATE = re.compile(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/$")
_DIGITS = re.compile(r"^-?\d+(\.\d+)?$")
STORAGE_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def to_utc(value: datetime) -> datetime:
    """Naive datetimes are assumed to already be in UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def format_timestamp(value: datetime) -> str:
    """Fixed-width UTC format, so timestamps stored as text sort chronologically."""
    return to_utc(value).strftime(STORAGE_FORMAT)


def parse_epoch(value: float) -> datetime | None:
    """Accept seconds, milliseconds, microseconds or nanoseconds since the Unix epoch."""
    magnitude = abs(value)
    if magnitude >= 1e17:
        seconds = value / 1e9
    elif magnitude >= 1e14:
        seconds = value / 1e6
    elif magnitude >= 1e11:
        seconds = value / 1e3
    else:
        seconds = value
    try:
        return datetime.fromtimestamp(seconds, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def parse_iso_timestamp(value: str) -> datetime | None:
    try:
        return to_utc(datetime.fromisoformat(value.strip()))
    except ValueError:
        return None


def parse_timestamp(value: Any) -> datetime | None:
    """Parse ISO 8601 strings, epoch numbers and .NET '/Date(ms)/' strings."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        return to_utc(value)
    if isinstance(value, (int, float)):
        return parse_epoch(value)
    if not isinstance(value, str) or not value.strip():
        return None

    text = value.strip()
    dotnet_match = _DOTNET_DATE.match(text)
    if dotnet_match:
        return parse_epoch(int(dotnet_match.group(1)) / 1000)
    if _DIGITS.match(text):
        return parse_epoch(float(text))
    return parse_iso_timestamp(text)


def parse_syslog_timestamp(
    month: str, day: str, time_text: str, reference_time: datetime
) -> datetime:
    """Build a datetime from a year-less syslog stamp such as 'Nov 28 08:15:02'.

    The year is taken from reference_time. If that places the event more than a day in
    the future, the log must be from the previous year (e.g. December logs read in January).
    Raises ValueError for impossible dates.
    """
    month_number = MONTHS.get(month.lower())
    if month_number is None:
        raise ValueError(f"unknown month {month!r}")
    hour, minute, second = (int(part) for part in time_text.split(":"))
    reference_time = to_utc(reference_time)

    candidate = datetime(
        reference_time.year, month_number, int(day), hour, minute, second, tzinfo=UTC
    )
    if candidate > reference_time + timedelta(days=1):
        candidate = candidate.replace(year=reference_time.year - 1)
    return candidate
