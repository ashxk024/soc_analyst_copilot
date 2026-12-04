from datetime import UTC, datetime, timedelta, timezone

import pytest

from soc_copilot.ingestion.fields import clean_value, first_value, lookup, normalize_ip
from soc_copilot.ingestion.timeutils import (
    format_timestamp,
    parse_syslog_timestamp,
    parse_timestamp,
)


# Timestamps

@pytest.mark.parametrize(
    "value, expected",
    [
        ("2026-11-28T09:02:11Z", datetime(2026, 11, 28, 9, 2, 11, tzinfo=UTC)),
        ("2026-11-28T09:02:11.4410000Z", datetime(2026, 11, 28, 9, 2, 11, 441000, tzinfo=UTC)),
        ("2026-11-28T11:02:11+02:00", datetime(2026, 11, 28, 9, 2, 11, tzinfo=UTC)),
        ("2026-11-28 09:02:11", datetime(2026, 11, 28, 9, 2, 11, tzinfo=UTC)),
        ("/Date(1795856531000)/", datetime(2026, 11, 28, 9, 2, 11, tzinfo=UTC)),
        (1795856531, datetime(2026, 11, 28, 9, 2, 11, tzinfo=UTC)),
        (1795856531000, datetime(2026, 11, 28, 9, 2, 11, tzinfo=UTC)),
        ("1795856531000000", datetime(2026, 11, 28, 9, 2, 11, tzinfo=UTC)),
    ],
)
def test_parse_timestamp_supported_formats(value, expected):
    assert parse_timestamp(value) == expected


@pytest.mark.parametrize("value", [None, "", "not a date", "2026-13-45", True, {"a": 1}])
def test_parse_timestamp_returns_none_for_invalid_input(value):
    assert parse_timestamp(value) is None


def test_parse_timestamp_converts_offset_to_utc():
    local = datetime(2026, 11, 28, 14, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    assert parse_timestamp(local) == datetime(2026, 11, 28, 8, 30, tzinfo=UTC)


def test_syslog_timestamp_uses_reference_year():
    reference = datetime(2026, 12, 3, tzinfo=UTC)
    assert parse_syslog_timestamp("Nov", "28", "08:15:02", reference) == datetime(
        2026, 11, 28, 8, 15, 2, tzinfo=UTC
    )


def test_syslog_timestamp_rolls_back_year_for_future_dates():
    reference = datetime(2027, 1, 2, tzinfo=UTC)
    result = parse_syslog_timestamp("Dec", "31", "23:59:59", reference)
    assert result.year == 2026


def test_syslog_timestamp_rejects_impossible_dates():
    with pytest.raises(ValueError):
        parse_syslog_timestamp("Feb", "30", "10:00:00", datetime(2026, 12, 3, tzinfo=UTC))


def test_format_timestamp_is_fixed_width_utc():
    value = datetime(2026, 11, 28, 9, 2, 11, tzinfo=UTC)
    assert format_timestamp(value) == "2026-11-28T09:02:11.000000Z"


# Field helpers

@pytest.mark.parametrize("value", [None, "", "  ", "-", "N/A", "null", {"x": 1}, ["a"]])
def test_clean_value_treats_placeholders_as_missing(value):
    assert clean_value(value) is None


def test_clean_value_trims_and_stringifies():
    assert clean_value("  jsmith ") == "jsmith"
    assert clean_value(4625) == "4625"


@pytest.mark.parametrize(
    "value, expected",
    [
        ("203.0.113.45", "203.0.113.45"),
        ("::ffff:10.0.0.5", "10.0.0.5"),
        ("[2001:db8::45]", "2001:db8::45"),
        ("-", None),
        ("999.1.1.1", None),
        ("localhost", None),
    ],
)
def test_normalize_ip(value, expected):
    assert normalize_ip(value) == expected


def test_lookup_supports_dotted_keys():
    record = {"host": {"name": "web01"}, "user.name": "flat"}
    assert lookup(record, "host.name") == "web01"
    assert lookup(record, "user.name") == "flat"
    assert lookup(record, "missing.key") is None


def test_first_value_skips_empty_candidates():
    record = {"TargetUserName": "-", "user": {"name": "alice"}}
    assert first_value(record, ["TargetUserName", "user.name"]) == "alice"
