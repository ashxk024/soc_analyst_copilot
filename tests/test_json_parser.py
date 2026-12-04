import json
from datetime import UTC, datetime

import pytest

from soc_copilot.ingestion.parsers.json_parser import JsonLogParser, classify_record
from soc_copilot.models import NormalizedEvent, Outcome, ParseError, SourceFormat, SourceType


@pytest.fixture
def parser():
    return JsonLogParser()


def _split(results):
    results = list(results)
    events = [r for r in results if isinstance(r, NormalizedEvent)]
    errors = [r for r in results if isinstance(r, ParseError)]
    return events, errors


def test_classify_record():
    assert classify_record({"ProviderName": "x"}) is SourceType.WINDOWS
    assert classify_record({"winlog": {"event_id": 1}}) is SourceType.WINDOWS
    assert classify_record({"MESSAGE": "x", "_HOSTNAME": "h"}) is SourceType.LINUX
    assert classify_record({"source_type": "LINUX"}) is SourceType.LINUX
    assert classify_record({"source_type": "firewall"}) is SourceType.GENERIC
    assert classify_record({"message": "x"}) is SourceType.GENERIC


def test_windows_json_array_sample(parser, samples_dir):
    events, errors = _split(parser.parse(samples_dir / "windows_security.json"))
    assert len(events) == 12
    assert errors == []

    first = events[0]
    assert first.source_type is SourceType.WINDOWS
    assert first.source_format is SourceFormat.JSON
    assert first.event_id == "4625"
    assert first.timestamp == datetime(2026, 11, 28, 9, 2, 11, tzinfo=UTC)
    assert first.host == "WS-FIN-01.corp.example"
    assert first.username == "jsmith"
    assert first.source_ip == "198.51.100.23"
    assert first.outcome is Outcome.FAILURE
    assert first.line_number == 1

    by_id = {e.event_id: e for e in events}
    assert by_id["4624"].outcome is Outcome.SUCCESS
    assert by_id["4688"].process_name.endswith("powershell.exe")
    assert by_id["4688"].username == "jsmith"
    assert by_id["4720"].username == "svc_backup2"
    assert by_id["4634"].timestamp == datetime(2026, 11, 28, 9, 30, tzinfo=UTC)

    incomplete = events[-1]
    assert incomplete.timestamp is None
    assert incomplete.username is None
    assert incomplete.message == incomplete.raw


def test_journald_jsonl_sample_with_malformed_line(parser, samples_dir):
    events, errors = _split(parser.parse(samples_dir / "linux_journal.jsonl"))
    assert len(events) == 6
    assert len(errors) == 1
    assert errors[0].line_number == 6
    assert "invalid JSON" in errors[0].reason

    first = events[0]
    assert first.source_type is SourceType.LINUX
    assert first.host == "db01"
    assert first.process_name == "sshd"
    assert first.username == "postgres"
    assert first.source_ip == "198.51.100.200"
    assert first.outcome is Outcome.FAILURE
    assert first.timestamp == datetime(2026, 11, 28, 8, 14, 55, tzinfo=UTC)

    declared_linux = events[-1]
    assert declared_linux.host == "vpn-gw01"
    assert declared_linux.process_name == "openvpn"
    assert declared_linux.username == "contractor7"
    assert declared_linux.source_ip == "192.0.2.140"


def test_ecs_style_nested_record(parser, write_file):
    record = {
        "@timestamp": "2026-11-28T10:00:00Z",
        "winlog": {"event_id": 4625, "event_data": {"TargetUserName": "eve", "IpAddress": "10.1.1.9"}},
        "host": {"name": "srv-01"},
        "event": {"outcome": "failure"},
        "message": "An account failed to log on.",
    }
    path = write_file("ecs.jsonl", json.dumps(record) + "\n")
    events, errors = _split(parser.parse(path))

    assert errors == []
    event = events[0]
    assert event.source_type is SourceType.WINDOWS
    assert event.event_id == "4625"
    assert event.host == "srv-01"
    assert event.username == "eve"
    assert event.source_ip == "10.1.1.9"
    assert event.outcome is Outcome.FAILURE


def test_non_object_and_empty_records_are_errors(parser, write_file):
    path = write_file("bad.jsonl", '[1, 2]\n"text"\n{}\n\n{"message": "ok"}\n')
    results = list(parser.parse(path))
    # A file starting with '[' is treated as one JSON document; this one is invalid as a whole.
    assert len(results) == 1 and isinstance(results[0], ParseError)

    path = write_file("bad2.jsonl", '"text"\n{}\n\n{"message": "ok"}\n')
    events, errors = _split(parser.parse(path))
    assert [e.line_number for e in errors] == [1, 2]
    assert len(events) == 1
    assert events[0].source_type is SourceType.GENERIC


def test_invalid_json_array_yields_single_error(parser, write_file):
    path = write_file("broken.json", '[{"Id": 1},\n {"Id": 2')
    results = list(parser.parse(path))
    assert len(results) == 1
    assert isinstance(results[0], ParseError)


def test_single_object_document(parser, write_file):
    path = write_file("single.json", '{\n  "message": "hello",\n  "host": "h1"\n}\n')
    events, errors = _split(parser.parse(path))
    assert errors == []
    assert len(events) == 1
    assert events[0].host == "h1"


def test_utf16_powershell_export_is_decoded(parser, write_file):
    content = json.dumps([{"Id": 4624, "MachineName": "PC-Ü", "Message": "ok"}])
    path = write_file("utf16.json", content, encoding="utf-16")
    events, errors = _split(parser.parse(path))
    assert errors == []
    assert events[0].host == "PC-Ü"
