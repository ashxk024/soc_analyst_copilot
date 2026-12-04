from datetime import UTC, datetime

from soc_copilot.ingestion.parsers.windows_text import WindowsTextParser
from soc_copilot.ingestion.windows_fields import (
    extract_process_name,
    extract_source_ip,
    extract_username,
    outcome_from_keywords,
)
from soc_copilot.models import NormalizedEvent, Outcome, ParseError, SourceFormat, SourceType

FAILED_LOGON_MESSAGE = (
    "An account failed to log on.\n\nSubject:\n\tSecurity ID:\t\tS-1-0-0\n"
    "\tAccount Name:\t\t-\n\nAccount For Which Logon Failed:\n\tSecurity ID:\t\tS-1-0-0\n"
    "\tAccount Name:\t\tjsmith\n\tAccount Domain:\t\tCORP\n\nNetwork Information:\n"
    "\tWorkstation Name:\tKALI-01\n\tSource Network Address:\t198.51.100.23\n"
)
PROCESS_MESSAGE = (
    "A new process has been created.\n\nCreator Subject:\n\tAccount Name:\t\tmlopez\n\n"
    "Target Subject:\n\tAccount Name:\t\t-\n\nProcess Information:\n"
    "\tNew Process Name:\tC:\\Windows\\System32\\ntdsutil.exe\n"
    "\tCreator Process Name:\tC:\\Windows\\System32\\cmd.exe\n"
)


# Message field extraction

def test_username_prefers_target_account_over_subject():
    assert extract_username(FAILED_LOGON_MESSAGE) == "jsmith"


def test_username_falls_back_to_subject_when_target_is_empty():
    assert extract_username(PROCESS_MESSAGE) == "mlopez"


def test_username_missing_returns_none():
    assert extract_username("No account fields here") is None


def test_source_ip_extraction():
    assert extract_source_ip(FAILED_LOGON_MESSAGE) == "198.51.100.23"
    assert extract_source_ip("Network Information:\n\tSource Network Address:\t-\n") is None
    assert extract_source_ip("\tClient Address:\t\t::ffff:10.0.0.9\n") == "10.0.0.9"


def test_process_name_prefers_new_process_and_ignores_creator():
    assert extract_process_name(PROCESS_MESSAGE) == "C:\\Windows\\System32\\ntdsutil.exe"
    assert extract_process_name("\tCaller Process Name:\t-\n") is None


def test_outcome_from_keywords():
    assert outcome_from_keywords(["Audit Failure"]) is Outcome.FAILURE
    assert outcome_from_keywords("Audit Success") is Outcome.SUCCESS
    assert outcome_from_keywords([]) is Outcome.UNKNOWN
    assert outcome_from_keywords(9232379236109516800) is Outcome.UNKNOWN


# wevtutil text parser

def test_windows_text_sample(samples_dir):
    parser = WindowsTextParser()
    results = list(parser.parse(samples_dir / "windows_security.txt"))
    events = [r for r in results if isinstance(r, NormalizedEvent)]
    errors = [r for r in results if isinstance(r, ParseError)]

    assert len(events) == 5
    assert len(errors) == 1
    assert "Event ID" in errors[0].reason

    first = events[0]
    assert first.source_type is SourceType.WINDOWS
    assert first.source_format is SourceFormat.TEXT
    assert first.event_id == "4625"
    assert first.timestamp == datetime(2026, 11, 29, 14, 20, 1, 441000, tzinfo=UTC)
    assert first.host == "DC-01.corp.example"
    assert first.username == "backup_admin"
    assert first.source_ip == "192.0.2.77"
    assert first.outcome is Outcome.FAILURE
    assert first.line_number == 1

    lockout = events[2]
    assert lockout.event_id == "4740"
    assert lockout.username == "backup_admin"

    process = events[4]
    assert process.event_id == "4688"
    assert process.process_name == "C:\\Windows\\System32\\ntdsutil.exe"
    assert process.username == "mlopez"


def test_windows_text_reports_stray_text(write_file):
    path = write_file(
        "stray.txt",
        "garbage before events\nEvent[0]:\n  Event ID: 4624\n  Computer: PC1\n  Description:\nhello\n",
    )
    results = list(WindowsTextParser().parse(path))
    assert isinstance(results[0], ParseError)
    assert isinstance(results[1], NormalizedEvent)
    assert results[1].host == "PC1"
    assert results[1].timestamp is None
    assert results[1].message == "hello"
