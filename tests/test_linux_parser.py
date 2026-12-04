from datetime import UTC, datetime

import pytest

from soc_copilot.ingestion.linux_fields import extract_auth_details
from soc_copilot.ingestion.parsers.linux_syslog import LinuxSyslogParser
from soc_copilot.models import NormalizedEvent, Outcome, ParseError, SourceType


@pytest.fixture
def parser(reference_time):
    return LinuxSyslogParser(reference_time=reference_time)


@pytest.mark.parametrize(
    "message, username, source_ip, outcome",
    [
        ("Failed password for root from 203.0.113.45 port 52230 ssh2",
         "root", "203.0.113.45", Outcome.FAILURE),
        ("Failed password for invalid user admin from 203.0.113.45 port 1 ssh2",
         "admin", "203.0.113.45", Outcome.FAILURE),
        ("Accepted publickey for alice from 10.20.0.15 port 60122 ssh2: ED25519 SHA256:x",
         "alice", "10.20.0.15", Outcome.SUCCESS),
        ("Invalid user test from 198.51.100.200 port 41044",
         "test", "198.51.100.200", Outcome.FAILURE),
        ("pam_unix(su:auth): authentication failure; logname=bob uid=1003 euid=0 tty=pts/1 "
         "ruser=bob rhost=  user=root", "root", None, Outcome.FAILURE),
        ("deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/ls",
         "deploy", None, Outcome.SUCCESS),
        ("deploy : 3 incorrect password attempts ; TTY=pts/0 ; USER=root ; COMMAND=/bin/bash",
         "deploy", None, Outcome.FAILURE),
        ("pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)",
         "deploy", None, Outcome.SUCCESS),
        ("new user: name=sysupdate, UID=0, GID=0, home=/root",
         "sysupdate", None, Outcome.SUCCESS),
        ("Connection closed by authenticating user root 2001:db8::45 port 40112 [preauth]",
         "root", "2001:db8::45", Outcome.UNKNOWN),
        ("Server listening on 0.0.0.0 port 22.", None, None, Outcome.UNKNOWN),
    ],
)
def test_extract_auth_details(message, username, source_ip, outcome):
    details = extract_auth_details(message)
    assert details.username == username
    assert details.source_ip == source_ip
    assert details.outcome is outcome


def test_parse_bsd_syslog_line(parser):
    line = "Nov 28 08:15:08 web01 sshd[2249]: Failed password for root from 203.0.113.45 port 52230 ssh2"
    event = parser.parse_line(line, 4, "auth.log")

    assert isinstance(event, NormalizedEvent)
    assert event.source_type is SourceType.LINUX
    assert event.timestamp == datetime(2026, 11, 28, 8, 15, 8, tzinfo=UTC)
    assert event.host == "web01"
    assert event.process_name == "sshd"
    assert event.username == "root"
    assert event.source_ip == "203.0.113.45"
    assert event.outcome is Outcome.FAILURE
    assert event.message.startswith("Failed password")
    assert event.raw == line
    assert event.line_number == 4


def test_parse_iso_syslog_line(parser):
    line = "2026-11-28T10:05:33.412907+00:00 web02 sshd[812]: Failed password for root from 2001:db8::45 port 1 ssh2"
    event = parser.parse_line(line, 1, "auth.log")

    assert isinstance(event, NormalizedEvent)
    assert event.timestamp == datetime(2026, 11, 28, 10, 5, 33, 412907, tzinfo=UTC)
    assert event.host == "web02"
    assert event.source_ip == "2001:db8::45"


@pytest.mark.parametrize(
    "line",
    [
        "this line is corrupted",
        "Foo 28 08:15:08 web01 sshd[1]: unknown month",
        "Feb 30 08:15:08 web01 sshd[1]: impossible date",
    ],
)
def test_malformed_lines_return_parse_error(parser, line):
    result = parser.parse_line(line, 7, "auth.log")
    assert isinstance(result, ParseError)
    assert result.line_number == 7


def test_overlong_line_is_rejected(reference_time):
    parser = LinuxSyslogParser(max_line_length=50, reference_time=reference_time)
    result = parser.parse_line("Nov 28 08:15:08 web01 sshd[1]: " + "A" * 100, 1, "auth.log")
    assert isinstance(result, ParseError)
    assert "exceeds" in result.reason


def test_parse_sample_file(parser, samples_dir):
    results = list(parser.parse(samples_dir / "linux_auth.log"))
    events = [r for r in results if isinstance(r, NormalizedEvent)]
    errors = [r for r in results if isinstance(r, ParseError)]

    assert len(results) == 23
    assert len(errors) == 1
    assert errors[0].line_number == 20
    failures_from_attacker = [
        e for e in events if e.source_ip == "203.0.113.45" and e.outcome is Outcome.FAILURE
    ]
    assert len(failures_from_attacker) == 8
