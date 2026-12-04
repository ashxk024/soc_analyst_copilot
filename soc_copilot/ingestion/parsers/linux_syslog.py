"""Parser for plain-text Linux authentication logs (/var/log/auth.log, /var/log/secure)."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from soc_copilot.ingestion.fields import clean_value
from soc_copilot.ingestion.fileio import iter_lines
from soc_copilot.ingestion.linux_fields import (
    BSD_SYSLOG_LINE,
    ISO_SYSLOG_LINE,
    extract_auth_details,
)
from soc_copilot.ingestion.parsers.base import LogParser
from soc_copilot.ingestion.timeutils import parse_iso_timestamp, parse_syslog_timestamp
from soc_copilot.models import (
    NormalizedEvent,
    ParseError,
    ParseResult,
    SourceFormat,
    SourceType,
)


class LinuxSyslogParser(LogParser):
    name = "linux_syslog"

    def parse(self, path: Path) -> Iterator[ParseResult]:
        for line_number, line in iter_lines(path):
            if not line.strip():
                continue
            yield self.parse_line(line, line_number, str(path))

    def parse_line(self, line: str, line_number: int, source_file: str) -> ParseResult:
        too_long = self.line_too_long(line_number, line)
        if too_long:
            return too_long

        bsd_match = BSD_SYSLOG_LINE.match(line)
        iso_match = None if bsd_match else ISO_SYSLOG_LINE.match(line)
        match = bsd_match or iso_match
        if match is None:
            return ParseError(line_number, "line does not match a syslog layout", line)

        try:
            if bsd_match:
                timestamp = parse_syslog_timestamp(
                    bsd_match["month"], bsd_match["day"], bsd_match["time"], self.reference_time
                )
            else:
                timestamp = parse_iso_timestamp(iso_match["timestamp"])
        except ValueError as exc:
            return ParseError(line_number, f"invalid timestamp: {exc}", line)
        if timestamp is None:
            return ParseError(line_number, "invalid timestamp", line)

        message = match["message"].strip()
        details = extract_auth_details(message)
        return NormalizedEvent(
            source_type=SourceType.LINUX,
            source_format=SourceFormat.TEXT,
            source_file=source_file,
            line_number=line_number,
            raw=line,
            message=message or line,
            timestamp=timestamp,
            host=clean_value(match["host"]),
            username=details.username,
            source_ip=details.source_ip,
            process_name=clean_value(match["program"]),
            outcome=details.outcome,
        )
