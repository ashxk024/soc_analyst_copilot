"""Parser for JSON logs: a JSON array, a single object, or JSON Lines (one object per line).

Each record is classified independently as a Windows event (Get-WinEvent / Winlogbeat style),
a Linux journald entry (journalctl -o json), or a generic security event.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from soc_copilot.ingestion.fields import clean_value, first_raw, first_value, normalize_ip
from soc_copilot.ingestion.fileio import open_text
from soc_copilot.ingestion.linux_fields import extract_auth_details
from soc_copilot.ingestion.parsers.base import LogParser
from soc_copilot.ingestion.timeutils import parse_timestamp
from soc_copilot.ingestion.windows_fields import (
    extract_process_name,
    extract_source_ip,
    extract_username,
    outcome_from_keywords,
)
from soc_copilot.models import (
    NormalizedEvent,
    Outcome,
    ParseError,
    ParseResult,
    SourceFormat,
    SourceType,
)

# Field aliases, in priority order
TIMESTAMP_KEYS = ("TimeCreated", "@timestamp", "TimeGenerated", "timestamp", "EventTime", "time")
EVENT_ID_KEYS = ("Id", "EventID", "EventId", "event_id", "winlog.event_id", "event.code")
HOST_KEYS = ("MachineName", "Computer", "Hostname", "host.name", "hostname", "host", "computer")
USER_KEYS = (
    "TargetUserName", "winlog.event_data.TargetUserName", "EventData.TargetUserName",
    "user.name", "username", "user", "SubjectUserName", "winlog.event_data.SubjectUserName",
)
IP_KEYS = (
    "IpAddress", "winlog.event_data.IpAddress", "EventData.IpAddress",
    "source.ip", "source_ip", "src_ip", "client_ip",
)
PROCESS_KEYS = (
    "NewProcessName", "winlog.event_data.NewProcessName", "EventData.NewProcessName",
    "process.executable", "process.name", "process_name", "ProcessName",
)
MESSAGE_KEYS = ("Message", "message", "Description", "description", "msg")
OUTCOME_KEYS = ("KeywordsDisplayNames", "event.outcome", "outcome", "Keywords", "keywords")

_WINDOWS_MARKERS = ("ProviderName", "MachineName", "Channel", "LogName", "winlog", "EventID")
_JOURNALD_MARKERS = ("__REALTIME_TIMESTAMP", "MESSAGE", "_HOSTNAME", "SYSLOG_IDENTIFIER")


def classify_record(record: Mapping[str, Any]) -> SourceType:
    if any(key in record for key in _JOURNALD_MARKERS):
        return SourceType.LINUX
    if any(key in record for key in _WINDOWS_MARKERS):
        return SourceType.WINDOWS
    declared = clean_value(record.get("source_type"))
    if declared and declared.lower() in {item.value for item in SourceType}:
        return SourceType(declared.lower())
    return SourceType.GENERIC


def _outcome_from_value(value: Any) -> Outcome:
    outcome = outcome_from_keywords(value)
    if outcome is Outcome.UNKNOWN and isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"failure", "failed", "fail", "denied"}:
            return Outcome.FAILURE
        if lowered in {"success", "succeeded", "allowed"}:
            return Outcome.SUCCESS
    return outcome


class JsonLogParser(LogParser):
    name = "json"

    def parse(self, path: Path) -> Iterator[ParseResult]:
        with open_text(path) as handle:
            first_char = ""
            while True:
                char = handle.read(1)
                if not char or not char.isspace():
                    first_char = char
                    break
            handle.seek(0)

            if first_char == "[" or self._is_multiline_object(handle):
                yield from self._parse_document(handle.read(), str(path))
            else:
                yield from self._parse_json_lines(handle, str(path))

    @staticmethod
    def _is_multiline_object(handle) -> bool:
        """True when the file is one pretty-printed object rather than JSON Lines."""
        first_line = ""
        for line in handle:
            if line.strip():
                first_line = line
                break
        handle.seek(0)
        if not first_line.lstrip().startswith("{"):
            return False
        try:
            json.loads(first_line)
            return False
        except json.JSONDecodeError:
            pass
        try:
            return isinstance(json.loads(handle.read()), dict)
        except json.JSONDecodeError:
            return False
        finally:
            handle.seek(0)

    def _parse_document(self, text: str, source_file: str) -> Iterator[ParseResult]:
        try:
            document = json.loads(text)
        except json.JSONDecodeError as exc:
            yield ParseError(exc.lineno, f"invalid JSON document: {exc.msg}", text[:200])
            return

        if not isinstance(document, list):
            document = [document]
        for index, record in enumerate(document, 1):
            raw = json.dumps(record, sort_keys=True, ensure_ascii=False)
            yield self.parse_record(record, index, raw, source_file)

    def _parse_json_lines(self, handle, source_file: str) -> Iterator[ParseResult]:
        for line_number, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            too_long = self.line_too_long(line_number, line)
            if too_long:
                yield too_long
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                yield ParseError(line_number, f"invalid JSON: {exc.msg}", line)
                continue
            yield self.parse_record(record, line_number, line, source_file)

    def parse_record(
        self, record: Any, line_number: int, raw: str, source_file: str
    ) -> ParseResult:
        if not isinstance(record, dict):
            return ParseError(line_number, "JSON record is not an object", raw)
        if not record:
            return ParseError(line_number, "JSON record is empty", raw)

        source_type = classify_record(record)
        if source_type is SourceType.LINUX and any(k in record for k in _JOURNALD_MARKERS):
            return self._journald_event(record, line_number, raw, source_file)
        return self._mapped_event(record, source_type, line_number, raw, source_file)

    def _mapped_event(
        self,
        record: dict[str, Any],
        source_type: SourceType,
        line_number: int,
        raw: str,
        source_file: str,
    ) -> NormalizedEvent:
        message = first_value(record, MESSAGE_KEYS) or ""
        is_windows = source_type is SourceType.WINDOWS

        username = first_value(record, USER_KEYS)
        source_ip = normalize_ip(first_raw(record, IP_KEYS))
        process_name = first_value(record, PROCESS_KEYS)
        outcome = _outcome_from_value(first_raw(record, OUTCOME_KEYS))

        if is_windows and message:
            username = username or extract_username(message)
            source_ip = source_ip or extract_source_ip(message)
            process_name = process_name or extract_process_name(message)
        elif source_type is SourceType.LINUX and message:
            details = extract_auth_details(message)
            username = username or details.username
            source_ip = source_ip or details.source_ip
            if outcome is Outcome.UNKNOWN:
                outcome = details.outcome

        return NormalizedEvent(
            source_type=source_type,
            source_format=SourceFormat.JSON,
            source_file=source_file,
            line_number=line_number,
            raw=raw,
            message=message or raw,
            timestamp=parse_timestamp(first_raw(record, TIMESTAMP_KEYS)),
            event_id=first_value(record, EVENT_ID_KEYS),
            host=first_value(record, HOST_KEYS),
            username=username,
            source_ip=source_ip,
            process_name=process_name,
            outcome=outcome,
        )

    def _journald_event(
        self, record: dict[str, Any], line_number: int, raw: str, source_file: str
    ) -> NormalizedEvent:
        message = clean_value(record.get("MESSAGE")) or ""
        details = extract_auth_details(message)
        return NormalizedEvent(
            source_type=SourceType.LINUX,
            source_format=SourceFormat.JSON,
            source_file=source_file,
            line_number=line_number,
            raw=raw,
            message=message or raw,
            timestamp=parse_timestamp(record.get("__REALTIME_TIMESTAMP")),
            host=clean_value(record.get("_HOSTNAME")),
            username=details.username,
            source_ip=details.source_ip,
            process_name=clean_value(record.get("SYSLOG_IDENTIFIER"))
            or clean_value(record.get("_COMM")),
            outcome=details.outcome,
        )
