"""Parser for Windows events exported as text with: wevtutil qe Security /f:text"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from soc_copilot.ingestion.fields import clean_value
from soc_copilot.ingestion.fileio import iter_lines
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
    ParseError,
    ParseResult,
    SourceFormat,
    SourceType,
)

EVENT_HEADER = re.compile(r"^Event\[\d+\]:\s*$")
_HEADER_FIELD = re.compile(r"^\s+(?P<key>[A-Za-z][A-Za-z ]*?):\s*(?P<value>.*)$")


@dataclass(slots=True)
class _EventBlock:
    start_line: int
    lines: list[str] = field(default_factory=list)


class WindowsTextParser(LogParser):
    name = "windows_text"

    def parse(self, path: Path) -> Iterator[ParseResult]:
        block: _EventBlock | None = None
        for line_number, line in iter_lines(path):
            too_long = self.line_too_long(line_number, line)
            if too_long:
                yield too_long
                continue

            if EVENT_HEADER.match(line):
                if block is not None:
                    yield self.parse_block(block, str(path))
                block = _EventBlock(start_line=line_number, lines=[line])
            elif block is not None:
                block.lines.append(line)
            elif line.strip():
                yield ParseError(line_number, "text found outside an Event[n] block", line)

        if block is not None:
            yield self.parse_block(block, str(path))

    def parse_block(self, block: _EventBlock, source_file: str) -> ParseResult:
        headers: dict[str, str] = {}
        description_lines: list[str] = []
        in_description = False

        for line in block.lines[1:]:
            if in_description:
                description_lines.append(line)
                continue
            match = _HEADER_FIELD.match(line)
            if not match:
                continue
            key = match["key"].strip()
            if key == "Description":
                in_description = True
                if match["value"].strip():
                    description_lines.append(match["value"])
            else:
                headers[key] = match["value"].strip()

        raw = "\n".join(block.lines).strip()
        event_id = clean_value(headers.get("Event ID"))
        if event_id is None:
            return ParseError(block.start_line, "event block has no 'Event ID' field", raw)

        timestamp = parse_timestamp(headers.get("Date"))
        description = "\n".join(description_lines).strip()
        message = description or f"Windows event {event_id}"

        username = extract_username(description) or clean_value(headers.get("User Name"))
        return NormalizedEvent(
            source_type=SourceType.WINDOWS,
            source_format=SourceFormat.TEXT,
            source_file=source_file,
            line_number=block.start_line,
            raw=raw,
            message=message,
            timestamp=timestamp,
            event_id=event_id,
            host=clean_value(headers.get("Computer")),
            username=username,
            source_ip=extract_source_ip(description),
            process_name=extract_process_name(description),
            outcome=outcome_from_keywords(headers.get("Keyword")),
        )
