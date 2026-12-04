"""Parser registry: maps a format name to its parser class."""

from __future__ import annotations

from datetime import datetime

from soc_copilot.exceptions import UnsupportedFormatError
from soc_copilot.ingestion.parsers.base import DEFAULT_MAX_LINE_LENGTH, LogParser
from soc_copilot.ingestion.parsers.json_parser import JsonLogParser
from soc_copilot.ingestion.parsers.linux_syslog import LinuxSyslogParser
from soc_copilot.ingestion.parsers.windows_text import WindowsTextParser

PARSERS: dict[str, type[LogParser]] = {
    parser.name: parser for parser in (JsonLogParser, LinuxSyslogParser, WindowsTextParser)
}


def create_parser(
    format_name: str,
    max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
    reference_time: datetime | None = None,
) -> LogParser:
    try:
        parser_class = PARSERS[format_name]
    except KeyError:
        raise UnsupportedFormatError(
            f"unknown format {format_name!r}; choose from {sorted(PARSERS)}"
        ) from None
    return parser_class(max_line_length=max_line_length, reference_time=reference_time)


__all__ = ["PARSERS", "LogParser", "create_parser"]
