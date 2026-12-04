"""Automatic log format detection based on file content, not file extension."""

from __future__ import annotations

from pathlib import Path

from soc_copilot.exceptions import UnsupportedFormatError
from soc_copilot.ingestion.fileio import read_head
from soc_copilot.ingestion.linux_fields import BSD_SYSLOG_LINE, ISO_SYSLOG_LINE
from soc_copilot.ingestion.parsers.windows_text import EVENT_HEADER

SNIFF_LINES = 50


def detect_format(path: Path) -> str:
    """Return a parser name for the file, or raise UnsupportedFormatError."""
    lines = [line for line in read_head(path, SNIFF_LINES) if line.strip()]
    if not lines:
        raise UnsupportedFormatError(f"{path} is empty")

    first_line = lines[0].lstrip()
    if first_line.startswith(("[", "{")):
        return "json"
    if EVENT_HEADER.match(first_line):
        return "windows_text"

    syslog_matches = sum(
        1 for line in lines if BSD_SYSLOG_LINE.match(line) or ISO_SYSLOG_LINE.match(line)
    )
    if syslog_matches and syslog_matches >= len(lines) / 2:
        return "linux_syslog"

    raise UnsupportedFormatError(f"could not detect the log format of {path}")
