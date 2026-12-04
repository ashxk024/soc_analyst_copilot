"""Abstract base class that every log parser implements."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar

from soc_copilot.models import ParseError, ParseResult

DEFAULT_MAX_LINE_LENGTH = 65_536


class LogParser(ABC):
    """Turns one log file into a stream of NormalizedEvent or ParseError objects.

    Parsers never raise for bad records: they yield a ParseError and continue, so one
    malformed line cannot abort an import. They may raise OSError if the file is unreadable.
    """

    name: ClassVar[str]

    def __init__(
        self,
        max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
        reference_time: datetime | None = None,
    ) -> None:
        self.max_line_length = max_line_length
        self.reference_time = reference_time or datetime.now(UTC)

    @abstractmethod
    def parse(self, path: Path) -> Iterator[ParseResult]:
        """Yield one result per record found in the file."""

    def line_too_long(self, line_number: int, line: str) -> ParseError | None:
        if len(line) > self.max_line_length:
            return ParseError(
                line_number=line_number,
                reason=f"line exceeds {self.max_line_length} characters",
                raw=line[:200],
            )
        return None
