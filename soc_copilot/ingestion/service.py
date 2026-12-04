"""Ingestion orchestration: detect format -> parse -> batch insert -> record statistics."""

from __future__ import annotations

import logging
import time
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

from soc_copilot.database import EventStore
from soc_copilot.exceptions import IngestionError, SocCopilotError
from soc_copilot.ingestion.detection import detect_format
from soc_copilot.ingestion.parsers import create_parser
from soc_copilot.ingestion.parsers.base import DEFAULT_MAX_LINE_LENGTH
from soc_copilot.models import IngestionStats, NormalizedEvent, ParseError

logger = logging.getLogger(__name__)

AUTO_FORMAT = "auto"
SUPPORTED_EXTENSIONS = {".log", ".txt", ".json", ".jsonl", ".ndjson"}
MAX_SAMPLE_ERRORS = 10


def collect_files(paths: Iterable[Path], recursive: bool = False) -> list[Path]:
    """Expand directories into the log files they contain. Missing paths are kept so the
    caller can report them as failures."""
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            candidates = path.rglob("*") if recursive else path.glob("*")
            files.extend(
                sorted(p for p in candidates if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS)
            )
        else:
            files.append(path)
    return files


class IngestionService:
    def __init__(
        self,
        store: EventStore,
        batch_size: int = 500,
        max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
        reference_time: datetime | None = None,
    ) -> None:
        self.store = store
        self.batch_size = batch_size
        self.max_line_length = max_line_length
        self.reference_time = reference_time

    def ingest_paths(
        self, paths: Iterable[Path], format_name: str = AUTO_FORMAT, recursive: bool = False
    ) -> list[IngestionStats]:
        files = collect_files(paths, recursive)
        if not files:
            raise IngestionError("no log files found in the given paths")
        return [self.ingest_file(path, format_name) for path in files]

    def ingest_file(self, path: Path, format_name: str = AUTO_FORMAT) -> IngestionStats:
        """Ingest one file. Per-file problems are captured in the returned stats, not raised."""
        stats = IngestionStats(source_file=str(path), format_name=format_name)
        started = time.perf_counter()
        logger.info("Ingesting %s (format=%s)", path, format_name)

        try:
            self._ingest(path, format_name, stats)
        except (SocCopilotError, OSError) as exc:
            stats.status = "failed"
            stats.error_message = str(exc)
            logger.error("Ingestion of %s failed: %s", path, exc)

        stats.duration_seconds = time.perf_counter() - started
        self.store.record_ingestion_run(stats)
        logger.info(
            "Finished %s: seen=%d parsed=%d inserted=%d duplicates=%d failed=%d",
            path, stats.records_seen, stats.parsed, stats.inserted, stats.duplicates, stats.failed,
        )
        return stats

    def _ingest(self, path: Path, format_name: str, stats: IngestionStats) -> None:
        if not path.is_file():
            raise IngestionError(f"file not found: {path}")

        resolved_format = detect_format(path) if format_name == AUTO_FORMAT else format_name
        stats.format_name = resolved_format
        parser = create_parser(resolved_format, self.max_line_length, self.reference_time)

        batch: list[NormalizedEvent] = []
        for result in parser.parse(path):
            stats.records_seen += 1
            if isinstance(result, ParseError):
                self._record_parse_error(path, result, stats)
                continue
            stats.parsed += 1
            batch.append(result)
            if len(batch) >= self.batch_size:
                self._flush(batch, stats)
        self._flush(batch, stats)

    def _flush(self, batch: list[NormalizedEvent], stats: IngestionStats) -> None:
        if not batch:
            return
        inserted = self.store.insert_events(batch)
        stats.inserted += inserted
        stats.duplicates += len(batch) - inserted
        batch.clear()

    @staticmethod
    def _record_parse_error(path: Path, error: ParseError, stats: IngestionStats) -> None:
        stats.failed += 1
        if len(stats.sample_errors) < MAX_SAMPLE_ERRORS:
            stats.sample_errors.append(error)
        logger.info("%s:%d skipped: %s", path, error.line_number, error.reason)
