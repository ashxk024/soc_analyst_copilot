from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from soc_copilot.database import EventStore

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"
REFERENCE_TIME = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)


@pytest.fixture
def samples_dir() -> Path:
    return SAMPLES_DIR


@pytest.fixture
def reference_time() -> datetime:
    return REFERENCE_TIME


@pytest.fixture
def store(tmp_path: Path) -> EventStore:
    event_store = EventStore(tmp_path / "test.db")
    event_store.initialize()
    return event_store


@pytest.fixture
def write_file(tmp_path: Path):
    """Create a file in tmp_path with the given text and encoding."""

    def _write(name: str, content: str, encoding: str = "utf-8") -> Path:
        path = tmp_path / name
        path.write_text(content, encoding=encoding)
        return path

    return _write
