"""Shared test helpers for building events and populated databases."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from itertools import count
from pathlib import Path

from soc_copilot.models import EventRecord

_ids = count(1)
BASE_TIME = datetime(2026, 11, 28, 9, 0, 0, tzinfo=UTC)


def record(
    message: str = "",
    seconds: float = 0,
    *,
    source_type: str = "linux",
    event_id: str | None = None,
    host: str | None = "web01",
    username: str | None = None,
    source_ip: str | None = None,
    process_name: str | None = None,
    outcome: str = "unknown",
    timestamp: datetime | None | str = "auto",
) -> EventRecord:
    """Build an EventRecord; `seconds` is an offset from BASE_TIME."""
    return EventRecord(
        id=next(_ids),
        timestamp=BASE_TIME + timedelta(seconds=seconds) if timestamp == "auto" else timestamp,
        source_type=source_type,
        source_format="text",
        source_file="test.log",
        line_number=1,
        event_id=event_id,
        host=host,
        username=username,
        source_ip=source_ip,
        process_name=process_name,
        outcome=outcome,
        message=message,
        raw=message,
    )


def failure(seconds: float, ip: str = "203.0.113.45", user: str = "root", **kwargs) -> EventRecord:
    return record(
        f"Failed password for {user} from {ip} port 22 ssh2", seconds,
        username=user, source_ip=ip, process_name="sshd", outcome="failure", **kwargs,
    )


def success(seconds: float, ip: str = "203.0.113.45", user: str = "root", **kwargs) -> EventRecord:
    return record(
        f"Accepted password for {user} from {ip} port 22 ssh2", seconds,
        username=user, source_ip=ip, process_name="sshd", outcome="success", **kwargs,
    )


def populated_database(db_path: Path, samples_dir: Path):
    """Ingest the samples and run detection + correlation. Returns the stores."""
    from soc_copilot.config import load_settings
    from soc_copilot.database import EventStore
    from soc_copilot.detection.engine import DetectionEngine, DetectionService
    from soc_copilot.detection.rules import build_default_rules
    from soc_copilot.detection.store import AlertStore
    from soc_copilot.detection.threat_intel import ThreatIntel
    from soc_copilot.ingestion.service import IngestionService
    from soc_copilot.investigation.correlation import CorrelationService
    from soc_copilot.investigation.store import IncidentStore

    settings = load_settings(environ={}, env_file=None)
    events = EventStore(db_path)
    events.initialize()
    alerts = AlertStore(db_path)
    incidents = IncidentStore(db_path)
    IngestionService(events, reference_time=datetime(2026, 12, 3, tzinfo=UTC)).ingest_paths([samples_dir])
    intel = ThreatIntel.from_csv(samples_dir.parent / "threat_intel" / "malicious_ips.csv")
    engine = DetectionEngine(build_default_rules(settings, intel))
    DetectionService(events, alerts, engine).run()
    CorrelationService(alerts, incidents, window_minutes=120).run()
    return events, alerts, incidents
