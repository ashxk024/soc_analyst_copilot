from datetime import UTC, datetime

import pytest

from soc_copilot.config import load_settings
from soc_copilot.detection.engine import DetectionEngine, DetectionService
from soc_copilot.detection.models import Severity
from soc_copilot.detection.rules import build_default_rules
from soc_copilot.detection.store import AlertStore
from soc_copilot.detection.threat_intel import ThreatIntel
from soc_copilot.exceptions import NotFoundError
from soc_copilot.ingestion.service import IngestionService


@pytest.fixture
def detection(store, samples_dir):
    IngestionService(store, reference_time=datetime(2026, 12, 3, tzinfo=UTC)).ingest_paths([samples_dir])
    alerts = AlertStore(store.db_path)
    intel = ThreatIntel.from_csv(samples_dir.parent / "threat_intel" / "malicious_ips.csv")
    engine = DetectionEngine(build_default_rules(load_settings(environ={}, env_file=None), intel))
    return DetectionService(store, alerts, engine), alerts


def test_sample_data_produces_expected_alerts(detection):
    service, alerts = detection
    result = service.run()

    assert result.events_scanned == 45
    assert result.rule_errors == {}
    assert result.new_alerts == result.candidates > 10
    rules = {a.rule_id for a in alerts.list_alerts(limit=100)}
    assert rules == {"AUTH-001", "AUTH-002", "EXEC-001", "EXEC-002", "PERS-001", "TI-001"}

    critical_titles = [a.title for a in alerts.list_alerts(min_severity=Severity.CRITICAL, limit=100)]
    assert any("ntdsutil" in t for t in critical_titles)
    assert any("UID 0" in t for t in critical_titles)


def test_rerun_does_not_duplicate_alerts(detection):
    service, alerts = detection
    first = service.run()
    second = service.run()
    assert second.new_alerts == 0
    assert second.updated_alerts == 0
    assert len(alerts.list_alerts(limit=500)) == first.new_alerts


def test_alert_details_and_status(detection):
    service, alerts = detection
    service.run()
    brute = alerts.list_alerts(rule_id="AUTH-002", limit=10)[0]
    detail = alerts.get_alert(brute.alert_id)
    assert detail.event_ids and detail.alert_id.startswith("ALR-")
    assert alerts.update_status(brute.alert_id, "investigating").status == "investigating"
    with pytest.raises(ValueError):
        alerts.update_status(brute.alert_id, "bogus")
    with pytest.raises(NotFoundError):
        alerts.get_alert("ALR-MISSING")


def test_counts_and_filters(detection):
    service, alerts = detection
    service.run()
    counts = alerts.severity_counts()
    assert sum(counts.values()) == len(alerts.list_alerts(limit=500))
    assert set(counts) == {s.value for s in Severity}
    assert all(a.host == "web01" for a in alerts.list_alerts(host="WEB01", limit=100))
    assert alerts.list_alerts(text="ntdsutil", limit=10)
