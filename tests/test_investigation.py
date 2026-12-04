from datetime import UTC, datetime, timedelta

import pytest

from soc_copilot.ai.analyzer import AlertAnalyzer
from soc_copilot.ai.prompts import PromptLibrary
from soc_copilot.ai.router import AIRouter
from soc_copilot.ai.store import AnalysisStore
from soc_copilot.detection.models import Alert, Severity
from soc_copilot.exceptions import NotFoundError
from soc_copilot.investigation.correlation import (
    CorrelationService,
    UnionFind,
    correlate_alerts,
    detect_patterns,
)
from soc_copilot.investigation.investigator import IncidentInvestigator
from soc_copilot.investigation.timeline import build_timeline
from soc_copilot.knowledge.store import KnowledgeBase, create_chroma_client
from tests.fakes import FakeProvider, HashEmbedder, evidence_answer
from tests.helpers import populated_database

KNOWLEDGE_DIR = __import__("pathlib").Path(__file__).resolve().parent.parent / "knowledge_base"


@pytest.fixture
def stores(tmp_path, samples_dir):
    return populated_database(tmp_path / "inv.db", samples_dir)


def make_alert(alert_id, minutes, rule="AUTH-001", host="h1", user=None, ip=None, events=(),
               severity=Severity.MEDIUM, mitre=()):
    start = datetime(2026, 11, 28, 9, tzinfo=UTC) + timedelta(minutes=minutes)
    return Alert(alert_id, rule, rule, "t", "d", severity, "new", host, user, ip, start, start,
                 1, {}, list(mitre), "", "", list(events))


# Correlation logic

def test_union_find():
    uf = UnionFind(["a", "b", "c", "d"])
    uf.union("a", "b")
    uf.union("c", "d")
    uf.union("b", "d")
    assert len(uf.groups()) == 1


def test_correlation_uses_shared_entities_and_time_window():
    alerts = [
        make_alert("A1", 0, host="web01"),
        make_alert("A2", 30, host="web01"),
        make_alert("A3", 500, host="web01"),
        make_alert("A4", 5, host="db01", ip="203.0.113.5"),
        make_alert("A5", 10, host="other", ip="203.0.113.5"),
        make_alert("A6", 1, host="lonely", user="SYSTEM"),
        make_alert("A7", 2, host="lonely2", user="system"),
    ]
    groups = {tuple(a.alert_id for a in g) for g in correlate_alerts(alerts, timedelta(minutes=120))}
    assert ("A1", "A2") in groups
    assert ("A3",) in groups
    assert ("A4", "A5") in groups
    assert ("A6",) in groups and ("A7",) in groups


def test_loopback_ips_do_not_link_alerts():
    alerts = [make_alert("A1", 0, host="x", ip="127.0.0.1"), make_alert("A2", 1, host="y", ip="127.0.0.1")]
    assert len(correlate_alerts(alerts, timedelta(hours=2))) == 2


def test_patterns():
    alerts = [
        make_alert("A1", 0, "AUTH-001"), make_alert("A2", 1, "AUTH-002"),
        make_alert("A3", 2, "EXEC-001", mitre=["T1105"]), make_alert("A4", 3, "PERS-001", host="h2"),
    ]
    patterns = detect_patterns(alerts)
    assert "Repeated failed logins followed by a successful logon from the same source" in patterns
    assert "Suspicious execution after a successful logon by the same entity" in patterns
    assert "Account persistence after suspicious execution" in patterns
    assert "Tool or payload download" in patterns
    assert "Activity spans 2 hosts" in patterns


# Correlation over the sample data

def test_sample_incidents(stores):
    events, alerts, incidents = stores
    listed = incidents.list_incidents()
    assert listed
    assert all(len(i.alert_ids) > 1 or i.severity.rank >= Severity.HIGH.rank for i in listed)
    top = listed[0]
    assert top.severity is Severity.CRITICAL
    assert top.incident_id.startswith("INC-")
    all_patterns = [p for i in listed for p in i.patterns]
    assert any("followed by a successful logon" in p for p in all_patterns)


def test_recorrelation_keeps_status_and_is_stable(stores):
    events, alerts, incidents = stores
    first = incidents.list_incidents()[0]
    incidents.update_status(first.incident_id, "investigating")
    result = CorrelationService(alerts, incidents).run()
    assert result.new_incidents == 0 and result.removed_incidents == 0
    assert incidents.get_incident(first.incident_id).status == "investigating"
    with pytest.raises(NotFoundError):
        incidents.get_incident("INC-NOPE")
    with pytest.raises(ValueError):
        incidents.update_status(first.incident_id, "bogus")


def test_false_positive_alerts_are_excluded(stores):
    events, alerts, incidents = stores
    incident = incidents.list_incidents()[0]
    for alert_id in incident.alert_ids:
        alerts.update_status(alert_id, "false_positive")
    CorrelationService(alerts, incidents).run()
    assert incident.incident_id not in {i.incident_id for i in incidents.list_incidents()}


def test_timeline_has_evidence_and_context(stores):
    events, alerts, incidents = stores
    incident = incidents.list_incidents()[0]
    timeline = build_timeline(incident, events, alerts)
    kinds = {entry.kind for entry in timeline}
    assert "alert_evidence" in kinds
    timestamps = [e.timestamp for e in timeline if e.timestamp]
    assert timestamps == sorted(timestamps)
    evidence = [e for e in timeline if e.kind == "alert_evidence"]
    assert all(e.alert_ids for e in evidence)


# AI analysis with fake providers

def _router(responses=evidence_answer):
    return AIRouter(FakeProvider(responses))


def test_alert_analysis_end_to_end(stores, tmp_path):
    events, alerts, incidents = stores
    analyses = AnalysisStore(events.db_path)
    alert = alerts.get_alert(alerts.list_alerts(rule_id="AUTH-002")[0].alert_id)
    analyzer = AlertAnalyzer(_router(), PromptLibrary(), events, alerts, analyses)

    record = analyzer.analyze_alert(alert.alert_id)
    result = record["result"]
    assert record["provider"] == "fake-local"
    refs = result["observed_evidence"][0]["event_refs"]
    assert len(refs) == 1 and refs[0] in alert.event_ids
    assert result["assessment"] == "likely_malicious"
    assert any("999999" in note for note in result["guardrail_notes"])
    assert result["knowledge_refs"] == []
    assert result["routing"]["knowledge_note"] == "knowledge base not configured"
    assert analyses.latest("alert", alert.alert_id)["id"] == record["id"]


def test_alert_analysis_with_knowledge(stores):
    events, alerts, incidents = stores
    kb = KnowledgeBase(HashEmbedder(), client=create_chroma_client(None), collection_name="inv_kb")
    kb.ingest_directory(KNOWLEDGE_DIR)
    provider = FakeProvider(evidence_answer)
    analyzer = AlertAnalyzer(AIRouter(provider), PromptLibrary(), events, alerts,
                             AnalysisStore(events.db_path), kb)
    alert = alerts.list_alerts(rule_id="EXEC-001")[0]
    result = analyzer.analyze_alert(alert.alert_id)["result"]

    assert "[K1]" in provider.calls[0][1]
    assert result["knowledge_refs"] == ["K1"]
    cited = [s for s in result["knowledge_sources"] if s["cited"]]
    assert cited and cited[0]["source"].endswith(".md")


def test_incident_investigation(stores):
    events, alerts, incidents = stores
    analyses = AnalysisStore(events.db_path)
    provider = FakeProvider(evidence_answer)
    investigator = IncidentInvestigator(AIRouter(provider), PromptLibrary(), events, alerts, incidents, analyses)
    incident = incidents.list_incidents()[0]

    record = investigator.investigate(incident.incident_id)
    result = record["result"]
    assert result["executive_summary"]
    assert result["playbook_actions"]
    assert {m["technique_id"] for m in result["mitre"]} <= set(incident.mitre_techniques)
    assert set(result["evidence_event_ids"]) >= {r for item in result["observed_evidence"] for r in item["event_refs"]}
    assert "INCIDENT" in provider.calls[0][1]
    assert analyses.history("incident", incident.incident_id)
