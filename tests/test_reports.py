import pytest

from soc_copilot.ai.store import AnalysisStore
from soc_copilot.exceptions import ReportError
from soc_copilot.reports.builder import build_incident_report, render_pdf, render_text, write_report
from tests.helpers import populated_database


@pytest.fixture
def report_inputs(tmp_path, samples_dir):
    events, alerts, incidents = populated_database(tmp_path / "rep.db", samples_dir)
    analyses = AnalysisStore(events.db_path)
    return events, alerts, incidents, analyses


def test_text_report_without_ai(report_inputs):
    events, alerts, incidents, analyses = report_inputs
    incident = incidents.list_incidents()[0]
    report = build_incident_report(incident.incident_id, events, alerts, incidents, analyses)
    text = render_text(report)
    for heading in ("INCIDENT OVERVIEW", "ALERTS", "MITRE ATT&CK MAPPING", "OBSERVED TIMELINE",
                    "PLAYBOOK INVESTIGATION STEPS"):
        assert heading in text
    assert incident.incident_id in text
    assert "No AI investigation has been run" in text
    assert "AI-ASSISTED ANALYSIS" not in text


def test_report_with_ai_section(report_inputs):
    events, alerts, incidents, analyses = report_inputs
    incident = incidents.list_incidents()[0]
    analyses.save("incident", incident.incident_id, "ollama", "qwen2.5:1.5b", False, {
        "executive_summary": "Summary text", "assessment": "suspicious", "confidence": "medium",
        "observed_evidence": [{"statement": "Fact", "event_refs": [1]}],
        "hypotheses": [{"statement": "Guess", "confidence": "low"}],
        "recommended_actions": ["Act"], "benign_explanations": [], "open_questions": [],
        "knowledge_sources": [{"ref": "K1", "title": "Guide", "source": "g.md", "cited": True}],
        "guardrail_notes": ["note"],
    })
    report = build_incident_report(incident.incident_id, events, alerts, incidents, analyses)
    text = render_text(report)
    assert "AI-ASSISTED ANALYSIS" in text
    assert "AI hypotheses (NOT confirmed)" in text
    assert "Fact [refs: E1]" in text
    assert "K1 Guide (g.md)" in text

    pdf = render_pdf(report)
    assert pdf.startswith(b"%PDF") and len(pdf) > 2000


def test_write_report_files(report_inputs, tmp_path):
    events, alerts, incidents, analyses = report_inputs
    incident = incidents.list_incidents()[0]
    report = build_incident_report(incident.incident_id, events, alerts, incidents, analyses)
    txt = write_report(report, "txt", tmp_path / "out")
    pdf = write_report(report, "pdf", tmp_path / "out")
    assert txt.read_text(encoding="utf-8").startswith("=")
    assert pdf.read_bytes().startswith(b"%PDF")
    with pytest.raises(ReportError):
        write_report(report, "docx", tmp_path)
