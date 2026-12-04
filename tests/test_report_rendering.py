import sys
from datetime import UTC, datetime

import pytest

from soc_copilot import cli
from soc_copilot.ai.store import AnalysisStore
from soc_copilot.exceptions import NotFoundError, ReportError
from soc_copilot.reports.builder import build_incident_report, render_pdf, render_text, write_report
from soc_copilot.reports.pdf import latin1
from tests.helpers import populated_database


@pytest.fixture
def populated(tmp_path, samples_dir):
    events, alerts, incidents = populated_database(tmp_path / "rep.db", samples_dir)
    return events, alerts, incidents, AnalysisStore(events.db_path)


@pytest.fixture
def report(populated):
    events, alerts, incidents, analyses = populated
    incident_id = incidents.list_incidents()[0].incident_id
    return build_incident_report(incident_id, events, alerts, incidents, analyses,
                                 generated_at=datetime(2026, 12, 3, 16, 55, 25, tzinfo=UTC))


def test_unknown_incident_raises_not_found(populated):
    events, alerts, incidents, analyses = populated
    with pytest.raises(NotFoundError):
        build_incident_report("INC-MISSING", events, alerts, incidents, analyses)


def test_text_report_is_wrapped_and_uses_the_given_timestamp(report):
    text = render_text(report)
    assert "Generated: 2026-12-03 16:55:25 UTC" in text
    assert max(len(line) for line in text.splitlines()) <= 100
    assert text.endswith("require analyst validation.\n")


def test_timeline_marks_alert_evidence(report):
    lines = [line for line in render_text(report).splitlines() if "[E" in line and line[:2] in ("* ", "  ")]
    assert any(line.startswith("* ") for line in lines)
    assert any(line.startswith("  ") for line in lines)


def test_latest_analysis_is_the_one_reported(populated):
    events, alerts, incidents, analyses = populated
    incident_id = incidents.list_incidents()[0].incident_id
    for summary in ("first summary", "second summary"):
        analyses.save("incident", incident_id, "ollama", "qwen2.5:1.5b", False,
                      {"executive_summary": summary, "observed_evidence": [], "hypotheses": []})
    text = render_text(build_incident_report(incident_id, events, alerts, incidents, analyses))
    assert "second summary" in text and "first summary" not in text
    assert "Hypotheses" not in text and "(none)" in text


def test_pdf_handles_non_latin_text(report):
    report.analysis = {
        "id": 1, "provider": "ollama", "model": "m", "sanitized": False, "created_at": "2026-12-03T10:00:00",
        "result": {"executive_summary": "caf\u00e9 \u4e2d\u6587 \u2014 \u201cquoted\u201d", "observed_evidence": [],
                   "hypotheses": []},
    }
    assert render_pdf(report).startswith(b"%PDF")


def test_latin1_mapping():
    assert latin1("a\u2014b \u201cx\u201d \u4e2d\x00") == 'a-b "x" ? '


def test_pdf_without_fpdf2_raises_report_error(report, monkeypatch):
    monkeypatch.setitem(sys.modules, "fpdf", None)
    monkeypatch.setitem(sys.modules, "fpdf.errors", None)
    with pytest.raises(ReportError, match="fpdf2"):
        render_pdf(report)


def test_write_report_creates_missing_directory(report, tmp_path):
    path = write_report(report, "txt", tmp_path / "a" / "b")
    assert path.name == f"{report.incident.incident_id}.txt" and path.exists()


def test_cli_report_command(populated, monkeypatch, tmp_path, capsys):
    events, _, incidents, _ = populated
    incident_id = incidents.list_incidents()[0].incident_id
    monkeypatch.setenv("SOC_LOG_FILE", str(tmp_path / "test.log"))
    out_dir = tmp_path / "out"
    for fmt in ("txt", "pdf"):
        code = cli.main(["--db", str(events.db_path), "report", incident_id,
                         "--format", fmt, "--output-dir", str(out_dir)])
        assert code == 0
        assert (out_dir / f"{incident_id}.{fmt}").exists()
    assert "Report written to" in capsys.readouterr().out
    assert cli.main(["--db", str(events.db_path), "report", "INC-MISSING", "--output-dir", str(out_dir)]) == 1
    assert "not found" in capsys.readouterr().err
