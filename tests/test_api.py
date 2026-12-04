import dataclasses

import pytest
from fastapi.testclient import TestClient

from soc_copilot.ai.router import AIRouter
from soc_copilot.api.app import create_app
from soc_copilot.config import load_settings
from tests.fakes import FakeProvider, evidence_answer


@pytest.fixture
def client(tmp_path, samples_dir):
    settings = dataclasses.replace(
        load_settings(environ={}, env_file=None),
        db_path=tmp_path / "api.db",
        log_file=None,
        chroma_path=tmp_path / "chroma",
        ollama_url="http://127.0.0.1:9",
        threat_intel_file=samples_dir.parent / "threat_intel" / "malicious_ips.csv",
    )
    app = create_app(settings)
    context = app.state.context
    context.__dict__["router"] = AIRouter(FakeProvider(evidence_answer))
    context.__dict__["optional_knowledge"] = lambda: None
    with TestClient(app) as test_client:
        for name in ("linux_auth.log", "windows_security.json", "windows_security.txt", "linux_journal.jsonl"):
            with (samples_dir / name).open("rb") as handle:
                response = test_client.post("/ingest", files={"file": (name, handle)})
                assert response.status_code == 200, response.text
        assert test_client.post("/pipeline/detect").json()["new_alerts"] == 17
        assert test_client.post("/pipeline/correlate").json()["incidents"] > 0
        yield test_client


def test_stats_and_events(client):
    stats = client.get("/stats").json()
    assert stats["events"]["total_events"] == 45
    assert stats["alerts_by_severity"]["critical"] > 0
    events = client.get("/events", params={"q": "Failed password", "limit": 5}).json()
    assert len(events) == 5 and "raw" not in events[0]
    assert client.get("/events", params={"ip": "203.0.113.45"}).json()


def test_alert_endpoints(client):
    alerts = client.get("/alerts", params={"min_severity": "high"}).json()
    assert alerts and all(a["severity"] in ("high", "critical") for a in alerts)
    alert_id = alerts[0]["alert_id"]
    detail = client.get(f"/alerts/{alert_id}").json()
    assert detail["events"] and detail["analyses"] == []

    analysis = client.post(f"/alerts/{alert_id}/analyze").json()
    assert analysis["result"]["summary"]
    assert client.get(f"/alerts/{alert_id}").json()["analyses"][0]["id"] == analysis["id"]

    assert client.patch(f"/alerts/{alert_id}", json={"status": "investigating"}).json()["status"] == "investigating"
    assert client.patch(f"/alerts/{alert_id}", json={"status": "nope"}).status_code == 422
    assert client.get("/alerts/ALR-MISSING").status_code == 404
    assert client.get("/alerts", params={"min_severity": "extreme"}).status_code == 422


def test_incident_endpoints_and_reports(client):
    incident_id = client.get("/incidents").json()[0]["incident_id"]
    detail = client.get(f"/incidents/{incident_id}").json()
    assert detail["alerts"] and detail["timeline"]

    investigation = client.post(f"/incidents/{incident_id}/investigate").json()
    assert investigation["result"]["playbook_actions"]

    txt = client.get(f"/incidents/{incident_id}/report", params={"format": "txt"})
    assert txt.status_code == 200 and "AI-ASSISTED ANALYSIS" in txt.text
    pdf = client.get(f"/incidents/{incident_id}/report", params={"format": "pdf"})
    assert pdf.headers["content-type"] == "application/pdf" and pdf.content.startswith(b"%PDF")
    assert client.patch(f"/incidents/{incident_id}", json={"status": "contained"}).json()["status"] == "contained"


def test_ai_settings_and_health(client):
    assert client.get("/settings/ai").json()["mode"] == "local"
    assert client.put("/settings/ai", json={"mode": "cloud"}).status_code == 400
    assert client.put("/settings/ai", json={"mode": "bogus"}).status_code == 422
    health = client.get("/health").json()
    assert health["database"]["available"] is True
    assert "providers" in health


def test_ai_unavailable_maps_to_503(client):
    context = client.app.state.context
    context.__dict__["router"] = AIRouter(FakeProvider(error=__import__(
        "soc_copilot.exceptions", fromlist=["AIUnavailableError"]).AIUnavailableError("Ollama down")))
    context.__dict__.pop("analyzer", None)
    alert_id = client.get("/alerts").json()[0]["alert_id"]
    response = client.post(f"/alerts/{alert_id}/analyze")
    assert response.status_code == 503
    assert "Ollama down" in response.json()["detail"]


def test_bad_upload_is_reported(client):
    response = client.post("/ingest", files={"file": ("random.txt", b"hello\nworld\n")})
    assert response.status_code == 200
    assert response.json()["status"] == "failed"
