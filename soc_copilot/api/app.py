"""REST API consumed by the Streamlit dashboard. Run with: uvicorn soc_copilot.api.app:app"""

from __future__ import annotations

import logging
import shutil
import tempfile
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from soc_copilot import __version__
from soc_copilot.config import Settings, load_settings
from soc_copilot.detection.models import ALERT_STATUSES, Severity
from soc_copilot.exceptions import (
    AIError,
    AIRateLimitError,
    AIUnavailableError,
    ConfigurationError,
    KnowledgeBaseError,
    NotFoundError,
    SocCopilotError,
)
from soc_copilot.investigation.models import INCIDENT_STATUSES
from soc_copilot.investigation.timeline import build_timeline
from soc_copilot.logging_setup import configure_logging
from soc_copilot.reports.builder import build_incident_report, render_pdf, render_text
from soc_copilot.services import AppContext

logger = logging.getLogger("soc_copilot.api")
AIMode = Literal["local", "cloud", "auto"]
MAX_UPLOAD_BYTES = 50 * 1024 * 1024


class StatusUpdate(BaseModel):
    status: str


class ModeUpdate(BaseModel):
    mode: AIMode


def _severity(value: str | None) -> Severity | None:
    if not value:
        return None
    try:
        return Severity(value.lower())
    except ValueError:
        raise HTTPException(422, f"severity must be one of {[s.value for s in Severity]}") from None


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    configure_logging(settings.log_level, settings.log_file)
    context = AppContext(settings).initialize()

    app = FastAPI(title="SOC Analyst Copilot API", version=__version__)
    app.state.context = context

    def ctx() -> AppContext:
        return app.state.context

    # Error handling: expected application errors become clean JSON responses

    @app.exception_handler(SocCopilotError)
    async def handle_app_error(_: Request, exc: SocCopilotError) -> JSONResponse:
        status = 500
        if isinstance(exc, NotFoundError):
            status = 404
        elif isinstance(exc, AIRateLimitError):
            status = 429
        elif isinstance(exc, (AIUnavailableError, KnowledgeBaseError)):
            status = 503
        elif isinstance(exc, AIError):
            status = 502
        elif isinstance(exc, ConfigurationError):
            status = 400
        logger.warning("%s: %s", exc.__class__.__name__, exc)
        return JSONResponse(status_code=status, content={"error": exc.__class__.__name__, "detail": str(exc)})

    @app.exception_handler(ValueError)
    async def handle_value_error(_: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"error": "ValueError", "detail": str(exc)})

    # System

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"version": __version__, **ctx().health()}

    @app.get("/settings/ai")
    def get_ai_mode() -> dict[str, Any]:
        return {"mode": ctx().ai_mode, "cloud_enabled": settings.cloud_enabled,
                "cloud_configured": settings.cloud_configured}

    @app.put("/settings/ai")
    def set_ai_mode(update: ModeUpdate) -> dict[str, Any]:
        """Changes the default AI mode for this API process (not persisted to .env)."""
        if update.mode != "local" and not settings.cloud_configured:
            raise HTTPException(400, "Cloud AI is not enabled/configured (SOC_CLOUD_ENABLED, GEMINI_API_KEY).")
        app.state.context = AppContext(settings, update.mode)
        return get_ai_mode()

    # Ingestion and pipeline

    @app.post("/ingest")
    def ingest(file: UploadFile = File(...), log_format: str = Query("auto", alias="format")) -> dict[str, Any]:
        suffix = Path(file.filename or "upload.log").suffix or ".log"
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / f"{Path(file.filename or 'upload').stem}{suffix}"
            with target.open("wb") as handle:
                shutil.copyfileobj(file.file, handle, length=1024 * 1024)
            if target.stat().st_size > MAX_UPLOAD_BYTES:
                raise HTTPException(413, "file too large (limit 50 MB)")
            stats = ctx().ingestion.ingest_file(target, log_format)
        return {
            "file": file.filename, "format": stats.format_name, "status": stats.status,
            "records_seen": stats.records_seen, "inserted": stats.inserted,
            "duplicates": stats.duplicates, "failed": stats.failed, "error": stats.error_message,
            "sample_errors": [{"line": e.line_number, "reason": e.reason} for e in stats.sample_errors],
        }

    @app.post("/pipeline/detect")
    def run_detection() -> dict[str, Any]:
        result = ctx().detection.run()
        return {"events_scanned": result.events_scanned, "new_alerts": result.new_alerts,
                "updated_alerts": result.updated_alerts, "by_rule": result.by_rule,
                "rule_errors": result.rule_errors}

    @app.post("/pipeline/correlate")
    def run_correlation() -> dict[str, Any]:
        result = ctx().correlation.run()
        return {"alerts_considered": result.alerts_considered, "incidents": result.incidents,
                "new_incidents": result.new_incidents, "removed_incidents": result.removed_incidents}

    # Statistics and events

    @app.get("/stats")
    def stats() -> dict[str, Any]:
        context = ctx()
        return {
            "events": context.events.get_statistics(top_n=8),
            "alerts_by_severity": context.alerts.severity_counts(),
            "alerts_by_status": context.alerts.status_counts(),
            "incidents_by_status": context.incidents.status_counts(),
            "incident_count": context.incidents.count(),
        }

    @app.get("/events")
    def events(
        limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
        q: str | None = None, host: str | None = None, user: str | None = None,
        ip: str | None = None, event_id: str | None = None,
        source_type: str | None = None, outcome: str | None = None,
    ) -> list[dict[str, Any]]:
        rows = ctx().events.query_events(
            limit=limit, offset=offset, text=q, host=host, username=user, source_ip=ip,
            event_id=event_id, source_type=source_type, outcome=outcome,
        )
        for row in rows:
            row.pop("raw", None)
        return rows

    # Alerts

    @app.get("/alerts")
    def list_alerts(
        limit: int = Query(100, ge=1, le=1000), min_severity: str | None = None,
        status: str | None = None, rule_id: str | None = None,
        host: str | None = None, q: str | None = None,
    ) -> list[dict[str, Any]]:
        alerts = ctx().alerts.list_alerts(limit=limit, min_severity=_severity(min_severity),
                                          status=status, rule_id=rule_id, host=host, text=q)
        return [a.to_dict() for a in alerts]

    @app.get("/alerts/{alert_id}")
    def get_alert(alert_id: str) -> dict[str, Any]:
        context = ctx()
        alert = context.alerts.get_alert(alert_id)
        events = context.events.get_events_by_ids(alert.event_ids)
        return {
            "alert": alert.to_dict(),
            "events": [
                {"id": e.id, "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                 "host": e.host, "username": e.username, "source_ip": e.source_ip,
                 "event_id": e.event_id, "outcome": e.outcome, "process_name": e.process_name,
                 "message": e.message}
                for e in events
            ],
            "analyses": context.analyses.history("alert", alert_id),
        }

    @app.patch("/alerts/{alert_id}")
    def update_alert(alert_id: str, update: StatusUpdate) -> dict[str, Any]:
        if update.status not in ALERT_STATUSES:
            raise HTTPException(422, f"status must be one of {list(ALERT_STATUSES)}")
        return ctx().alerts.update_status(alert_id, update.status).to_dict()

    @app.post("/alerts/{alert_id}/analyze")
    def analyze_alert(alert_id: str, mode: AIMode | None = None) -> dict[str, Any]:
        return ctx().analyzer.analyze_alert(alert_id, mode=mode)

    # Incidents

    @app.get("/incidents")
    def list_incidents(
        limit: int = Query(100, ge=1, le=1000), status: str | None = None,
        min_severity: str | None = None, q: str | None = None,
    ) -> list[dict[str, Any]]:
        incidents = ctx().incidents.list_incidents(limit=limit, status=status,
                                                   min_severity=_severity(min_severity), text=q)
        return [i.to_dict() for i in incidents]

    @app.get("/incidents/{incident_id}")
    def get_incident(incident_id: str) -> dict[str, Any]:
        context = ctx()
        incident = context.incidents.get_incident(incident_id)
        return {
            "incident": incident.to_dict(),
            "alerts": [a.to_dict() for a in context.alerts.get_alerts(incident.alert_ids)],
            "timeline": [e.to_dict() for e in build_timeline(incident, context.events, context.alerts)],
            "analyses": context.analyses.history("incident", incident_id),
        }

    @app.patch("/incidents/{incident_id}")
    def update_incident(incident_id: str, update: StatusUpdate) -> dict[str, Any]:
        if update.status not in INCIDENT_STATUSES:
            raise HTTPException(422, f"status must be one of {list(INCIDENT_STATUSES)}")
        return ctx().incidents.update_status(incident_id, update.status).to_dict()

    @app.post("/incidents/{incident_id}/investigate")
    def investigate(incident_id: str, mode: AIMode | None = None) -> dict[str, Any]:
        return ctx().investigator.investigate(incident_id, mode=mode)

    @app.get("/incidents/{incident_id}/report")
    def report(incident_id: str, fmt: Literal["txt", "pdf"] = Query("txt", alias="format")) -> Response:
        context = ctx()
        built = build_incident_report(incident_id, context.events, context.alerts,
                                      context.incidents, context.analyses)
        filename = f"{incident_id}.{fmt}"
        headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
        if fmt == "pdf":
            return Response(render_pdf(built), media_type="application/pdf", headers=headers)
        return Response(render_text(built), media_type="text/plain; charset=utf-8", headers=headers)

    # Knowledge base

    @app.get("/knowledge/search")
    def knowledge_search(q: str = Query(..., min_length=2), k: int = Query(4, ge=1, le=10)) -> list[dict[str, Any]]:
        return [chunk.to_dict() for chunk in ctx().knowledge.search(q, k=k)]

    @app.post("/knowledge/ingest")
    def knowledge_ingest() -> dict[str, Any]:
        result = ctx().knowledge.ingest_directory(settings.knowledge_dir)
        return {"documents": result.documents, "chunks": result.chunks, "skipped": result.skipped}

    @app.get("/knowledge/sources")
    def knowledge_sources() -> list[str]:
        return ctx().knowledge.sources()

    return app


def __getattr__(name: str) -> Any:
    """`uvicorn soc_copilot.api.app:app` builds the app on first access, not at import time."""
    if name == "app":
        globals()["app"] = create_app()
        return globals()["app"]
    raise AttributeError(name)
