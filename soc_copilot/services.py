"""Builds every application component from Settings, in one place (used by the CLI and the API)."""

from __future__ import annotations

import logging
from functools import cached_property
from typing import Any

from soc_copilot.ai.analyzer import AlertAnalyzer
from soc_copilot.ai.prompts import PromptLibrary
from soc_copilot.ai.providers import GeminiProvider, OllamaClient, OllamaProvider
from soc_copilot.ai.router import AIRouter
from soc_copilot.ai.store import AnalysisStore, UsageTracker
from soc_copilot.config import Settings
from soc_copilot.database import EventStore
from soc_copilot.detection.engine import DetectionEngine, DetectionService
from soc_copilot.detection.rules import build_default_rules
from soc_copilot.detection.store import AlertStore
from soc_copilot.exceptions import KnowledgeBaseError
from soc_copilot.ingestion.service import IngestionService
from soc_copilot.investigation.correlation import CorrelationService
from soc_copilot.investigation.investigator import IncidentInvestigator
from soc_copilot.investigation.store import IncidentStore
from soc_copilot.knowledge.embeddings import OllamaEmbedder
from soc_copilot.knowledge.store import KnowledgeBase

logger = logging.getLogger(__name__)


class AppContext:
    """Lazily created components. cached_property builds each one on first use only,
    so a CLI command that never touches AI never imports ChromaDB or opens HTTP clients."""

    def __init__(self, settings: Settings, ai_mode: str | None = None) -> None:
        self.settings = settings
        self.ai_mode = ai_mode or settings.ai_mode

    def initialize(self) -> AppContext:
        self.events.initialize()
        return self

    # Storage
    @cached_property
    def events(self) -> EventStore:
        return EventStore(self.settings.db_path)

    @cached_property
    def alerts(self) -> AlertStore:
        return AlertStore(self.settings.db_path)

    @cached_property
    def incidents(self) -> IncidentStore:
        return IncidentStore(self.settings.db_path)

    @cached_property
    def analyses(self) -> AnalysisStore:
        return AnalysisStore(self.settings.db_path)

    # Pipeline services
    @cached_property
    def ingestion(self) -> IngestionService:
        return IngestionService(
            self.events,
            batch_size=self.settings.batch_size,
            max_line_length=self.settings.max_line_length,
        )

    @cached_property
    def detection(self) -> DetectionService:
        return DetectionService(self.events, self.alerts, DetectionEngine(build_default_rules(self.settings)))

    @cached_property
    def correlation(self) -> CorrelationService:
        return CorrelationService(self.alerts, self.incidents, self.settings.correlation_window_minutes)

    # AI
    @cached_property
    def ollama_client(self) -> OllamaClient:
        return OllamaClient(self.settings.ollama_url, self.settings.ai_timeout_seconds)

    @cached_property
    def prompts(self) -> PromptLibrary:
        return PromptLibrary(self.settings.prompts_dir)

    @cached_property
    def router(self) -> AIRouter:
        local = OllamaProvider(self.settings.ollama_model, http=self.ollama_client)
        cloud = None
        if self.settings.cloud_enabled:
            cloud = GeminiProvider(self.settings.gemini_model, self.settings.gemini_api_key)
        return AIRouter(
            local=local,
            cloud=cloud,
            default_mode=self.ai_mode,
            cloud_enabled=self.settings.cloud_configured,
            usage=UsageTracker(self.settings.db_path),
            cloud_daily_limit=self.settings.cloud_daily_limit,
            auto_cloud_min_chars=self.settings.auto_cloud_min_chars,
        )

    @cached_property
    def embedder(self) -> OllamaEmbedder:
        return OllamaEmbedder(self.ollama_client, self.settings.embedding_model)

    @cached_property
    def knowledge(self) -> KnowledgeBase:
        return KnowledgeBase(self.embedder, self.settings.chroma_path)

    def optional_knowledge(self) -> KnowledgeBase | None:
        try:
            return self.knowledge if self.knowledge.count() > 0 else None
        except KnowledgeBaseError as exc:
            logger.warning("Knowledge base unavailable: %s", exc)
            return None

    @cached_property
    def analyzer(self) -> AlertAnalyzer:
        return AlertAnalyzer(self.router, self.prompts, self.events, self.alerts, self.analyses,
                             self.optional_knowledge())

    @cached_property
    def investigator(self) -> IncidentInvestigator:
        return IncidentInvestigator(self.router, self.prompts, self.events, self.alerts,
                                    self.incidents, self.analyses, self.optional_knowledge())

    def health(self) -> dict[str, Any]:
        providers = [
            {"provider": s.provider, "model": s.model, "available": s.available,
             "detail": s.detail, "is_cloud": s.is_cloud}
            for s in self.router.status()
        ]
        embed_ok, embed_detail = self.embedder.available()
        try:
            kb_chunks: int | None = self.knowledge.count()
            kb_detail = "ok"
        except KnowledgeBaseError as exc:
            kb_chunks, kb_detail = None, str(exc)
        return {
            "database": {"available": self.events.ping(), "path": str(self.settings.db_path)},
            "ai_mode": self.ai_mode,
            "cloud_enabled": self.settings.cloud_enabled,
            "cloud_configured": self.settings.cloud_configured,
            "cloud_requests_today": self.router.usage_today(),
            "cloud_daily_limit": self.settings.cloud_daily_limit,
            "providers": providers,
            "embedding": {"model": self.settings.embedding_model, "available": embed_ok, "detail": embed_detail},
            "knowledge_base": {"chunks": kb_chunks, "detail": kb_detail},
        }
