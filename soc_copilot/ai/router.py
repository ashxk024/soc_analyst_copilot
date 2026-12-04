"""Chooses between local and cloud AI, enforces cloud policy and falls back on failure."""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from soc_copilot.ai.providers.base import AIProvider, AIResponse, ProviderStatus
from soc_copilot.ai.sanitizer import Sanitizer
from soc_copilot.ai.store import UsageTracker
from soc_copilot.exceptions import AIError, AIRateLimitError, AIUnavailableError

logger = logging.getLogger(__name__)

MODES = ("local", "cloud", "auto")


@dataclass(slots=True)
class RoutedResponse:
    response: AIResponse
    mode: str
    sanitized: bool
    redacted_secrets: int = 0
    fallback_errors: list[str] = field(default_factory=list)

    @property
    def provider(self) -> str:
        return self.response.provider

    @property
    def model(self) -> str:
        return self.response.model


class AIRouter:
    def __init__(
        self,
        local: AIProvider | None,
        cloud: AIProvider | None = None,
        default_mode: str = "local",
        cloud_enabled: bool = False,
        usage: UsageTracker | None = None,
        cloud_daily_limit: int = 50,
        auto_cloud_min_chars: int = 6000,
    ) -> None:
        if default_mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.local = local
        self.cloud = cloud
        self.default_mode = default_mode
        self.cloud_enabled = cloud_enabled
        self.usage = usage
        self.cloud_daily_limit = cloud_daily_limit
        self.auto_cloud_min_chars = auto_cloud_min_chars

    @property
    def cloud_allowed(self) -> bool:
        return self.cloud_enabled and self.cloud is not None

    def plan(self, mode: str, complexity: str, prompt_chars: int) -> list[AIProvider]:
        """Ordered list of providers to try for this request."""
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        local = [self.local] if self.local else []
        cloud = [self.cloud] if self.cloud_allowed else []

        if mode == "local":
            return local
        if mode == "cloud":
            if not cloud:
                raise AIUnavailableError(
                    "Cloud AI is disabled. Set SOC_CLOUD_ENABLED=true and GEMINI_API_KEY to use it."
                )
            return cloud + local
        prefers_cloud = complexity == "high" or prompt_chars >= self.auto_cloud_min_chars
        return cloud + local if prefers_cloud else local + cloud

    def generate(
        self,
        system: str,
        prompt: str,
        *,
        mode: str | None = None,
        complexity: str = "normal",
        known_entities: Mapping[str, Iterable[str]] | None = None,
    ) -> RoutedResponse:
        mode = mode or self.default_mode
        providers = self.plan(mode, complexity, len(system) + len(prompt))
        if not providers:
            raise AIUnavailableError("No AI provider is configured")

        errors: list[str] = []
        for provider in providers:
            try:
                if provider.is_cloud:
                    routed = self._call_cloud(provider, system, prompt, known_entities, mode)
                else:
                    routed = RoutedResponse(provider.generate(system, prompt), mode, sanitized=False)
            except AIError as exc:
                logger.warning("Provider %s failed: %s", provider.name, exc)
                errors.append(f"{provider.name}: {exc}")
                continue
            routed.fallback_errors = errors
            return routed
        raise AIUnavailableError("All AI providers failed: " + " | ".join(errors))

    def _call_cloud(
        self,
        provider: AIProvider,
        system: str,
        prompt: str,
        known_entities: Mapping[str, Iterable[str]] | None,
        mode: str,
    ) -> RoutedResponse:
        if self.usage is not None and self.usage.count_today(provider.name) >= self.cloud_daily_limit:
            raise AIRateLimitError(f"daily cloud limit of {self.cloud_daily_limit} requests reached")

        sanitizer = Sanitizer(known_entities)
        safe_system = sanitizer.sanitize(system)
        safe_prompt = sanitizer.sanitize(prompt)
        if self.usage is not None:
            self.usage.increment(provider.name)
        response = provider.generate(safe_system, safe_prompt)
        restored = AIResponse(
            text=sanitizer.restore(response.text),
            provider=response.provider,
            model=response.model,
            duration_seconds=response.duration_seconds,
        )
        return RoutedResponse(restored, mode, sanitized=True, redacted_secrets=sanitizer.redacted_secrets)

    def status(self) -> list[ProviderStatus]:
        statuses: list[ProviderStatus] = []
        if self.local:
            statuses.append(self.local.status())
        if self.cloud is not None:
            if self.cloud_enabled:
                statuses.append(self.cloud.status())
            else:
                statuses.append(ProviderStatus(self.cloud.name, self.cloud.model, False,
                                               "cloud processing disabled", True))
        return statuses

    def usage_today(self) -> int:
        if self.usage is None or self.cloud is None:
            return 0
        return self.usage.count_today(self.cloud.name)
