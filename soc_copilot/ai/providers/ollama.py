"""Local AI through the Ollama REST API (http://localhost:11434)."""

from __future__ import annotations

import logging
import time

import httpx

from soc_copilot.ai.providers.base import AIProvider, AIResponse, ProviderStatus
from soc_copilot.exceptions import (
    AIError,
    AIModelNotFoundError,
    AIResponseError,
    AIUnavailableError,
)

logger = logging.getLogger(__name__)


def model_matches(installed: str, wanted: str) -> bool:
    """'qwen2.5:1.5b' matches itself; 'nomic-embed-text' also matches 'nomic-embed-text:latest'."""
    if installed == wanted:
        return True
    return ":" not in wanted and installed == f"{wanted}:latest"


class OllamaClient:
    """Thin HTTP wrapper shared by the chat provider and the embedding model."""

    def __init__(self, base_url: str, timeout: float = 180, client: httpx.Client | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.client = client or httpx.Client(timeout=httpx.Timeout(timeout, connect=5.0))

    def post(self, path: str, payload: dict, model: str) -> dict:
        try:
            response = self.client.post(f"{self.base_url}{path}", json=payload)
        except httpx.ConnectError as exc:
            raise AIUnavailableError(
                f"Ollama is not reachable at {self.base_url}. Start it with 'ollama serve'."
            ) from exc
        except httpx.TimeoutException as exc:
            raise AIUnavailableError(f"Ollama did not answer in time ({exc}).") from exc
        except httpx.HTTPError as exc:
            raise AIUnavailableError(f"Ollama request failed: {exc}") from exc

        if response.status_code == 404:
            raise AIModelNotFoundError(
                f"Model '{model}' is not installed in Ollama. Run: ollama pull {model}"
            )
        if response.status_code >= 400:
            raise AIError(f"Ollama returned HTTP {response.status_code}: {response.text[:300]}")
        try:
            return response.json()
        except ValueError as exc:
            raise AIResponseError("Ollama returned a non-JSON response") from exc

    def installed_models(self) -> list[str]:
        try:
            response = self.client.get(f"{self.base_url}/api/tags", timeout=5.0)
            response.raise_for_status()
            return [model["name"] for model in response.json().get("models", [])]
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise AIUnavailableError(f"Ollama is not reachable at {self.base_url}: {exc}") from exc


class OllamaProvider(AIProvider):
    name = "ollama"
    is_cloud = False

    def __init__(
        self,
        model: str,
        base_url: str = "http://localhost:11434",
        timeout: float = 180,
        temperature: float = 0.2,
        context_tokens: int = 4096,
        client: httpx.Client | None = None,
        http: OllamaClient | None = None,
    ) -> None:
        super().__init__(model)
        self.http = http or OllamaClient(base_url, timeout, client)
        self.temperature = temperature
        self.context_tokens = context_tokens

    def generate(self, system: str, prompt: str, json_output: bool = True) -> AIResponse:
        payload: dict = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            "stream": False,
            "options": {"temperature": self.temperature, "num_ctx": self.context_tokens},
        }
        if json_output:
            payload["format"] = "json"

        started = time.perf_counter()
        data = self.http.post("/api/chat", payload, self.model)
        text = (data.get("message") or {}).get("content")
        if not isinstance(text, str) or not text.strip():
            raise AIResponseError("Ollama returned an empty answer")
        duration = time.perf_counter() - started
        logger.info("Ollama %s answered in %.1fs", self.model, duration)
        return AIResponse(text=text, provider=self.name, model=self.model, duration_seconds=duration)

    def status(self) -> ProviderStatus:
        try:
            installed = self.http.installed_models()
        except AIUnavailableError as exc:
            return ProviderStatus(self.name, self.model, False, str(exc))
        if any(model_matches(name, self.model) for name in installed):
            return ProviderStatus(self.name, self.model, True, "model installed")
        return ProviderStatus(
            self.name, self.model, False,
            f"model not installed (run: ollama pull {self.model}); installed: {', '.join(installed) or 'none'}",
        )
