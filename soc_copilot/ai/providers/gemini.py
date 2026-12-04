"""Optional cloud AI through the Gemini REST API. Only used when cloud processing is enabled."""

from __future__ import annotations

import logging
import time

import httpx

from soc_copilot.ai.providers.base import AIProvider, AIResponse, ProviderStatus
from soc_copilot.exceptions import (
    AIError,
    AIModelNotFoundError,
    AIRateLimitError,
    AIResponseError,
    AIUnavailableError,
)

logger = logging.getLogger(__name__)
GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"


class GeminiProvider(AIProvider):
    name = "gemini"
    is_cloud = True

    def __init__(
        self,
        model: str,
        api_key: str | None,
        timeout: float = 60,
        temperature: float = 0.2,
        base_url: str = GEMINI_BASE_URL,
        client: httpx.Client | None = None,
    ) -> None:
        super().__init__(model)
        self._api_key = api_key
        self.temperature = temperature
        self.base_url = base_url.rstrip("/")
        self.client = client or httpx.Client(timeout=httpx.Timeout(timeout, connect=10.0))

    def _headers(self) -> dict[str, str]:
        if not self._api_key:
            raise AIUnavailableError("GEMINI_API_KEY is not set")
        # Sent as a header, never in the URL, so the key does not end up in logs
        return {"x-goog-api-key": self._api_key, "Content-Type": "application/json"}

    def generate(self, system: str, prompt: str, json_output: bool = True) -> AIResponse:
        generation_config: dict = {"temperature": self.temperature}
        if json_output:
            generation_config["responseMimeType"] = "application/json"
        payload = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": generation_config,
        }

        started = time.perf_counter()
        try:
            response = self.client.post(
                f"{self.base_url}/models/{self.model}:generateContent",
                headers=self._headers(), json=payload,
            )
        except httpx.TimeoutException as exc:
            raise AIUnavailableError("Gemini did not answer in time") from exc
        except httpx.HTTPError as exc:
            raise AIUnavailableError(f"Gemini is not reachable: {exc.__class__.__name__}") from exc

        self._raise_for_status(response)
        text = self._extract_text(response)
        duration = time.perf_counter() - started
        logger.info("Gemini %s answered in %.1fs", self.model, duration)
        return AIResponse(text=text, provider=self.name, model=self.model, duration_seconds=duration)

    def _raise_for_status(self, response: httpx.Response) -> None:
        status = response.status_code
        if status < 400:
            return
        try:
            message = response.json().get("error", {}).get("message", "")
        except ValueError:
            message = response.text[:200]
        if status == 429:
            raise AIRateLimitError(f"Gemini quota or rate limit reached: {message}")
        if status in (401, 403):
            raise AIUnavailableError(f"Gemini rejected the API key: {message}")
        if status == 404:
            raise AIModelNotFoundError(f"Gemini model '{self.model}' not found: {message}")
        raise AIError(f"Gemini returned HTTP {status}: {message}")

    @staticmethod
    def _extract_text(response: httpx.Response) -> str:
        try:
            data = response.json()
            candidate = data["candidates"][0]
            parts = candidate["content"]["parts"]
            text = "".join(part.get("text", "") for part in parts)
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise AIResponseError("Gemini returned no usable answer (possibly blocked)") from exc
        if not text.strip():
            raise AIResponseError("Gemini returned an empty answer")
        return text

    def status(self) -> ProviderStatus:
        if not self._api_key:
            return ProviderStatus(self.name, self.model, False, "GEMINI_API_KEY not set", True)
        try:
            response = self.client.get(
                f"{self.base_url}/models/{self.model}", headers=self._headers(), timeout=10
            )
        except httpx.HTTPError as exc:
            return ProviderStatus(self.name, self.model, False, f"unreachable: {exc.__class__.__name__}", True)
        if response.status_code == 200:
            return ProviderStatus(self.name, self.model, True, "API key valid, model available", True)
        return ProviderStatus(self.name, self.model, False, f"HTTP {response.status_code}", True)
