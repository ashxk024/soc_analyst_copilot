"""Test doubles for AI providers and embeddings (no Ollama or internet needed in tests)."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Callable, Sequence

from soc_copilot.ai.providers.base import AIProvider, AIResponse, ProviderStatus
from soc_copilot.exceptions import AIError


class FakeProvider(AIProvider):
    def __init__(
        self,
        responses: list[str] | Callable[[str, str], str] | None = None,
        error: AIError | None = None,
        name: str = "fake-local",
        is_cloud: bool = False,
        model: str = "fake-model",
    ) -> None:
        super().__init__(model)
        self.name = name
        self.is_cloud = is_cloud
        self.responses = responses if responses is not None else ['{"summary": "ok"}']
        self.error = error
        self.calls: list[tuple[str, str]] = []

    def generate(self, system: str, prompt: str, json_output: bool = True) -> AIResponse:
        self.calls.append((system, prompt))
        if self.error:
            raise self.error
        if callable(self.responses):
            text = self.responses(system, prompt)
        else:
            text = self.responses[min(len(self.calls), len(self.responses)) - 1]
        return AIResponse(text=text, provider=self.name, model=self.model, duration_seconds=0.01)

    def status(self) -> ProviderStatus:
        return ProviderStatus(self.name, self.model, self.error is None, "fake", self.is_cloud)


def evidence_answer(system: str, prompt: str) -> str:
    """Builds a plausible model answer that cites the first event id found in the prompt,
    plus one non-existent id to exercise the guardrails."""
    ids = [int(x) for x in re.findall(r"\[E(\d+)\]", prompt)]
    first = ids[0] if ids else 1
    return json.dumps({
        "summary": "Several failed logons were followed by a success.",
        "executive_summary": "Correlated suspicious activity requires investigation.",
        "why_suspicious": ["many failures"],
        "observed_evidence": [
            {"statement": "A failed logon occurred", "event_refs": [first, 999999]},
            {"statement": "Something without evidence", "event_refs": [888888]},
        ],
        "hypotheses": [{"statement": "Possible brute force", "confidence": "medium"}],
        "benign_explanations": ["User mistyped password"],
        "investigation_steps": ["Check the source IP"],
        "recommended_actions": ["Reset the password"],
        "attack_stages": ["Credential Access"],
        "open_questions": ["Was the logon expected?"],
        "assessment": "likely_malicious",
        "confidence": "high",
        "knowledge_refs": ["K1", "K9"],
    })


class HashEmbedder:
    """Deterministic bag-of-words embedding: texts that share words get similar vectors."""

    def __init__(self, dimensions: int = 4096) -> None:
        self.dimensions = dimensions
        self.calls = 0

    def _vector(self, text: str) -> list[float]:
        vector = [0.0] * self.dimensions
        for word in re.findall(r"[a-z0-9]+", text.lower()):
            if len(word) < 3:
                continue
            index = int(hashlib.md5(word.encode()).hexdigest(), 16) % self.dimensions
            vector[index] += 1.0
        norm = math.sqrt(sum(v * v for v in vector)) or 1.0
        return [v / norm for v in vector]

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        self.calls += 1
        return [self._vector(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        self.calls += 1
        return self._vector(text)
