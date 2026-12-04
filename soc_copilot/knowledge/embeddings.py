"""Text embeddings with nomic-embed-text served by Ollama."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from soc_copilot.ai.providers.ollama import OllamaClient, model_matches
from soc_copilot.exceptions import AIError, KnowledgeBaseError


class Embedder(Protocol):
    """Anything with these two methods can be used by the knowledge base (handy for tests)."""

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]: ...

    def embed_query(self, text: str) -> list[float]: ...


class OllamaEmbedder:
    # nomic-embed-text was trained with task prefixes; using them improves retrieval quality
    DOCUMENT_PREFIX = "search_document: "
    QUERY_PREFIX = "search_query: "

    def __init__(self, client: OllamaClient, model: str = "nomic-embed-text", batch_size: int = 16) -> None:
        self.client = client
        self.model = model
        self.batch_size = batch_size

    def _embed(self, texts: Sequence[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for start in range(0, len(texts), self.batch_size):
            batch = list(texts[start:start + self.batch_size])
            try:
                data = self.client.post("/api/embed", {"model": self.model, "input": batch}, self.model)
            except AIError as exc:
                raise KnowledgeBaseError(f"embedding failed: {exc}") from exc
            embeddings = data.get("embeddings")
            if not isinstance(embeddings, list) or len(embeddings) != len(batch):
                raise KnowledgeBaseError("embedding model returned an unexpected response")
            vectors.extend(embeddings)
        return vectors

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        return self._embed([self.DOCUMENT_PREFIX + text for text in texts])

    def embed_query(self, text: str) -> list[float]:
        return self._embed([self.QUERY_PREFIX + text])[0]

    def available(self) -> tuple[bool, str]:
        try:
            installed = self.client.installed_models()
        except AIError as exc:
            return False, str(exc)
        if any(model_matches(name, self.model) for name in installed):
            return True, "embedding model installed"
        return False, f"run: ollama pull {self.model}"
