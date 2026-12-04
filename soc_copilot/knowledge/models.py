"""Data structures for the knowledge base."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class KnowledgeChunk:
    chunk_id: str
    title: str
    source: str
    text: str
    score: float | None = None

    def to_dict(self) -> dict:
        return {
            "chunk_id": self.chunk_id,
            "title": self.title,
            "source": self.source,
            "text": self.text,
            "score": self.score,
        }


@dataclass(slots=True)
class KnowledgeIngestResult:
    documents: int = 0
    chunks: int = 0
    skipped: list[str] = field(default_factory=list)
