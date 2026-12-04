"""ChromaDB-backed knowledge base: ingest documents, retrieve relevant chunks with sources."""

from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import Any

from soc_copilot.exceptions import KnowledgeBaseError
from soc_copilot.knowledge.chunking import chunk_markdown
from soc_copilot.knowledge.embeddings import Embedder
from soc_copilot.knowledge.models import KnowledgeChunk, KnowledgeIngestResult

logger = logging.getLogger(__name__)

SUPPORTED_SUFFIXES = {".md", ".txt"}
COLLECTION_NAME = "soc_knowledge"


def create_chroma_client(path: Path | None) -> Any:
    """Persistent client on disk, or in-memory when path is None. Telemetry is switched off."""
    try:
        import chromadb
        from chromadb.config import Settings as ChromaSettings
    except ImportError as exc:
        raise KnowledgeBaseError("chromadb is not installed (pip install chromadb)") from exc

    chroma_settings = ChromaSettings(anonymized_telemetry=False)
    if path is None:
        return chromadb.EphemeralClient(settings=chroma_settings)
    path.mkdir(parents=True, exist_ok=True)
    return chromadb.PersistentClient(path=str(path), settings=chroma_settings)


class KnowledgeBase:
    def __init__(self, embedder: Embedder, chroma_path: Path | None = None, client: Any = None,
                 collection_name: str = COLLECTION_NAME) -> None:
        self.embedder = embedder
        self.chroma_path = chroma_path
        self._client = client
        self.collection_name = collection_name
        self._collection: Any = None

    @property
    def collection(self) -> Any:
        if self._collection is None:
            if self._client is None:
                self._client = create_chroma_client(self.chroma_path)
            try:
                # Embeddings are always supplied by us, so no Chroma embedding function is used
                self._collection = self._client.get_or_create_collection(
                    self.collection_name,
                    embedding_function=None,
                    metadata={"hnsw:space": "cosine"},
                )
            except Exception as exc:  # noqa: BLE001 - chromadb raises many exception types
                raise KnowledgeBaseError(f"cannot open knowledge base: {exc}") from exc
        return self._collection

    def count(self) -> int:
        return self.collection.count()

    def add_document(self, path: Path, source_name: str | None = None) -> int:
        try:
            text = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            raise KnowledgeBaseError(f"cannot read {path}: {exc}") from exc

        source = source_name or path.name
        chunks = chunk_markdown(text, document_title=path.stem.replace("_", " ").title())
        if not chunks:
            return 0
        embeddings = self.embedder.embed_documents([f"{c.title}\n{c.text}" for c in chunks])
        ids = [hashlib.sha1(f"{source}:{i}:{c.text}".encode()).hexdigest() for i, c in enumerate(chunks)]

        self.collection.delete(where={"source": source})
        self.collection.upsert(
            ids=ids,
            documents=[c.text for c in chunks],
            embeddings=embeddings,
            metadatas=[{"source": source, "title": c.title, "chunk_index": i} for i, c in enumerate(chunks)],
        )
        logger.info("Indexed %s (%d chunks)", source, len(chunks))
        return len(chunks)

    def ingest_directory(self, directory: Path) -> KnowledgeIngestResult:
        if not directory.is_dir():
            raise KnowledgeBaseError(f"knowledge directory {directory} does not exist")
        result = KnowledgeIngestResult()
        for path in sorted(directory.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in SUPPORTED_SUFFIXES:
                continue
            try:
                result.chunks += self.add_document(path, path.relative_to(directory).as_posix())
                result.documents += 1
            except KnowledgeBaseError as exc:
                if "embedding failed" in str(exc):
                    raise
                logger.warning("Skipped %s: %s", path, exc)
                result.skipped.append(f"{path.name}: {exc}")
        return result

    def search(self, query: str, k: int = 4, min_score: float = 0.0) -> list[KnowledgeChunk]:
        if not query.strip() or self.count() == 0:
            return []
        vector = self.embedder.embed_query(query)
        try:
            results = self.collection.query(
                query_embeddings=[vector], n_results=min(k, self.count()),
                include=["documents", "metadatas", "distances"],
            )
        except Exception as exc:  # noqa: BLE001
            raise KnowledgeBaseError(f"knowledge base query failed: {exc}") from exc

        chunks: list[KnowledgeChunk] = []
        for chunk_id, document, metadata, distance in zip(
            results["ids"][0], results["documents"][0], results["metadatas"][0], results["distances"][0]
        ):
            score = round(1.0 - float(distance), 4)
            if score < min_score:
                continue
            chunks.append(KnowledgeChunk(
                chunk_id=chunk_id, title=str(metadata.get("title", "")),
                source=str(metadata.get("source", "")), text=document, score=score,
            ))
        return chunks

    def sources(self) -> list[str]:
        data = self.collection.get(include=["metadatas"])
        return sorted({str(m.get("source")) for m in data["metadatas"] or []})
