from pathlib import Path

import pytest

from soc_copilot.exceptions import KnowledgeBaseError
from soc_copilot.knowledge.chunking import chunk_markdown
from soc_copilot.knowledge.store import KnowledgeBase, create_chroma_client
from tests.fakes import HashEmbedder

KNOWLEDGE_DIR = Path(__file__).resolve().parent.parent / "knowledge_base"


def test_chunking_keeps_heading_hierarchy():
    text = "# Guide\nintro\n## Steps\nstep one\n### Detail\nmore\n## Other\nx"
    chunks = chunk_markdown(text, "fallback")
    titles = [c.title for c in chunks]
    assert titles == ["Guide", "Guide > Steps", "Guide > Steps > Detail", "Guide > Other"]


def test_chunking_splits_long_sections():
    paragraphs = "\n\n".join(f"paragraph {i} " + "word " * 60 for i in range(10))
    chunks = chunk_markdown(f"# Big\n{paragraphs}", "t", max_chars=500, overlap=50)
    assert len(chunks) > 3
    assert all(len(c.text) <= 600 for c in chunks)


def test_chunking_without_headings_uses_document_title():
    assert chunk_markdown("just text", "My Doc")[0].title == "My Doc"


@pytest.fixture
def knowledge_base():
    return KnowledgeBase(HashEmbedder(), client=create_chroma_client(None),
                         collection_name=f"test_{id(object())}")


def test_ingest_and_search_knowledge_base(knowledge_base):
    result = knowledge_base.ingest_directory(KNOWLEDGE_DIR)
    assert result.documents == 7
    assert result.chunks == knowledge_base.count() > 20

    hits = knowledge_base.search("encoded PowerShell command DownloadString IEX", k=3)
    assert hits[0].source == "powershell_investigation.md"
    assert 0 < hits[0].score <= 1
    assert knowledge_base.search("ntdsutil ifm NTDS.dit domain controller", k=1)[0].source == "credential_dumping_ntds.md"
    assert "brute_force_investigation.md" in knowledge_base.sources()


def test_reingest_replaces_chunks(knowledge_base):
    knowledge_base.ingest_directory(KNOWLEDGE_DIR)
    first = knowledge_base.count()
    knowledge_base.ingest_directory(KNOWLEDGE_DIR)
    assert knowledge_base.count() == first


def test_empty_query_and_empty_base(knowledge_base):
    assert knowledge_base.search("anything") == []
    assert knowledge_base.search("   ") == []


def test_missing_directory(knowledge_base, tmp_path):
    with pytest.raises(KnowledgeBaseError):
        knowledge_base.ingest_directory(tmp_path / "nope")


def test_persistent_store(tmp_path):
    kb = KnowledgeBase(HashEmbedder(), chroma_path=tmp_path / "chroma")
    doc = tmp_path / "doc.md"
    doc.write_text("# Lockout\nAccount lockout event 4740 investigation", encoding="utf-8")
    assert kb.add_document(doc) == 1
    reopened = KnowledgeBase(HashEmbedder(), chroma_path=tmp_path / "chroma")
    assert reopened.search("lockout 4740")[0].title == "Lockout"
