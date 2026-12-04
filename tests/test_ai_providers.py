import json

import httpx
import pytest

from soc_copilot.ai.providers import GeminiProvider, OllamaProvider
from soc_copilot.ai.providers.ollama import OllamaClient, model_matches
from soc_copilot.exceptions import (
    AIError,
    AIModelNotFoundError,
    AIRateLimitError,
    AIResponseError,
    AIUnavailableError,
)
from soc_copilot.knowledge.embeddings import OllamaEmbedder
from soc_copilot.exceptions import KnowledgeBaseError


def client_for(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


# Ollama

def test_ollama_generate_sends_json_mode_and_parses_answer():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"message": {"role": "assistant", "content": '{"a": 1}'}})

    provider = OllamaProvider("qwen2.5:1.5b", client=client_for(handler))
    response = provider.generate("sys", "hello")
    assert response.text == '{"a": 1}'
    assert response.provider == "ollama"
    assert seen["path"] == "/api/chat"
    assert seen["body"]["format"] == "json"
    assert seen["body"]["stream"] is False
    assert seen["body"]["messages"][0] == {"role": "system", "content": "sys"}


def test_ollama_missing_model():
    provider = OllamaProvider("nope", client=client_for(lambda r: httpx.Response(404, json={"error": "model not found"})))
    with pytest.raises(AIModelNotFoundError, match="ollama pull nope"):
        provider.generate("s", "p")


def test_ollama_not_running():
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(AIUnavailableError, match="ollama serve"):
        OllamaProvider("m", client=client_for(handler)).generate("s", "p")


def test_ollama_server_error_and_empty_answer():
    with pytest.raises(AIError):
        OllamaProvider("m", client=client_for(lambda r: httpx.Response(500, text="boom"))).generate("s", "p")
    with pytest.raises(AIResponseError):
        OllamaProvider("m", client=client_for(lambda r: httpx.Response(200, json={"message": {"content": ""}}))).generate("s", "p")


def test_ollama_status():
    tags = {"models": [{"name": "qwen2.5:1.5b"}, {"name": "nomic-embed-text:latest"}]}
    client = client_for(lambda r: httpx.Response(200, json=tags))
    assert OllamaProvider("qwen2.5:1.5b", client=client).status().available
    missing = OllamaProvider("llama3", client=client).status()
    assert not missing.available and "ollama pull llama3" in missing.detail


def test_model_matches():
    assert model_matches("nomic-embed-text:latest", "nomic-embed-text")
    assert model_matches("qwen2.5:1.5b", "qwen2.5:1.5b")
    assert not model_matches("qwen2.5:7b", "qwen2.5:1.5b")


def test_ollama_embedder_batches_and_prefixes():
    batches = []

    def handler(request):
        body = json.loads(request.content)
        batches.append(body["input"])
        return httpx.Response(200, json={"embeddings": [[0.1, 0.2]] * len(body["input"])})

    embedder = OllamaEmbedder(OllamaClient("http://x", client=client_for(handler)), batch_size=2)
    vectors = embedder.embed_documents(["a", "b", "c"])
    assert len(vectors) == 3
    assert [len(b) for b in batches] == [2, 1]
    assert batches[0][0] == "search_document: a"
    embedder.embed_query("q")
    assert batches[-1] == ["search_query: q"]


def test_ollama_embedder_errors_become_knowledge_errors():
    embedder = OllamaEmbedder(OllamaClient("http://x", client=client_for(lambda r: httpx.Response(200, json={}))))
    with pytest.raises(KnowledgeBaseError):
        embedder.embed_query("q")


# Gemini

def gemini_answer(text: str) -> dict:
    return {"candidates": [{"content": {"parts": [{"text": text}]}}]}


def test_gemini_generate_uses_header_key_and_json_mode():
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["key"] = request.headers.get("x-goog-api-key")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json=gemini_answer('{"ok": true}'))

    provider = GeminiProvider("gemini-2.5-flash", "secret-key", client=client_for(handler))
    response = provider.generate("sys", "prompt")
    assert response.text == '{"ok": true}'
    assert seen["key"] == "secret-key"
    assert "secret-key" not in seen["url"]
    assert seen["url"].endswith("models/gemini-2.5-flash:generateContent")
    assert seen["body"]["generationConfig"]["responseMimeType"] == "application/json"
    assert seen["body"]["systemInstruction"]["parts"][0]["text"] == "sys"


@pytest.mark.parametrize(
    "status, error",
    [(429, AIRateLimitError), (403, AIUnavailableError), (404, AIModelNotFoundError), (500, AIError)],
)
def test_gemini_http_errors(status, error):
    client = client_for(lambda r: httpx.Response(status, json={"error": {"message": "nope"}}))
    with pytest.raises(error):
        GeminiProvider("m", "k", client=client).generate("s", "p")


def test_gemini_without_key_and_blocked_answer():
    with pytest.raises(AIUnavailableError):
        GeminiProvider("m", None).generate("s", "p")
    assert not GeminiProvider("m", None).status().available
    blocked = client_for(lambda r: httpx.Response(200, json={"promptFeedback": {"blockReason": "SAFETY"}}))
    with pytest.raises(AIResponseError):
        GeminiProvider("m", "k", client=blocked).generate("s", "p")
