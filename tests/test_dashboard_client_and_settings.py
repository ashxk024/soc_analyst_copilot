import httpx
import pytest

from dashboard.api_client import ApiClient, ApiError
from soc_copilot.config import load_settings
from soc_copilot.exceptions import ConfigurationError


def make_client(handler) -> ApiClient:
    return ApiClient("http://api", client=httpx.Client(transport=httpx.MockTransport(handler)))


def test_api_client_drops_empty_params_and_parses_json():
    seen = {}

    def handler(request):
        seen["query"] = dict(request.url.params)
        return httpx.Response(200, json=[{"id": 1}])

    assert make_client(handler).get("/alerts", q=None, status="", limit=5) == [{"id": 1}]
    assert seen["query"] == {"limit": "5"}


def test_api_client_surfaces_api_error_detail():
    client = make_client(lambda r: httpx.Response(503, json={"detail": "Ollama down"}))
    with pytest.raises(ApiError, match="Ollama down") as info:
        client.post("/alerts/x/analyze")
    assert info.value.status_code == 503


def test_api_client_connection_error():
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(ApiError, match="uvicorn"):
        make_client(handler).get("/health")


def test_cloud_settings():
    settings = load_settings(environ={"SOC_CLOUD_ENABLED": "true", "GEMINI_API_KEY": "SECRET-XYZ-123",
                                      "SOC_AI_MODE": "AUTO"}, env_file=None)
    assert settings.cloud_configured and settings.ai_mode == "auto"
    assert "SECRET-XYZ-123" not in repr(settings)
    assert not load_settings(environ={"SOC_CLOUD_ENABLED": "true"}, env_file=None).cloud_configured
    assert not load_settings(environ={}, env_file=None).cloud_enabled


@pytest.mark.parametrize("environ", [{"SOC_CLOUD_ENABLED": "maybe"}, {"SOC_AI_MODE": "turbo"}])
def test_invalid_ai_settings(environ):
    with pytest.raises(ConfigurationError):
        load_settings(environ=environ, env_file=None)
