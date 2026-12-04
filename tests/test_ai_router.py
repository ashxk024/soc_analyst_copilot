import pytest

from soc_copilot.ai.router import AIRouter
from soc_copilot.ai.store import UsageTracker
from soc_copilot.exceptions import AIRateLimitError, AIUnavailableError
from tests.fakes import FakeProvider


@pytest.fixture
def local():
    return FakeProvider(['{"from": "local"}'], name="local")


@pytest.fixture
def cloud():
    return FakeProvider(['{"from": "cloud", "ip": "IP_1"}'], name="cloud", is_cloud=True)


def test_local_mode_uses_only_local(local, cloud):
    router = AIRouter(local, cloud, default_mode="local", cloud_enabled=True)
    routed = router.generate("s", "p")
    assert routed.provider == "local" and not routed.sanitized
    assert cloud.calls == []


def test_cloud_mode_requires_enablement(local, cloud):
    router = AIRouter(local, cloud, cloud_enabled=False)
    with pytest.raises(AIUnavailableError, match="disabled"):
        router.generate("s", "p", mode="cloud")
    assert cloud.calls == []


def test_auto_mode_prefers_cloud_for_complex_or_large(local, cloud):
    router = AIRouter(local, cloud, default_mode="auto", cloud_enabled=True, auto_cloud_min_chars=100)
    assert router.generate("s", "short").provider == "local"
    assert router.generate("s", "short", complexity="high").provider == "cloud"
    assert router.generate("s", "x" * 200).provider == "cloud"


def test_auto_mode_without_cloud_stays_local(local, cloud):
    router = AIRouter(local, cloud, default_mode="auto", cloud_enabled=False)
    assert router.generate("s", "p", complexity="high").provider == "local"
    assert cloud.calls == []


def test_fallback_to_local_when_cloud_fails(local):
    failing_cloud = FakeProvider(error=AIRateLimitError("quota"), name="cloud", is_cloud=True)
    router = AIRouter(local, failing_cloud, cloud_enabled=True)
    routed = router.generate("s", "p", mode="cloud")
    assert routed.provider == "local"
    assert "quota" in routed.fallback_errors[0]


def test_all_providers_failing():
    router = AIRouter(FakeProvider(error=AIUnavailableError("down")))
    with pytest.raises(AIUnavailableError, match="All AI providers failed"):
        router.generate("s", "p")


def test_cloud_prompt_is_sanitized_and_answer_restored(local, cloud):
    router = AIRouter(local, cloud, cloud_enabled=True)
    routed = router.generate("system", "user jsmith from 203.0.113.45 password=abc",
                             mode="cloud", known_entities={"user": ["jsmith"]})
    sent_system, sent_prompt = cloud.calls[0]
    assert "203.0.113.45" not in sent_prompt and "jsmith" not in sent_prompt and "abc" not in sent_prompt
    assert routed.sanitized and routed.redacted_secrets == 1
    assert '"ip": "203.0.113.45"' in routed.response.text


def test_daily_cloud_limit(tmp_path, local, cloud):
    usage = UsageTracker(tmp_path / "u.db")
    usage.initialize()
    router = AIRouter(local, cloud, cloud_enabled=True, usage=usage, cloud_daily_limit=2)
    assert router.generate("s", "p", mode="cloud").provider == "cloud"
    assert router.generate("s", "p", mode="cloud").provider == "cloud"
    third = router.generate("s", "p", mode="cloud")
    assert third.provider == "local"
    assert "daily cloud limit" in third.fallback_errors[0]
    assert router.usage_today() == 2


def test_status_reports_disabled_cloud(local, cloud):
    statuses = AIRouter(local, cloud, cloud_enabled=False).status()
    assert statuses[1].detail == "cloud processing disabled"


def test_invalid_mode(local):
    with pytest.raises(ValueError):
        AIRouter(local, default_mode="turbo")
    with pytest.raises(ValueError):
        AIRouter(local).generate("s", "p", mode="turbo")
