import pytest

from soc_copilot.ai.prompts import PromptLibrary
from soc_copilot.ai.sanitizer import Sanitizer
from soc_copilot.ai.validation import (
    ALERT_LIST_FIELDS,
    ALERT_TEXT_FIELDS,
    extract_json_object,
    validate_analysis,
)
from soc_copilot.exceptions import AIResponseError, ConfigurationError


# JSON extraction

@pytest.mark.parametrize(
    "text",
    ['{"a": 1}', '```json\n{"a": 1}\n```', 'Here you go: {"a": 1} hope it helps'],
)
def test_extract_json_object(text):
    assert extract_json_object(text) == {"a": 1}


@pytest.mark.parametrize("text", ["no json here", "[1, 2]", '{"a": '])
def test_extract_json_object_errors(text):
    with pytest.raises(AIResponseError):
        extract_json_object(text)


# Guardrails

def _validate(data, events=frozenset({1, 2}), knowledge=frozenset({"K1"})):
    return validate_analysis(data, set(events), set(knowledge), ALERT_TEXT_FIELDS, ALERT_LIST_FIELDS)


def test_invalid_event_refs_are_removed_and_unsupported_claims_moved():
    result = _validate({
        "summary": "s",
        "observed_evidence": [
            {"statement": "real", "event_refs": ["E1", 77]},
            {"statement": "invented", "event_refs": [55]},
            "plain string evidence",
        ],
        "assessment": "likely_malicious",
    })
    assert result["observed_evidence"] == [{"statement": "real", "event_refs": [1]}]
    moved = [h["statement"] for h in result["hypotheses"]]
    assert "invented" in moved and "plain string evidence" in moved
    assert result["assessment"] == "likely_malicious"
    assert any("77" in note for note in result["guardrail_notes"])


def test_malicious_without_evidence_is_downgraded():
    result = _validate({"summary": "s", "assessment": "likely_malicious", "observed_evidence": []})
    assert result["assessment"] == "suspicious"
    assert any("Downgraded" in n for n in result["guardrail_notes"])


def test_confirmed_or_unknown_assessment_is_not_allowed():
    result = _validate({"summary": "s", "assessment": "confirmed_malicious"})
    assert result["assessment"] == "needs_investigation"


def test_lists_confidence_and_knowledge_refs_are_normalized():
    result = _validate({
        "summary": "s",
        "why_suspicious": "single string",
        "investigation_steps": ["a", "", None, "b"],
        "confidence": "HIGH",
        "knowledge_refs": ["[K1]", "K7", "k1"],
        "hypotheses": [{"statement": "h", "confidence": "certain"}],
    })
    assert result["why_suspicious"] == ["single string"]
    assert result["investigation_steps"] == ["a", "b"]
    assert result["confidence"] == "high"
    assert result["knowledge_refs"] == ["K1"]
    assert result["hypotheses"][0]["confidence"] == "low"


def test_missing_required_fields_raise():
    with pytest.raises(AIResponseError):
        _validate({"foo": "bar"})


# Sanitizer

def test_sanitizer_pseudonymises_and_restores():
    sanitizer = Sanitizer({"host": ["WS-FIN-01.corp.example", "WS-FIN-01"], "user": ["jsmith", "root"]})
    text = (
        "jsmith logged on to WS-FIN-01.corp.example from 198.51.100.23 and 2001:db8::45 at 09:02:11; "
        "mail jsmith@corp.example; SID S-1-5-21-3623811015-3361044348-30300820-1104; "
        "path C:\\Users\\jsmith\\a.ps1; password=Hunter2; Failed password for root"
    )
    safe = sanitizer.sanitize(text)
    for secret in ("jsmith", "WS-FIN-01", "198.51.100.23", "2001:db8::45", "Hunter2", "S-1-5-21"):
        assert secret not in safe
    assert "09:02:11" in safe
    assert "Failed password for root" in safe
    assert "password=[REDACTED]" in safe
    assert sanitizer.redacted_secrets == 1

    restored = sanitizer.restore(safe)
    assert "198.51.100.23" in restored and "jsmith" in restored and "WS-FIN-01.corp.example" in restored
    assert "Hunter2" not in restored


def test_sanitizer_tokens_are_stable():
    sanitizer = Sanitizer()
    first = sanitizer.sanitize("10.0.0.1 then 10.0.0.2 then 10.0.0.1")
    assert first == "IP_1 then IP_2 then IP_1"
    assert sanitizer.restore("Block IP_2 and IP_9") == "Block 10.0.0.2 and IP_9"


def test_sanitizer_redacts_tokens_and_keys():
    sanitizer = Sanitizer()
    safe = sanitizer.sanitize("Authorization: Bearer abc.def.ghi api_key=XYZ123")
    assert "abc.def" not in safe and "XYZ123" not in safe


# Prompts

def test_prompt_library_builtin_and_override(tmp_path):
    library = PromptLibrary()
    rendered = library.render("alert_analysis", alert="A1", events="E", knowledge="K")
    assert "A1" in rendered and '"summary"' in rendered
    (tmp_path / "alert_analysis.txt").write_text("custom $alert", encoding="utf-8")
    assert PromptLibrary(tmp_path).render("alert_analysis", alert="X") == "custom X"
    assert "SOC" in PromptLibrary(tmp_path).get("system")
    with pytest.raises(ConfigurationError):
        library.get("does_not_exist")
