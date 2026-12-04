"""Turns raw model output into validated, evidence-checked results.

Small local models often produce slightly wrong JSON or cite evidence that does not exist.
These functions repair what can be repaired, drop unverifiable references and record every
correction in 'guardrail_notes' so the analyst can see what was changed.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from typing import Any

from soc_copilot.exceptions import AIResponseError

ASSESSMENTS = ("needs_investigation", "likely_benign", "suspicious", "likely_malicious")
CONFIDENCE_LEVELS = ("low", "medium", "high")
_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.MULTILINE)
_NUMBER = re.compile(r"\d+")
_KNOWLEDGE_REF = re.compile(r"K\d+", re.IGNORECASE)


def extract_json_object(text: str) -> dict[str, Any]:
    """Parse a JSON object, tolerating code fences and text around the object."""
    cleaned = _FENCE.sub("", text.strip())
    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError:
        start, end = cleaned.find("{"), cleaned.rfind("}")
        if start == -1 or end <= start:
            raise AIResponseError("AI answer did not contain a JSON object") from None
        try:
            data = json.loads(cleaned[start:end + 1])
        except json.JSONDecodeError as exc:
            raise AIResponseError(f"AI answer was not valid JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise AIResponseError("AI answer was JSON but not an object")
    return data


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value)
    return str(value).strip()


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, Iterable):
        return [_text(item) for item in value if _text(item)]
    return [_text(value)]


def _refs(value: Any) -> list[int]:
    """Accept [12, "E13", "[E14]", "15,16"] and return integers."""
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    refs: list[int] = []
    for item in items:
        for number in _NUMBER.findall(str(item)):
            if int(number) not in refs:
                refs.append(int(number))
    return refs


def _choice(value: Any, choices: tuple[str, ...], default: str) -> str:
    text = _text(value).lower().replace(" ", "_").replace("-", "_")
    return text if text in choices else default


def validate_analysis(
    data: dict[str, Any],
    allowed_event_ids: set[int],
    allowed_knowledge_refs: set[str],
    text_fields: tuple[str, ...],
    list_fields: tuple[str, ...],
) -> dict[str, Any]:
    """Normalize the model output and enforce the evidence guardrails."""
    notes: list[str] = []
    result: dict[str, Any] = {}

    for field in text_fields:
        result[field] = _text(data.get(field))
    for field in list_fields:
        result[field] = _string_list(data.get(field))

    observed: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    for item in data.get("observed_evidence") or []:
        if isinstance(item, str):
            item = {"statement": item}
        if not isinstance(item, dict):
            continue
        statement = _text(item.get("statement"))
        if not statement:
            continue
        cited = _refs(item.get("event_refs"))
        valid = [ref for ref in cited if ref in allowed_event_ids]
        if len(valid) < len(cited):
            notes.append(f"Removed non-existent event references {sorted(set(cited) - set(valid))}.")
        if valid:
            observed.append({"statement": statement, "event_refs": valid})
        else:
            unverified.append({"statement": statement, "confidence": "low", "supporting_refs": []})
            notes.append(f"Moved an evidence statement without valid references to hypotheses: {statement[:80]!r}.")
    result["observed_evidence"] = observed

    hypotheses: list[dict[str, Any]] = []
    for item in data.get("hypotheses") or []:
        if isinstance(item, str):
            item = {"statement": item}
        if not isinstance(item, dict) or not _text(item.get("statement")):
            continue
        hypotheses.append({
            "statement": _text(item.get("statement")),
            "confidence": _choice(item.get("confidence"), CONFIDENCE_LEVELS, "low"),
            "supporting_refs": [r for r in _refs(item.get("supporting_refs")) if r in allowed_event_ids],
        })
    result["hypotheses"] = hypotheses + unverified

    assessment = _choice(data.get("assessment"), ASSESSMENTS, "needs_investigation")
    if _text(data.get("assessment")).lower() not in ASSESSMENTS and data.get("assessment"):
        notes.append(f"Unsupported assessment {data.get('assessment')!r} replaced with 'needs_investigation'.")
    if assessment == "likely_malicious" and not observed:
        assessment = "suspicious"
        notes.append("Downgraded 'likely_malicious' to 'suspicious' because no cited evidence supports it.")
    result["assessment"] = assessment
    result["confidence"] = _choice(data.get("confidence"), CONFIDENCE_LEVELS, "low")

    knowledge = []
    for ref in _string_list(data.get("knowledge_refs")):
        for match in _KNOWLEDGE_REF.findall(ref):
            key = match.upper()
            if key in allowed_knowledge_refs and key not in knowledge:
                knowledge.append(key)
    result["knowledge_refs"] = knowledge

    if not any(result.get(field) for field in text_fields):
        raise AIResponseError("AI answer did not contain the required fields")
    result["guardrail_notes"] = notes
    return result


ALERT_TEXT_FIELDS = ("summary",)
ALERT_LIST_FIELDS = ("why_suspicious", "benign_explanations", "investigation_steps")
INCIDENT_TEXT_FIELDS = ("executive_summary",)
INCIDENT_LIST_FIELDS = (
    "attack_stages", "benign_explanations", "recommended_actions", "open_questions",
)
