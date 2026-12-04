"""Pseudonymises sensitive values before text leaves the machine, and restores them afterwards.

Identifiers (hosts, users, IPs, emails, SIDs) become stable tokens such as HOST_1 so the cloud
model can still reason about relationships. Secrets (passwords, tokens, keys) are removed and
are never restored.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping

_SECRET = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|authorization)"
    r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s;,&]+)"
)
_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SID = re.compile(r"\bS-1-5-21(?:-\d+){3,4}\b")
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IPV6_CANDIDATE = re.compile(r"(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
_USER_PATH = re.compile(r"(?i)(C:\\Users\\|/home/)([^\\/\s\"']+)")
_TOKEN = re.compile(r"\b(HOST|USER|IP|EMAIL|SID)_\d+\b")
_SKIP_USERS = {"root", "system", "administrator", "admin", "-", "n/a"}


class Sanitizer:
    def __init__(self, known_entities: Mapping[str, Iterable[str]] | None = None) -> None:
        self._forward: dict[tuple[str, str], str] = {}
        self._reverse: dict[str, str] = {}
        self._counters: dict[str, int] = {}
        self.redacted_secrets = 0
        self._known: list[tuple[str, str]] = []
        for kind, values in (known_entities or {}).items():
            for value in values:
                if value and value.lower() not in _SKIP_USERS and len(value) >= 3:
                    self._known.append((kind.upper(), value))
        # Longest first, so 'web01.corp.example' is replaced before 'web01'
        self._known.sort(key=lambda item: len(item[1]), reverse=True)

    @property
    def mapping(self) -> dict[str, str]:
        return dict(self._reverse)

    def _token(self, kind: str, value: str) -> str:
        key = (kind, value.lower())
        if key not in self._forward:
            self._counters[kind] = self._counters.get(kind, 0) + 1
            token = f"{kind}_{self._counters[kind]}"
            self._forward[key] = token
            self._reverse[token] = value
        return self._forward[key]

    def _ipv6_token(self, match: re.Match[str]) -> str:
        value = match.group(0)
        try:
            ipaddress.IPv6Address(value)
        except ValueError:
            return value
        return self._token("IP", value)

    def sanitize(self, text: str) -> str:
        def redact(match: re.Match[str]) -> str:
            self.redacted_secrets += 1
            return f"{match.group(1)}{match.group(2)}[REDACTED]"

        def redact_all(_: re.Match[str]) -> str:
            self.redacted_secrets += 1
            return "[REDACTED]"

        text = _PRIVATE_KEY.sub(redact_all, text)
        text = _BEARER.sub(redact_all, text)
        text = _SECRET.sub(redact, text)
        text = _EMAIL.sub(lambda m: self._token("EMAIL", m.group(0)), text)
        text = _SID.sub(lambda m: self._token("SID", m.group(0)), text)
        text = _IPV4.sub(lambda m: self._token("IP", m.group(0)), text)
        text = _IPV6_CANDIDATE.sub(self._ipv6_token, text)
        text = _USER_PATH.sub(lambda m: m.group(1) + self._token("USER", m.group(2)), text)
        for kind, value in self._known:
            pattern = re.compile(rf"(?<![\w.-]){re.escape(value)}(?![\w-])", re.IGNORECASE)
            text = pattern.sub(lambda m, k=kind: self._token(k, m.group(0)), text)
        return text

    def restore(self, text: str) -> str:
        return _TOKEN.sub(lambda m: self._reverse.get(m.group(0), m.group(0)), text)
