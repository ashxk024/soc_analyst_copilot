"""Built-in detection rules and the factory that wires them to configuration."""

from __future__ import annotations

from soc_copilot.config import Settings
from soc_copilot.detection.rules.accounts import AccountActivityRule
from soc_copilot.detection.rules.authentication import (
    RepeatedFailedLoginRule,
    SuccessAfterFailuresRule,
)
from soc_copilot.detection.rules.base import DetectionRule
from soc_copilot.detection.rules.powershell import SuspiciousPowerShellRule
from soc_copilot.detection.rules.process import UnusualProcessRule
from soc_copilot.detection.rules.threat_intel_ip import ThreatIntelIpRule
from soc_copilot.detection.threat_intel import ThreatIntel


def build_default_rules(settings: Settings, intel: ThreatIntel | None = None) -> list[DetectionRule]:
    intel = intel if intel is not None else ThreatIntel.from_csv(settings.threat_intel_file)
    return [
        RepeatedFailedLoginRule(
            threshold=settings.brute_force_threshold,
            window_seconds=settings.brute_force_window_seconds,
        ),
        SuccessAfterFailuresRule(),
        SuspiciousPowerShellRule(),
        UnusualProcessRule(),
        AccountActivityRule(),
        ThreatIntelIpRule(intel),
    ]


__all__ = [
    "AccountActivityRule",
    "DetectionRule",
    "RepeatedFailedLoginRule",
    "SuccessAfterFailuresRule",
    "SuspiciousPowerShellRule",
    "ThreatIntelIpRule",
    "UnusualProcessRule",
    "build_default_rules",
]
