"""Provider-independent interface that every AI backend implements."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar


@dataclass(frozen=True, slots=True)
class AIResponse:
    text: str
    provider: str
    model: str
    duration_seconds: float


@dataclass(frozen=True, slots=True)
class ProviderStatus:
    provider: str
    model: str
    available: bool
    detail: str
    is_cloud: bool = False


class AIProvider(ABC):
    name: ClassVar[str]
    is_cloud: ClassVar[bool] = False

    def __init__(self, model: str) -> None:
        self.model = model

    @abstractmethod
    def generate(self, system: str, prompt: str, json_output: bool = True) -> AIResponse:
        """Send one prompt and return the raw text answer. Raises AIError subclasses."""

    @abstractmethod
    def status(self) -> ProviderStatus:
        """Check reachability and model availability without raising."""
