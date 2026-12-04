"""Prompt templates stored as text files, overridable without changing code."""

from __future__ import annotations

from pathlib import Path
from string import Template

from soc_copilot.exceptions import ConfigurationError

BUILTIN_PROMPTS_DIR = Path(__file__).resolve().parent / "prompt_templates"


class PromptLibrary:
    """Loads '<name>.txt'. A file with the same name in override_dir wins over the built-in one.

    Templates use $placeholders (string.Template) so JSON braces in prompts need no escaping.
    """

    def __init__(self, override_dir: Path | None = None) -> None:
        self.override_dir = override_dir

    def _path(self, name: str) -> Path:
        if self.override_dir is not None:
            candidate = self.override_dir / f"{name}.txt"
            if candidate.is_file():
                return candidate
        return BUILTIN_PROMPTS_DIR / f"{name}.txt"

    def get(self, name: str) -> str:
        path = self._path(name)
        try:
            return path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigurationError(f"prompt template '{name}' not found ({path})") from exc

    def render(self, name: str, **values: str) -> str:
        return Template(self.get(name)).safe_substitute(values)
