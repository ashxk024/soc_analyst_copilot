"""Application configuration loaded from environment variables and an optional .env file."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from soc_copilot.exceptions import ConfigurationError

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"
VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
VALID_AI_MODES = {"local", "cloud", "auto"}
_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off", ""}


@dataclass(frozen=True, slots=True)
class Settings:
    # Core / ingestion
    db_path: Path
    log_level: str
    log_file: Path | None
    batch_size: int
    max_line_length: int
    # Detection
    threat_intel_file: Path
    brute_force_threshold: int
    brute_force_window_seconds: int
    # Local AI and knowledge base
    ollama_url: str
    ollama_model: str
    embedding_model: str
    ai_timeout_seconds: int
    prompts_dir: Path | None
    knowledge_dir: Path
    chroma_path: Path
    # Cloud AI and routing
    ai_mode: str
    cloud_enabled: bool
    gemini_model: str
    cloud_daily_limit: int
    auto_cloud_min_chars: int
    # Investigation, reporting, dashboard
    correlation_window_minutes: int
    reports_dir: Path
    api_url: str
    gemini_api_key: str | None = field(default=None, repr=False)

    @property
    def cloud_configured(self) -> bool:
        return self.cloud_enabled and bool(self.gemini_api_key)


def read_env_file(env_file: Path) -> dict[str, str]:
    """Parse simple KEY=VALUE lines. Blank lines and lines starting with '#' are ignored."""
    values: dict[str, str] = {}
    if not env_file.is_file():
        return values

    for line_number, line in enumerate(env_file.read_text(encoding="utf-8-sig").splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            raise ConfigurationError(f"{env_file}:{line_number}: expected KEY=VALUE, got {line!r}")
        key, value = stripped.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _resolve_path(raw_value: str) -> Path:
    path = Path(raw_value).expanduser()
    return path if path.is_absolute() else PROJECT_ROOT / path


def _positive_int(name: str, raw_value: str) -> int:
    try:
        value = int(raw_value)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer, got {raw_value!r}") from exc
    if value <= 0:
        raise ConfigurationError(f"{name} must be greater than zero, got {value}")
    return value


def _boolean(name: str, raw_value: str) -> bool:
    lowered = raw_value.strip().lower()
    if lowered in _TRUE_VALUES:
        return True
    if lowered in _FALSE_VALUES:
        return False
    raise ConfigurationError(f"{name} must be true or false, got {raw_value!r}")


def _choice(name: str, raw_value: str, choices: set[str]) -> str:
    value = raw_value.strip().lower()
    if value not in choices:
        raise ConfigurationError(f"{name} must be one of {sorted(choices)}, got {raw_value!r}")
    return value


def load_settings(
    environ: Mapping[str, str] | None = None,
    env_file: Path | None = DEFAULT_ENV_FILE,
) -> Settings:
    """Build Settings. Real environment variables take precedence over the .env file."""
    values: dict[str, str] = read_env_file(env_file) if env_file else {}
    values.update(os.environ if environ is None else environ)

    def get(key: str, default: str) -> str:
        return values.get(key, default)

    log_level = get("SOC_LOG_LEVEL", "INFO").upper()
    if log_level not in VALID_LOG_LEVELS:
        raise ConfigurationError(
            f"SOC_LOG_LEVEL must be one of {sorted(VALID_LOG_LEVELS)}, got {log_level!r}"
        )

    log_file_value = get("SOC_LOG_FILE", "logs/soc_copilot.log")
    prompts_value = get("SOC_PROMPTS_DIR", "")

    return Settings(
        db_path=_resolve_path(get("SOC_DB_PATH", "data/soc_copilot.db")),
        log_level=log_level,
        log_file=_resolve_path(log_file_value) if log_file_value else None,
        batch_size=_positive_int("SOC_BATCH_SIZE", get("SOC_BATCH_SIZE", "500")),
        max_line_length=_positive_int(
            "SOC_MAX_LINE_LENGTH", get("SOC_MAX_LINE_LENGTH", "65536")
        ),
        threat_intel_file=_resolve_path(
            get("SOC_THREAT_INTEL_FILE", "data/threat_intel/malicious_ips.csv")
        ),
        brute_force_threshold=_positive_int(
            "SOC_BRUTE_FORCE_THRESHOLD", get("SOC_BRUTE_FORCE_THRESHOLD", "5")
        ),
        brute_force_window_seconds=_positive_int(
            "SOC_BRUTE_FORCE_WINDOW_SECONDS", get("SOC_BRUTE_FORCE_WINDOW_SECONDS", "300")
        ),
        ollama_url=get("SOC_OLLAMA_URL", "http://localhost:11434").rstrip("/"),
        ollama_model=get("SOC_OLLAMA_MODEL", "qwen2.5:1.5b"),
        embedding_model=get("SOC_EMBEDDING_MODEL", "nomic-embed-text"),
        ai_timeout_seconds=_positive_int(
            "SOC_AI_TIMEOUT_SECONDS", get("SOC_AI_TIMEOUT_SECONDS", "180")
        ),
        prompts_dir=_resolve_path(prompts_value) if prompts_value else None,
        knowledge_dir=_resolve_path(get("SOC_KNOWLEDGE_DIR", "knowledge_base")),
        chroma_path=_resolve_path(get("SOC_CHROMA_PATH", "data/chroma")),
        ai_mode=_choice("SOC_AI_MODE", get("SOC_AI_MODE", "local"), VALID_AI_MODES),
        cloud_enabled=_boolean("SOC_CLOUD_ENABLED", get("SOC_CLOUD_ENABLED", "false")),
        gemini_model=get("SOC_GEMINI_MODEL", "gemini-2.5-flash"),
        cloud_daily_limit=_positive_int(
            "SOC_CLOUD_DAILY_LIMIT", get("SOC_CLOUD_DAILY_LIMIT", "50")
        ),
        auto_cloud_min_chars=_positive_int(
            "SOC_AUTO_CLOUD_MIN_CHARS", get("SOC_AUTO_CLOUD_MIN_CHARS", "6000")
        ),
        correlation_window_minutes=_positive_int(
            "SOC_CORRELATION_WINDOW_MINUTES", get("SOC_CORRELATION_WINDOW_MINUTES", "120")
        ),
        reports_dir=_resolve_path(get("SOC_REPORTS_DIR", "reports")),
        api_url=get("SOC_API_URL", "http://127.0.0.1:8000").rstrip("/"),
        gemini_api_key=values.get("GEMINI_API_KEY") or None,
    )
