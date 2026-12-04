"""Application-specific exception hierarchy."""


class SocCopilotError(Exception):
    """Base class for all expected application errors."""


class ConfigurationError(SocCopilotError):
    """Raised when configuration values are missing or invalid."""


class IngestionError(SocCopilotError):
    """Raised when a log file cannot be read or ingested."""


class UnsupportedFormatError(IngestionError):
    """Raised when a log file format cannot be detected or is not supported."""


class DatabaseError(SocCopilotError):
    """Raised when a database operation fails."""


class NotFoundError(SocCopilotError):
    """Raised when a requested alert, incident or event does not exist."""


class DetectionError(SocCopilotError):
    """Raised when detection rules or threat intelligence cannot be loaded."""


class AIError(SocCopilotError):
    """Base class for AI provider and analysis errors."""


class AIUnavailableError(AIError):
    """The AI provider cannot be reached or is disabled."""


class AIModelNotFoundError(AIError):
    """The configured model is not installed / not available at the provider."""


class AIRateLimitError(AIError):
    """The provider rejected the request because of quota or usage limits."""


class AIResponseError(AIError):
    """The provider answered, but the answer was unusable (invalid JSON, wrong schema)."""


class KnowledgeBaseError(SocCopilotError):
    """Raised when the vector store or embedding model cannot be used."""


class ReportError(SocCopilotError):
    """Raised when a report cannot be generated or written."""
