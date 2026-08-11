"""Domain exceptions surfaced by bashthing services and CLI handlers."""


class BashthingError(RuntimeError):
    """Base class for expected bashthing failures."""


class ConfigurationError(BashthingError):
    """Raised when a requested operation has invalid configuration."""


class OutputExistsError(BashthingError):
    """Raised when an output path exists and replacement was not authorized."""


class BackendError(BashthingError):
    """Base class for optional backend failures."""


class BackendUnavailableError(BackendError):
    """Raised when a selected backend is not installed or supported."""


class BackendPermissionError(BackendError):
    """Raised when a selected backend lacks tracing permission."""


class BackendStartupError(BackendError):
    """Raised when a selected backend cannot become ready."""


class TraceFormatError(BashthingError):
    """Raised when trace data violates the expected wire format."""
