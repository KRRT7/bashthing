"""Version 0 public API."""

from bashthing.api.v0.errors import (
    BackendPermissionError,
    BackendStartupError,
    BackendUnavailableError,
    BashthingError,
    ConfigurationError,
    OutputExistsError,
    TraceFormatError,
)
from bashthing.api.v0.models import BackendName, RunConfig, RunResult
from bashthing.impl.runner import run

__all__ = [
    "BackendName",
    "BackendPermissionError",
    "BackendStartupError",
    "BackendUnavailableError",
    "BashthingError",
    "ConfigurationError",
    "OutputExistsError",
    "RunConfig",
    "RunResult",
    "TraceFormatError",
    "run",
]
