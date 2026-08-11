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
from bashthing.api.v0.models import BackendName, ProfileConfig, ProfileResult
from bashthing.impl.profiler import profile

__all__ = [
    "BackendName",
    "BackendPermissionError",
    "BackendStartupError",
    "BackendUnavailableError",
    "BashthingError",
    "ConfigurationError",
    "OutputExistsError",
    "ProfileConfig",
    "ProfileResult",
    "TraceFormatError",
    "profile",
]
