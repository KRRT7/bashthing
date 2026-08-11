"""Shared types for bashthing."""

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import NamedTuple, Protocol


class BackendName(StrEnum):
    """Optional collection and analysis capabilities selectable by users."""

    SHELLCHECK = "shellcheck"
    SYSCALLS = "syscalls"
    EXECS = "execs"
    PROBES = "probes"


class TraceEvent(NamedTuple):
    timestamp_us: int
    event_type: str
    source_file: str
    line_number: int
    function_name: str
    command: str
    call_stack: tuple[str, ...]


class SyscallEvent(NamedTuple):
    timestamp_us: int
    pid: int
    syscall: str
    args: str
    duration_us: int
    result: str


class ExecEvent(NamedTuple):
    timestamp_us: int
    pid: int
    ppid: int
    command: str
    args: str


class ProbeEvent(NamedTuple):
    timestamp_us: int
    pid: int
    event_type: str
    probe: str
    duration_us: int
    detail: str
    backend: str


class ShellcheckFinding(NamedTuple):
    source_file: str
    line_number: int
    column_number: int
    level: str
    code: str
    message: str


class TraceSession(Protocol):
    def wait_ready(self, timeout: float = 5.0) -> None: ...
    def terminate(self) -> None: ...
    def collect_events(self) -> list[ProbeEvent]: ...
    def cleanup(self) -> None: ...


class ProbeBackend(Protocol):
    BACKEND_NAME: str

    def is_available(self) -> bool: ...
    def needs_root(self) -> bool: ...
    def attach(self, pid: int, bash_binary: str, output_dir: Path) -> TraceSession | None: ...


class Writable(Protocol):
    def close(self) -> None: ...


@dataclass
class ProfileConfig:
    script: str
    args: list[str] = field(default_factory=list)
    output_db: Path = field(default_factory=lambda: Path("trace.db"))
    enabled_backends: frozenset[BackendName] = field(default_factory=frozenset)
    overwrite: bool = False
    quiet: bool = False
    input_data: bytes | None = None


@dataclass(frozen=True)
class ProfileResult:
    """The durable output and target process status from one profile."""

    database: Path
    exit_code: int
