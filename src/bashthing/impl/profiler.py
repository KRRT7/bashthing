"""Profile orchestration and trace analysis."""

from __future__ import annotations

import json
import os
import platform
import shutil
import sqlite3
import subprocess
import tempfile
import time
from collections import defaultdict
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from bashthing.api.v0.errors import (
    BackendPermissionError,
    BackendStartupError,
    BackendUnavailableError,
    OutputExistsError,
    TraceFormatError,
)
from bashthing.api.v0.models import (
    BackendName,
    ExecEvent,
    ProbeBackend,
    ProfileConfig,
    ProfileResult,
    TraceEvent,
    TraceSession,
    Writable,
)
from bashthing.impl import db
from bashthing.impl.backends import bpftrace, debug_trap, dtrace, execsnoop, shellcheck, syscalls
from bashthing.impl.util import which


@dataclass
class ProfileResources:
    """Own optional backend processes, files, handles, and sessions for one profile."""

    syscall_process: subprocess.Popen[bytes] | None = None
    exec_process: subprocess.Popen[bytes] | None = None
    syscall_file: Path | None = None
    exec_file: Path | None = None
    exec_handle: Writable | None = None
    probe_session: TraceSession | None = None
    probe_dir: Path | None = None

    def attach(self, config: ProfileConfig, target_pid: int) -> None:
        if BackendName.SYSCALLS in config.enabled_backends:
            self.syscall_file = temporary_path(".strace")
            self.syscall_process = syscalls.attach(target_pid, self.syscall_file)
            ensure_process_started(self.syscall_process, BackendName.SYSCALLS)
        if BackendName.EXECS in config.enabled_backends:
            self.exec_file = temporary_path(".execsnoop")
            self.exec_process, self.exec_handle = execsnoop.start(target_pid, self.exec_file)
            ensure_process_started(self.exec_process, BackendName.EXECS)
        if BackendName.PROBES in config.enabled_backends:
            backend = select_probe_backend()
            if backend is None:
                raise BackendUnavailableError("requested probes backend became unavailable")
            self.probe_dir = Path(tempfile.mkdtemp(prefix="bashthing-probe-"))
            self.probe_session = backend.attach(target_pid, which("bash") or "/bin/bash", self.probe_dir)
            if self.probe_session is None:
                raise BackendStartupError(f"{backend.BACKEND_NAME} failed to attach")
            self.probe_session.wait_ready()

    def collect(self, connection: sqlite3.Connection) -> None:
        stop_process(self.syscall_process)
        self.syscall_process = None
        if self.syscall_file is not None:
            with self.syscall_file.open() as stream:
                db.insert_syscall_events(
                    connection,
                    (event for line in stream if (event := syscalls.parse_strace_line(line)) is not None),
                )
        stop_process(self.exec_process)
        self.exec_process = None
        if self.exec_handle is not None:
            self.exec_handle.close()
            self.exec_handle = None
        if self.exec_file is not None:
            with self.exec_file.open() as stream:
                events = []
                for line in stream:
                    parsed = execsnoop.parse_execsnoop_line(line)
                    if parsed is not None:
                        pid, ppid, command, arguments = parsed
                        events.append(ExecEvent(0, pid, ppid, command, arguments))
                db.insert_exec_events(connection, events)
        if self.probe_session is not None:
            self.probe_session.terminate()
            db.insert_probe_events(connection, self.probe_session.collect_events())
            self.probe_session.cleanup()
            self.probe_session = None

    def cleanup(self) -> None:
        stop_process(self.syscall_process)
        stop_process(self.exec_process)
        if self.exec_handle is not None:
            with suppress(OSError):
                self.exec_handle.close()
        if self.probe_session is not None:
            with suppress(Exception):
                self.probe_session.terminate()
            with suppress(Exception):
                self.probe_session.cleanup()
        for path in (self.syscall_file, self.exec_file):
            if path is not None:
                path.unlink(missing_ok=True)
        if self.probe_dir is not None:
            shutil.rmtree(self.probe_dir, ignore_errors=True)


def select_probe_backend() -> ProbeBackend | None:
    """Return the native dynamic-probe backend for this platform."""
    system = platform.system()
    if system == "Darwin" and dtrace.is_available():
        return dtrace
    if system == "Linux" and bpftrace.is_available():
        return bpftrace
    return None


def available_backends() -> frozenset[BackendName]:
    """Return optional backends that are usable on this machine."""
    return frozenset(name for name, reason in backend_inventory().items() if reason is None)


def backend_inventory() -> dict[BackendName, str | None]:
    """Return every optional backend with ``None`` or its unusable reason."""
    inventory: dict[BackendName, str | None] = {}
    for name in BackendName:
        installed, permission_blocked = backend_state(name)
        if not installed:
            inventory[name] = "not installed or unsupported on this platform"
        elif permission_blocked:
            inventory[name] = "requires elevated tracing permission"
        else:
            inventory[name] = None
    return inventory


def backend_state(name: BackendName) -> tuple[bool, bool]:
    """Return whether a backend is installed and whether it is permission-blocked."""
    if name is BackendName.SHELLCHECK:
        return shellcheck.is_available(), False
    if name is BackendName.SYSCALLS:
        installed = syscalls.is_available()
        return installed, installed and syscalls.needs_root()
    if name is BackendName.EXECS:
        installed = execsnoop.is_available()
        return installed, installed and execsnoop.needs_root()
    backend = select_probe_backend()
    return backend is not None, backend is not None and backend.needs_root()


def require_backend(name: BackendName) -> None:
    """Fail clearly when an explicitly selected backend is unavailable."""
    installed, permission_blocked = backend_state(name)
    if not installed:
        raise BackendUnavailableError(f"requested backend is unavailable: {name}")
    if permission_blocked:
        raise BackendPermissionError(f"requested backend requires elevated tracing permission: {name}")


def profile(config: ProfileConfig) -> ProfileResult:
    """Profile a script once and atomically publish the completed database."""
    script_path = Path(config.script).resolve()
    if not script_path.is_file():
        raise FileNotFoundError(f"script not found: {config.script}")
    output = config.output_db.resolve()
    if output.exists() and not config.overwrite:
        raise OutputExistsError(f"output already exists: {output}; pass --force to replace it")
    output.parent.mkdir(parents=True, exist_ok=True)
    for backend in config.enabled_backends:
        require_backend(backend)

    staging_fd, staging_name = tempfile.mkstemp(prefix=f".{output.name}.", suffix=".tmp", dir=output.parent)
    os.close(staging_fd)
    staging = Path(staging_name)
    try:
        result = collect_profile(config, script_path, staging)
        os.replace(staging, output)
        return ProfileResult(output, result)
    finally:
        staging.unlink(missing_ok=True)


def collect_profile(config: ProfileConfig, script_path: Path, staging: Path) -> int:
    """Collect one profile into a staging database and return the target exit code."""
    trace_r = trace_w = start_r = start_w = None
    target: subprocess.Popen[bytes] | None = None
    resources = ProfileResources()
    started_wall = time.time()
    started_monotonic = time.monotonic_ns()

    try:
        with db.TraceDatabase(staging, create=True) as database:
            connection = database.connection
            db.insert_metadata(
                connection,
                {"script": str(script_path), "args_json": json.dumps(config.args), "start_time": str(started_wall)},
            )
            if BackendName.SHELLCHECK in config.enabled_backends:
                db.insert_shellcheck_findings(connection, shellcheck.run(str(script_path)))

            trace_r, trace_w = os.pipe()
            start_r, start_w = os.pipe()
            target = debug_trap.run(
                str(script_path), config.args, trace_w, start_r, quiet=config.quiet, input_data=config.input_data
            )
            close_fd(trace_w)
            trace_w = None
            close_fd(start_r)
            start_r = None

            resources.attach(config, target.pid)

            os.write(start_w, b"1")
            close_fd(start_w)
            start_w = None
            with os.fdopen(trace_r, "r") as trace_stream:
                trace_r = None
                batch: list[TraceEvent] = []
                for line in trace_stream:
                    event = debug_trap.parse_trace_line(line)
                    if event is not None:
                        batch.append(event)
                    if len(batch) == 1000:
                        db.insert_trace_events(connection, batch)
                        batch.clear()
                db.insert_trace_events(connection, batch)

            exit_code = target.wait()
            resources.collect(connection)

            elapsed_ns = time.monotonic_ns() - started_monotonic
            db.insert_metadata(
                connection,
                {
                    "end_time": str(time.time()),
                    "duration_ns": str(elapsed_ns),
                    "exit_code": str(exit_code),
                },
            )
            remove_return_echoes(connection)
            compute_stats(connection)
            return exit_code
    finally:
        close_fd(start_w)
        close_fd(start_r)
        close_fd(trace_w)
        close_fd(trace_r)
        if target is not None and target.poll() is None:
            stop_process(target)
        resources.cleanup()


def temporary_path(suffix: str) -> Path:
    descriptor, name = tempfile.mkstemp(suffix=suffix)
    os.close(descriptor)
    return Path(name)


def ensure_process_started(process: subprocess.Popen[bytes] | None, backend: BackendName) -> None:
    if process is None:
        raise BackendStartupError(f"{backend} failed to start")
    time.sleep(0.02)
    if process.poll() is not None:
        raise BackendStartupError(f"{backend} exited during startup")


def close_fd(descriptor: int | None) -> None:
    if descriptor is not None:
        with suppress(OSError):
            os.close(descriptor)


def stop_process(process: subprocess.Popen[bytes] | None) -> None:
    """Stop an optional auxiliary process without masking an earlier failure."""
    if process is None or process.poll() is not None:
        return
    with suppress(OSError):
        process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        with suppress(OSError):
            process.kill()
        process.wait()


def compute_stats(connection: sqlite3.Connection) -> None:
    """Rebuild line and function summaries from explicit command stacks."""
    connection.execute("DELETE FROM line_stats")
    connection.execute("DELETE FROM stats")
    event_rows = connection.execute(
        "SELECT timestamp_us, event_type, source_file, line_number, function_name, command, call_stack "
        "FROM trace_events ORDER BY id"
    ).fetchall()
    line_durations: dict[tuple[str, int, str], list[int]] = defaultdict(list)
    totals: dict[tuple[str, str], int] = defaultdict(int)
    self_totals: dict[tuple[str, str], int] = defaultdict(int)
    calls: dict[tuple[str, str], int] = defaultdict(int)
    invocation_durations: dict[tuple[str, str], list[int]] = defaultdict(list)
    active: dict[tuple[int, str], tuple[tuple[str, str], int]] = {}
    previous_stack: tuple[str, ...] = ()

    for index, row in enumerate(event_rows):
        timestamp, event_type, source, line, function, command, stack_json = row
        if event_type == "cmd":
            stack = tuple(json.loads(stack_json))
            if not stack:
                raise TraceFormatError(f"command event at {source}:{line} has no call stack")
            common = common_prefix_length(previous_stack, stack)
            close_frames(active, invocation_durations, previous_stack, common)
            for depth in range(common, len(stack)):
                key = (stack[depth], source if depth == len(stack) - 1 else "")
                active[(depth, stack[depth])] = (key, 0)
                calls[key] += 1
            next_timestamp = event_rows[index + 1][0] if index + 1 < len(event_rows) else timestamp
            duration = next_timestamp - timestamp
            if duration >= 0:
                line_durations[(source, line, command)].append(duration)
            duration = max(0, duration)
            for depth, name in enumerate(stack):
                key, invocation_total = active[(depth, name)]
                totals[key] += duration
                active[(depth, name)] = (key, invocation_total + duration)
            self_totals[active[(len(stack) - 1, stack[-1])][0]] += duration
            previous_stack = stack
        elif event_type == "ret" and function in previous_stack:
            depth = len(previous_stack) - 1 - previous_stack[::-1].index(function)
            close_frames(active, invocation_durations, previous_stack, depth)
            previous_stack = previous_stack[:depth]
        elif event_type == "exit":
            close_frames(active, invocation_durations, previous_stack, 0)
            previous_stack = ()

    for key, invocation_total in active.values():
        invocation_durations[key].append(invocation_total)

    insert_line_stats(connection, line_durations)
    connection.executemany(
        "INSERT INTO stats VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            (
                function,
                source,
                calls[key],
                totals[key],
                self_totals[key],
                min(invocation_durations[key], default=0),
                max(invocation_durations[key], default=0),
                totals[key] // calls[key],
            )
            for key in totals
            for function, source in (key,)
        ),
    )


def remove_return_echoes(connection: sqlite3.Connection) -> None:
    """Remove Bash's synthetic final DEBUG callback before each RETURN event."""
    connection.execute(
        "DELETE FROM trace_events WHERE id IN ("
        "SELECT event_id FROM ("
        "SELECT id AS event_id, event_type, command, call_stack, "
        "LAG(event_type) OVER (ORDER BY id) AS previous_type, "
        "LAG(command) OVER (ORDER BY id) AS previous_command, "
        "LAG(call_stack) OVER (ORDER BY id) AS previous_stack, "
        "LEAD(event_type) OVER (ORDER BY id) AS next_type "
        "FROM trace_events"
        ") WHERE event_type = 'cmd' AND previous_type = 'cmd' AND next_type = 'ret' "
        "AND command = previous_command AND call_stack = previous_stack"
        ")"
    )


def insert_line_stats(connection: sqlite3.Connection, durations: dict[tuple[str, int, str], list[int]]) -> None:
    connection.executemany(
        "INSERT INTO line_stats VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            (source, line, command, len(values), sum(values), sum(values) // len(values), max(values))
            for (source, line, command), values in durations.items()
        ),
    )


def close_frames(
    active: dict[tuple[int, str], tuple[tuple[str, str], int]],
    durations: dict[tuple[str, str], list[int]],
    stack: tuple[str, ...],
    keep_depth: int,
) -> None:
    for depth in range(len(stack) - 1, keep_depth - 1, -1):
        key, invocation_total = active.pop((depth, stack[depth]))
        durations[key].append(invocation_total)


def common_prefix_length(left: tuple[str, ...], right: tuple[str, ...]) -> int:
    length = 0
    for left_item, right_item in zip(left, right, strict=False):
        if left_item != right_item:
            break
        length += 1
    return length
