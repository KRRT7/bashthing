"""Base classes for tracing backends."""

from __future__ import annotations

import re
import subprocess
import tempfile
import time
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bashthing.api.v0.models import ProbeEvent

EXEC_RE = re.compile(r"^exec\|(\d+)\|(\d+)\|(\d+)\|(.+)$")
IO_RE = re.compile(r"^io\|(\d+)\|(\d+)\|(\w+)\|(.+)$")
CPU_RE = re.compile(r"^cpu\|(\d+)\|(\d+)\|(.+)$")
BASH_CMD_RE = re.compile(r"^bash_cmd\|(\d+)\|(\d+)$")


def parse_probe_line(line: str) -> ProbeEvent | None:
    """Parse a DTrace/bpftrace output line into (timestamp_us, pid, event_type, probe, duration_us, detail)."""
    line = line.strip()
    if not line:
        return None

    m = EXEC_RE.match(line)
    if m:
        pid, ppid, duration_us, execname = int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)
        return ProbeEvent(0, pid, "exec", "syscall::execve", duration_us, f"ppid={ppid} cmd={execname}", "probes")

    m = IO_RE.match(line)
    if m:
        pid, duration_us, op, detail = int(m.group(1)), int(m.group(2)), m.group(3), m.group(4)
        return ProbeEvent(0, pid, "io", f"syscall::{op}", duration_us, detail, "probes")

    m = CPU_RE.match(line)
    if m:
        pid, duration_us, execname = int(m.group(1)), int(m.group(2)), m.group(3)
        return ProbeEvent(0, pid, "cpu", "proc:::exit", duration_us, execname, "probes")

    m = BASH_CMD_RE.match(line)
    if m:
        pid, duration_us = int(m.group(1)), int(m.group(2))
        return ProbeEvent(0, pid, "bash_cmd", "pid:::execute_command_internal", duration_us, "", "probes")

    return None


def launch_tracer_script(
    script: str, cmd: list[str], suffix: str, output_file: Path
) -> tuple[subprocess.Popen[Any], Path] | None:
    """Write a probe script to a temp file and launch the tracer.

    The script file is NOT deleted immediately — callers should track it
    via ``ProcessTraceSession.script_files`` and clean up after the process exits.
    """
    script_file = None
    out_fd = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=suffix, delete=False) as script_file:
            script_file.write(script)
        with output_file.open("w") as out_fd:
            proc = subprocess.Popen(
                [*cmd, script_file.name],
                stdout=out_fd,
                stderr=subprocess.DEVNULL,
            )
        return proc, Path(script_file.name)
    except OSError:
        if out_fd is not None:
            out_fd.close()
        if script_file is not None:
            Path(script_file.name).unlink(missing_ok=True)
        return None


@dataclass
class ProcessTraceSession:
    """Manages running tracer probe processes (shared by DTrace and bpftrace)."""

    processes: list[subprocess.Popen[Any]] = field(default_factory=list)
    output_files: list[Path] = field(default_factory=list)
    script_files: list[Path] = field(default_factory=list)
    backend: str = "probes"
    closed: bool = False

    def wait_ready(self, timeout: float = 5.0) -> None:
        """Wait until every tracer has survived its startup window."""
        deadline = time.monotonic() + timeout
        ready_after = min(deadline, time.monotonic() + 0.05)
        while time.monotonic() < deadline:
            failed = [process for process in self.processes if process.poll() is not None]
            if failed:
                raise RuntimeError(f"{self.backend} tracer exited during startup")
            if time.monotonic() >= ready_after and all(path.exists() for path in self.output_files):
                return
            time.sleep(0.01)
        raise TimeoutError(f"{self.backend} tracer did not become ready within {timeout:g}s")

    def terminate(self) -> None:
        if self.closed:
            return
        for proc in self.processes:
            with suppress(OSError):
                proc.terminate()
        for proc in self.processes:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        self.closed = True

    def collect_events(self) -> list[ProbeEvent]:
        events: list[ProbeEvent] = []
        for output_file in self.output_files:
            if not output_file.exists():
                continue
            with open(output_file) as f:
                for line in f:
                    parsed = parse_probe_line(line)
                    if parsed:
                        events.append(parsed._replace(backend=self.backend))
        return events

    def cleanup(self) -> None:
        for f in self.output_files:
            if f.exists():
                f.unlink()
        for f in self.script_files:
            if f.exists():
                f.unlink()

    def __enter__(self) -> ProcessTraceSession:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.terminate()
        self.cleanup()
