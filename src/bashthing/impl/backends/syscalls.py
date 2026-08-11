"""strace (Linux) / dtruss (macOS) backend for syscall-level tracing."""

import os
import platform
import re
import subprocess
from pathlib import Path
from typing import Any

from bashthing.api.v0.models import SyscallEvent
from bashthing.impl.util import which


def is_available() -> bool:
    """Check if syscall tracing is available on this platform."""
    if platform.system() == "Linux":
        return which("strace") is not None
    elif platform.system() == "Darwin":
        return which("dtruss") is not None
    return False


def needs_root() -> bool:
    return os.geteuid() != 0


def attach(pid: int, output_file: Path) -> subprocess.Popen[Any] | None:
    """Attach strace/dtruss to the given PID. Returns the Popen handle."""
    system = platform.system()

    if system == "Linux":
        strace = which("strace")
        if not strace:
            return None
        proc = subprocess.Popen(
            [strace, "-ttt", "-T", "-f", "-p", str(pid), "-o", str(output_file)],
            stderr=subprocess.DEVNULL,
        )
        return proc

    elif system == "Darwin":
        dtruss = which("dtruss")
        if not dtruss:
            return None
        with open(output_file, "w") as out_fh:
            proc = subprocess.Popen(
                [dtruss, "-p", str(pid)],
                stdout=out_fh,
                stderr=subprocess.STDOUT,
            )
        return proc

    return None


# strace -ttt -T output: "epoch.seconds syscall(args) = result <duration>"
STRACE_RE = re.compile(
    r"^((?:\d+\.\d{6})|(?:\d{2}:\d{2}:\d{2}\.\d{6}))\s+"
    r"(\w+)\(([^)]*)\)\s+=\s+(\S+)"
    r"(?:\s+<(\d+\.\d+)>)?$"
)


def parse_strace_line(line: str) -> SyscallEvent | None:
    """Parse a strace output line into (timestamp_us, pid, syscall, args, duration_us, result)."""
    # Handle pid prefix: [pid NNNN]
    pid = 0
    if line.startswith("[pid"):
        bracket_end = line.index("]")
        pid = int(line[5:bracket_end].strip())
        line = line[bracket_end + 2 :]

    m = STRACE_RE.match(line.strip())
    if not m:
        return None

    time_str, syscall, args, result = m.group(1), m.group(2), m.group(3), m.group(4)
    duration_str = m.group(5)

    if ":" in time_str:
        hours, minutes, remainder = time_str.split(":")
        seconds, microseconds = remainder.split(".")
        timestamp_us = (int(hours) * 3600 + int(minutes) * 60 + int(seconds)) * 1_000_000 + int(microseconds)
    else:
        seconds, microseconds = time_str.split(".")
        timestamp_us = int(seconds) * 1_000_000 + int(microseconds)

    duration_us = int(float(duration_str) * 1_000_000) if duration_str else 0

    return SyscallEvent(timestamp_us, pid, syscall, args, duration_us, result)
