"""execsnoop backend — traces exec() calls to show subprocess spawns."""

import os
import platform
import re
import subprocess
from pathlib import Path
from typing import Any

from bashthing.api.v0.models import Writable
from bashthing.impl.util import which


def is_available() -> bool:
    """execsnoop requires Linux with BCC/bpftrace installed."""
    if platform.system() != "Linux":
        return False
    return which("execsnoop-bpfcc") is not None or which("execsnoop") is not None


def needs_root() -> bool:
    return os.geteuid() != 0


def start(pid: int, output_file: Path) -> tuple[subprocess.Popen[Any] | None, Writable | None]:
    """Start execsnoop filtered to the target PID's process tree.

    Returns (process, output_handle) — caller must close output_handle after terminating.
    """
    binary = which("execsnoop-bpfcc") or which("execsnoop")
    if not binary:
        return None, None

    out_fh = output_file.open("w")
    proc = subprocess.Popen(
        [binary, "--ppid", str(pid)],
        stdout=out_fh,
        stderr=subprocess.DEVNULL,
    )
    return proc, out_fh


# execsnoop output: "PCOMM PID PPID RET ARGS"
EXEC_RE = re.compile(r"^\s*(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$")


def parse_execsnoop_line(line: str) -> tuple[int, int, str, str] | None:
    """Parse execsnoop output into (pid, ppid, command, args)."""
    m = EXEC_RE.match(line)
    if not m:
        return None
    comm, pid, ppid, _, args = m.groups()
    if comm == "PCOMM":  # header
        return None
    return (int(pid), int(ppid), comm, args)
