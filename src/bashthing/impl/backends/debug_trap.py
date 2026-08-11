"""DEBUG trap backend — the core per-command tracer."""

import functools
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from bashthing.api.v0.models import TraceEvent


@functools.cache
def find_bash5() -> str:
    """Find a bash 5.0+ binary."""
    for candidate in [
        "/opt/homebrew/bin/bash",
        "/usr/local/bin/bash",
        "/usr/bin/bash",
        "/bin/bash",
    ]:
        if not os.path.exists(candidate):
            continue
        result = subprocess.run(
            [candidate, "-c", 'echo "${BASH_VERSINFO[0]}"'],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0 and int(result.stdout.strip()) >= 5:
            return candidate
    print("bashthing: cannot find bash 5.0+", file=sys.stderr)
    sys.exit(1)


def run(
    script: str,
    args: list[str],
    trace_fd_w: int,
    start_fd_r: int,
    quiet: bool = False,
    input_data: bytes | None = None,
) -> subprocess.Popen[bytes]:
    """Launch the target script under the DEBUG trap tracer.

    Returns the subprocess.Popen handle. Trace data flows through trace_fd_w.
    When input_data is provided, it is written to a temp file and used as stdin.
    """
    tracer_path = Path(__file__).parent.parent / "tracer" / "trace.bash"
    bash = find_bash5()

    env = os.environ.copy()
    env["BASHTHING_TARGET"] = str(Path(script).resolve())
    env["BASHTHING_FD"] = str(trace_fd_w)
    env["BASHTHING_START_FD"] = str(start_fd_r)

    stdout = subprocess.DEVNULL if quiet else None
    stderr = subprocess.DEVNULL if quiet else None

    if input_data is not None:
        with tempfile.NamedTemporaryFile(delete=False) as stdin_file:
            stdin_file.write(input_data)
            stdin_name = stdin_file.name
    else:
        stdin_arg: Any = sys.stdin if sys.stdin.isatty() else subprocess.DEVNULL

    def launch(stdin: Any) -> subprocess.Popen[bytes]:
        return subprocess.Popen(
            [bash, str(tracer_path), *args],
            pass_fds=(trace_fd_w, start_fd_r),
            env=env,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
        )

    if input_data is not None:
        with Path(stdin_name).open("rb") as stream:
            proc = launch(stream)
        os.unlink(stdin_name)
    else:
        proc = launch(stdin_arg)

    return proc


def parse_trace_line(line: str) -> TraceEvent | None:
    """Parse a TSV trace line into (timestamp_us, event_type, source, line, func, cmd)."""
    parts = line.rstrip("\n").split("\t", 6)
    if len(parts) != 7:
        return None
    try:
        timestamp_us = int(float(parts[0]) * 1_000_000)
    except ValueError, IndexError:
        return None
    try:
        line_number = int(parts[3])
    except ValueError, IndexError:
        line_number = 0
    stack = tuple(parts[5].split(";")) if parts[5] else ()
    command = parts[6]
    return TraceEvent(timestamp_us, parts[1], parts[2], line_number, parts[4], command, stack)
