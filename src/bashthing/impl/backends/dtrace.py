"""DTrace backend — custom probe scripts for macOS syscall and bash internals tracing."""

from __future__ import annotations

import os
import platform
import subprocess
from pathlib import Path

from bashthing.api.v0.models import TraceSession
from bashthing.impl.util import which

EXEC_PROBE = """\
#!/usr/sbin/dtrace -s

#pragma D option quiet
#pragma D option switchrate=10hz

syscall::execve:entry
/pid == $target || ppid == $target/
{
    self->exec_start = timestamp;
    self->exec_pid = pid;
}

syscall::execve:return
/self->exec_start/
{
    printf("exec|%d|%d|%d|%s\\n", pid, ppid,
           (timestamp - self->exec_start) / 1000, execname);
    self->exec_start = 0;
    self->exec_pid = 0;
}
"""

IO_PROBE = """\
#!/usr/sbin/dtrace -s

#pragma D option quiet
#pragma D option switchrate=10hz

syscall::open*:entry
/pid == $target/
{
    self->io_start = timestamp;
    self->io_path = copyinstr(arg0);
}

syscall::open*:return
/self->io_start/
{
    printf("io|%d|%d|open|%s\\n", pid,
           (timestamp - self->io_start) / 1000, self->io_path);
    self->io_start = 0;
    self->io_path = 0;
}

syscall::read:entry
/pid == $target/
{
    self->read_start = timestamp;
    self->read_fd = arg0;
}

syscall::read:return
/self->read_start/
{
    printf("io|%d|%d|read|fd=%d\\n", pid,
           (timestamp - self->read_start) / 1000, self->read_fd);
    self->read_start = 0;
    self->read_fd = 0;
}

syscall::write:entry
/pid == $target/
{
    self->write_start = timestamp;
    self->write_fd = arg0;
}

syscall::write:return
/self->write_start/
{
    printf("io|%d|%d|write|fd=%d\\n", pid,
           (timestamp - self->write_start) / 1000, self->write_fd);
    self->write_start = 0;
    self->write_fd = 0;
}
"""

CPU_PROBE = """\
#!/usr/sbin/dtrace -s

#pragma D option quiet
#pragma D option switchrate=10hz

proc:::exec-success
/ppid == $target/
{
    self->cpu_start = vtimestamp;
}

proc:::exit
/self->cpu_start/
{
    printf("cpu|%d|%d|%s\\n", pid,
           (vtimestamp - self->cpu_start) / 1000, execname);
    self->cpu_start = 0;
}
"""

BACKEND_NAME = "dtrace"


def bash_cmd_probe(bash_binary: str) -> str:
    return f"""\
#!/usr/sbin/dtrace -s

#pragma D option quiet
#pragma D option switchrate=10hz

pid$target::{bash_binary}:execute_command_internal:entry
{{
    self->cmd_start = timestamp;
}}

pid$target::{bash_binary}:execute_command_internal:return
/self->cmd_start/
{{
    printf("bash_cmd|%d|%d\\n", pid, (timestamp - self->cmd_start) / 1000);
    self->cmd_start = 0;
}}
"""


def is_available() -> bool:
    if platform.system() != "Darwin":
        return False
    return which("dtrace") is not None


def needs_root() -> bool:
    if os.geteuid() == 0:
        return False
    try:
        result = subprocess.run(
            ["dtrace", "-n", "BEGIN { exit(0); }"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return result.returncode != 0
    except subprocess.TimeoutExpired, FileNotFoundError, OSError:
        return True


def attach(pid: int, bash_binary: str, output_dir: Path) -> TraceSession | None:
    """Launch DTrace with custom probe scripts attached to the target PID."""
    from bashthing.impl.backends.base import ProcessTraceSession, launch_tracer_script

    if not is_available():
        return None

    output_dir.mkdir(parents=True, exist_ok=True)
    session = ProcessTraceSession(backend=BACKEND_NAME)

    bash_name = Path(bash_binary).name if bash_binary else "bash"

    probes = [
        ("exec", EXEC_PROBE),
        ("io", IO_PROBE),
        ("cpu", CPU_PROBE),
        ("bash_cmd", bash_cmd_probe(bash_name)),
    ]

    for name, script in probes:
        output_file = output_dir / f"dtrace_{name}_{pid}.out"
        launched = launch_tracer_script(script, ["dtrace", "-p", str(pid), "-s"], ".d", output_file)
        if launched is not None:
            proc, script_file = launched
            session.processes.append(proc)
            session.output_files.append(output_file)
            session.script_files.append(script_file)

    if not session.processes:
        return None

    return session
