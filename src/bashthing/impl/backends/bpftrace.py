"""bpftrace backend — eBPF-based tracing for Linux (equivalent of DTrace on macOS)."""

from __future__ import annotations

import os
import platform
from pathlib import Path

from bashthing.api.v0.models import TraceSession
from bashthing.impl.util import which

BACKEND_NAME = "bpftrace"


def exec_probe(target_pid: int) -> str:
    return f"""\
tracepoint:syscalls:sys_enter_execve
/pid == {target_pid} || curtask->parent->pid == {target_pid}/
{{
    @exec_start[tid] = nsecs;
}}

tracepoint:syscalls:sys_exit_execve
/@exec_start[tid]/
{{
    printf("exec|%d|%d|%d|%s\\n", pid, curtask->parent->pid,
           (nsecs - @exec_start[tid]) / 1000, comm);
    delete(@exec_start[tid]);
}}
"""


def io_probe(target_pid: int) -> str:
    return f"""\
tracepoint:syscalls:sys_enter_openat
/pid == {target_pid}/
{{
    @io_start[tid] = nsecs;
    @io_path[tid] = str(args->filename);
}}

tracepoint:syscalls:sys_exit_openat
/@io_start[tid]/
{{
    printf("io|%d|%d|open|%s\\n", pid,
           (nsecs - @io_start[tid]) / 1000, @io_path[tid]);
    delete(@io_start[tid]);
    delete(@io_path[tid]);
}}

tracepoint:syscalls:sys_enter_read
/pid == {target_pid}/
{{
    @read_start[tid] = nsecs;
    @read_fd[tid] = args->fd;
}}

tracepoint:syscalls:sys_exit_read
/@read_start[tid]/
{{
    printf("io|%d|%d|read|fd=%d\\n", pid,
           (nsecs - @read_start[tid]) / 1000, @read_fd[tid]);
    delete(@read_start[tid]);
    delete(@read_fd[tid]);
}}

tracepoint:syscalls:sys_enter_write
/pid == {target_pid}/
{{
    @write_start[tid] = nsecs;
    @write_fd[tid] = args->fd;
}}

tracepoint:syscalls:sys_exit_write
/@write_start[tid]/
{{
    printf("io|%d|%d|write|fd=%d\\n", pid,
           (nsecs - @write_start[tid]) / 1000, @write_fd[tid]);
    delete(@write_start[tid]);
    delete(@write_fd[tid]);
}}
"""


def cpu_probe(target_pid: int) -> str:
    return f"""\
tracepoint:sched:sched_process_exit
/curtask->parent->pid == {target_pid}/
{{
    printf("cpu|%d|%d|%s\\n", pid,
           curtask->se.sum_exec_runtime / 1000, comm);
}}
"""


def bash_cmd_probe(bash_binary: str, target_pid: int) -> str:
    return f"""\
uprobe:{bash_binary}:execute_command_internal
/pid == {target_pid}/
{{
    @cmd_start[tid] = nsecs;
}}

uretprobe:{bash_binary}:execute_command_internal
/@cmd_start[tid]/
{{
    printf("bash_cmd|%d|%d\\n", pid, (nsecs - @cmd_start[tid]) / 1000);
    delete(@cmd_start[tid]);
}}
"""


def is_available() -> bool:
    if platform.system() != "Linux":
        return False
    return which("bpftrace") is not None


def needs_root() -> bool:
    return os.geteuid() != 0


def attach(pid: int, bash_binary: str, output_dir: Path) -> TraceSession | None:
    """Launch bpftrace with probe scripts attached to the target PID."""
    from bashthing.impl.backends.base import ProcessTraceSession, launch_tracer_script

    if not is_available():
        return None

    output_dir.mkdir(parents=True, exist_ok=True)
    session = ProcessTraceSession(backend=BACKEND_NAME)

    probes = [
        ("exec", exec_probe(pid)),
        ("io", io_probe(pid)),
        ("cpu", cpu_probe(pid)),
        ("bash_cmd", bash_cmd_probe(bash_binary, pid)),
    ]

    for name, script in probes:
        output_file = output_dir / f"bpftrace_{name}_{pid}.out"
        launched = launch_tracer_script(script, ["bpftrace"], ".bt", output_file)
        if launched is not None:
            proc, script_file = launched
            session.processes.append(proc)
            session.output_files.append(output_file)
            session.script_files.append(script_file)

    if not session.processes:
        return None

    return session
