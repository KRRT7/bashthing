"""Opt-in integration tests against real operating-system tracers."""

import os
import platform
import shutil
import sqlite3
import subprocess
from contextlib import closing

import pytest

from bashthing.impl.backends import bpftrace, dtrace, execsnoop, syscalls

pytestmark = [
    pytest.mark.integration,
    pytest.mark.privileged,
    pytest.mark.skipif(
        os.environ.get("BASHTHING_PROFILE_INTEGRATION") != "1",
        reason="set BASHTHING_PROFILE_INTEGRATION=1 to run real tracer tests",
    ),
]


def profile_with_backend(tmp_path, *backend_args: str):
    script = tmp_path / "trace-target.sh"
    script.write_text("#!/bin/bash\nsleep 1\n/bin/echo traced\n")
    script.chmod(0o755)
    database = tmp_path / "trace.db"
    executable = shutil.which("bashthing")
    assert executable is not None
    result = subprocess.run(
        [executable, "profile", str(script), *backend_args, "--no-report", "-o", str(database)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    return sqlite3.connect(database)


def require_backend(available: bool, needs_root: bool) -> None:
    if not available:
        pytest.skip("tracer is not installed on this platform")
    if needs_root:
        pytest.skip("tracer requires elevated permissions")


def test_real_syscall_backend(tmp_path):
    require_backend(syscalls.is_available(), syscalls.needs_root())
    with closing(profile_with_backend(tmp_path, "--backend", "syscalls")) as connection:
        count = connection.execute("SELECT COUNT(*) FROM syscall_events").fetchone()[0]
    assert count > 0


@pytest.mark.skipif(platform.system() != "Linux", reason="execsnoop is Linux-only")
def test_real_execsnoop_backend(tmp_path):
    require_backend(execsnoop.is_available(), execsnoop.needs_root())
    with closing(profile_with_backend(tmp_path, "--backend", "execs")) as connection:
        count = connection.execute("SELECT COUNT(*) FROM exec_events").fetchone()[0]
    assert count > 0


@pytest.mark.skipif(platform.system() != "Darwin", reason="DTrace test requires macOS")
def test_real_dtrace_backend(tmp_path):
    require_backend(dtrace.is_available(), dtrace.needs_root())
    with closing(profile_with_backend(tmp_path, "--backend", "probes")) as connection:
        count = connection.execute("SELECT COUNT(*) FROM probe_events").fetchone()[0]
    assert count > 0


@pytest.mark.skipif(platform.system() != "Linux", reason="bpftrace test requires Linux")
def test_real_bpftrace_backend(tmp_path):
    require_backend(bpftrace.is_available(), bpftrace.needs_root())
    with closing(profile_with_backend(tmp_path, "--backend", "probes")) as connection:
        count = connection.execute("SELECT COUNT(*) FROM probe_events").fetchone()[0]
    assert count > 0
