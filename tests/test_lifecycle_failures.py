"""Failure-path tests for profiling resource ownership."""

import sqlite3
import subprocess
from contextlib import closing
from unittest.mock import MagicMock, patch

import pytest

from bashthing.api.v0.errors import BackendStartupError, BackendUnavailableError
from bashthing.api.v0.models import BackendName, ProbeEvent, ProfileConfig, SyscallEvent
from bashthing.impl.profiler import close_fd, collect_profile, ensure_process_started, profile, stop_process


def script_at(tmp_path):
    script = tmp_path / "target.sh"
    script.write_text("#!/bin/bash\ntrue\n")
    return script


def process_mock():
    process = MagicMock(spec=subprocess.Popen)
    process.poll.return_value = None
    process.wait.return_value = 0
    return process


def test_trace_parse_failure_preserves_existing_output(tmp_path):
    output = tmp_path / "trace.db"
    output.write_bytes(b"original")
    with patch("bashthing.impl.profiler.debug_trap.parse_trace_line", side_effect=RuntimeError("parse failed")):
        with pytest.raises(RuntimeError, match="parse failed"):
            profile(ProfileConfig(str(script_at(tmp_path)), output_db=output, overwrite=True, quiet=True))
    assert output.read_bytes() == b"original"
    assert not list(tmp_path.glob(".trace.db.*.tmp"))


def test_selected_backend_attach_failure_is_fatal_and_atomic(tmp_path):
    output = tmp_path / "trace.db"
    with (
        patch("bashthing.impl.profiler.backend_state", return_value=(True, False)),
        patch("bashthing.impl.profiler.syscalls.attach", return_value=None),
        pytest.raises(BackendStartupError, match="syscalls"),
    ):
        profile(
            ProfileConfig(
                str(script_at(tmp_path)),
                output_db=output,
                enabled_backends=frozenset({BackendName.SYSCALLS}),
                quiet=True,
            )
        )
    assert not output.exists()


def test_collects_selected_backend_events(tmp_path):
    syscall_output = tmp_path / "syscalls.out"
    syscall_output.write_text("syscall\n")
    process = process_mock()
    config = ProfileConfig(
        str(script_at(tmp_path)),
        output_db=tmp_path / "published.db",
        enabled_backends=frozenset({BackendName.SYSCALLS}),
        quiet=True,
    )
    staging = tmp_path / "staging.db"
    with (
        patch("bashthing.impl.profiler.temporary_path", return_value=syscall_output),
        patch("bashthing.impl.profiler.syscalls.attach", return_value=process),
        patch(
            "bashthing.impl.profiler.syscalls.parse_strace_line",
            return_value=SyscallEvent(1, 2, "read", "args", 3, "0"),
        ),
        patch("bashthing.impl.profiler.time.sleep"),
    ):
        assert collect_profile(config, script_at(tmp_path), staging) == 0
    with closing(sqlite3.connect(staging)) as connection:
        assert connection.execute("SELECT COUNT(*) FROM syscall_events").fetchone()[0] == 1


def test_collects_exec_events_and_closes_output_handle(tmp_path):
    exec_output = tmp_path / "exec.out"
    exec_output.write_text("header\nevent\n")
    process = process_mock()
    handle = MagicMock()
    config = ProfileConfig(
        str(script_at(tmp_path)),
        output_db=tmp_path / "out.db",
        enabled_backends=frozenset({BackendName.EXECS}),
        quiet=True,
    )
    staging = tmp_path / "staging.db"
    with (
        patch("bashthing.impl.profiler.temporary_path", return_value=exec_output),
        patch("bashthing.impl.profiler.execsnoop.start", return_value=(process, handle)),
        patch("bashthing.impl.profiler.execsnoop.parse_execsnoop_line", side_effect=[None, (2, 1, "echo", "hello")]),
        patch("bashthing.impl.profiler.time.sleep"),
    ):
        assert collect_profile(config, script_at(tmp_path), staging) == 0
    handle.close.assert_called_once()
    with closing(sqlite3.connect(staging)) as connection:
        assert connection.execute("SELECT command, args FROM exec_events").fetchone() == ("echo", "hello")


def test_probe_attach_none_is_fatal(tmp_path):
    backend = MagicMock(BACKEND_NAME="probe")
    backend.attach.return_value = None
    config = ProfileConfig(
        str(script_at(tmp_path)),
        output_db=tmp_path / "out.db",
        enabled_backends=frozenset({BackendName.PROBES}),
        quiet=True,
    )
    with patch("bashthing.impl.profiler.select_probe_backend", return_value=backend):
        with pytest.raises(BackendStartupError, match="failed to attach"):
            collect_profile(config, script_at(tmp_path), tmp_path / "staging.db")


def test_probe_backend_disappearing_before_attach_is_fatal(tmp_path):
    config = ProfileConfig(
        str(script_at(tmp_path)),
        output_db=tmp_path / "out.db",
        enabled_backends=frozenset({BackendName.PROBES}),
        quiet=True,
    )
    with patch("bashthing.impl.profiler.select_probe_backend", return_value=None):
        with pytest.raises(BackendUnavailableError, match="became unavailable"):
            collect_profile(config, script_at(tmp_path), tmp_path / "staging.db")


def test_probe_events_are_collected_and_cleaned(tmp_path):
    backend = MagicMock(BACKEND_NAME="bpftrace")
    session = MagicMock()
    session.collect_events.return_value = [ProbeEvent(1, 2, "cpu", "exit", 3, "bash", "bpftrace")]
    backend.attach.return_value = session
    config = ProfileConfig(
        str(script_at(tmp_path)),
        output_db=tmp_path / "out.db",
        enabled_backends=frozenset({BackendName.PROBES}),
        quiet=True,
    )
    staging = tmp_path / "staging.db"
    with patch("bashthing.impl.profiler.select_probe_backend", return_value=backend):
        assert collect_profile(config, script_at(tmp_path), staging) == 0
    session.wait_ready.assert_called_once()
    session.terminate.assert_called_once()
    session.cleanup.assert_called_once()
    with closing(sqlite3.connect(staging)) as connection:
        assert connection.execute("SELECT backend FROM probe_events").fetchone()[0] == "bpftrace"


def test_failure_cleanup_suppresses_secondary_backend_errors(tmp_path):
    exec_output = tmp_path / "exec.out"
    exec_output.write_text("")
    exec_process = process_mock()
    handle = MagicMock()
    handle.close.side_effect = OSError("close failed")
    backend = MagicMock(BACKEND_NAME="bpftrace")
    session = MagicMock()
    session.terminate.side_effect = RuntimeError("terminate failed")
    session.cleanup.side_effect = RuntimeError("cleanup failed")
    backend.attach.return_value = session
    config = ProfileConfig(
        str(script_at(tmp_path)),
        output_db=tmp_path / "out.db",
        enabled_backends=frozenset({BackendName.EXECS, BackendName.PROBES}),
        quiet=True,
    )
    with (
        patch("bashthing.impl.profiler.temporary_path", return_value=exec_output),
        patch("bashthing.impl.profiler.execsnoop.start", return_value=(exec_process, handle)),
        patch("bashthing.impl.profiler.select_probe_backend", return_value=backend),
        patch("bashthing.impl.profiler.debug_trap.parse_trace_line", side_effect=ValueError("primary failure")),
        patch("bashthing.impl.profiler.time.sleep"),
        pytest.raises(ValueError, match="primary failure"),
    ):
        collect_profile(config, script_at(tmp_path), tmp_path / "staging.db")
    handle.close.assert_called_once()
    session.terminate.assert_called_once()
    session.cleanup.assert_called_once()


def test_file_descriptor_and_process_cleanup_paths():
    close_fd(None)
    with patch("bashthing.impl.profiler.os.close", side_effect=OSError):
        close_fd(10)
    stop_process(None)
    finished = process_mock()
    finished.poll.return_value = 0
    stop_process(finished)
    finished.terminate.assert_not_called()
    stuck = process_mock()
    stuck.wait.side_effect = [subprocess.TimeoutExpired("trace", 5), None]
    stop_process(stuck)
    stuck.terminate.assert_called_once()
    stuck.kill.assert_called_once()


def test_process_start_validation():
    with pytest.raises(BackendStartupError):
        ensure_process_started(None, BackendName.EXECS)
    process = process_mock()
    process.poll.return_value = 1
    with patch("bashthing.impl.profiler.time.sleep"):
        with pytest.raises(BackendStartupError, match="exited"):
            ensure_process_started(process, BackendName.EXECS)
    process.poll.return_value = None
    with patch("bashthing.impl.profiler.time.sleep"):
        ensure_process_started(process, BackendName.EXECS)
