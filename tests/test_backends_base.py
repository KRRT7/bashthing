"""Tests for ProcessTraceSession in bashthing.impl.backends.base."""

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from bashthing.impl.backends.base import ProcessTraceSession, launch_tracer_script


class TestLaunchTracerScript:
    def test_returns_owned_process_and_script_file(self, tmp_path):
        output = tmp_path / "trace.out"
        launched = launch_tracer_script("ignored", ["/usr/bin/true"], ".probe", output)
        assert launched is not None
        proc, script_file = launched
        proc.wait(timeout=5)
        assert script_file.exists()
        script_file.unlink()

    def test_cleans_temporary_script_when_launch_fails(self, tmp_path):
        output = tmp_path / "trace.out"
        assert launch_tracer_script("ignored", ["/missing/tracer"], ".probe", output) is None

    def test_handles_temporary_file_creation_failure(self, tmp_path):
        with patch("bashthing.impl.backends.base.tempfile.NamedTemporaryFile", side_effect=OSError("full")):
            assert launch_tracer_script("ignored", ["tracer"], ".probe", tmp_path / "out") is None

    def test_handles_output_file_creation_failure(self, tmp_path):
        with patch("bashthing.impl.backends.base.open", side_effect=OSError("denied")):
            assert launch_tracer_script("ignored", ["tracer"], ".probe", tmp_path / "out") is None


class TestTerminate:
    def test_terminates_all_processes(self):
        procs = [MagicMock(spec=subprocess.Popen) for _ in range(3)]
        session = ProcessTraceSession(processes=procs)
        session.terminate()
        for proc in procs:
            proc.terminate.assert_called_once()
            proc.wait.assert_called_once_with(timeout=5)

    def test_idempotent_second_call_does_nothing(self):
        proc = MagicMock(spec=subprocess.Popen)
        session = ProcessTraceSession(processes=[proc])
        session.terminate()
        session.terminate()
        proc.terminate.assert_called_once()

    def test_oserror_on_terminate_is_handled(self):
        proc = MagicMock(spec=subprocess.Popen)
        proc.terminate.side_effect = OSError("already dead")
        session = ProcessTraceSession(processes=[proc])
        session.terminate()
        proc.terminate.assert_called_once()
        proc.wait.assert_called_once_with(timeout=5)

    def test_timeout_triggers_kill(self):
        proc = MagicMock(spec=subprocess.Popen)
        proc.wait.side_effect = [subprocess.TimeoutExpired(cmd="dtrace", timeout=5), None]
        session = ProcessTraceSession(processes=[proc])
        session.terminate()
        proc.terminate.assert_called_once()
        proc.kill.assert_called_once()
        assert proc.wait.call_count == 2

    def test_sets_closed_flag(self):
        session = ProcessTraceSession(processes=[])
        assert session.closed is False
        session.terminate()
        assert session.closed is True


class TestReadiness:
    def test_ready_after_startup_window(self, tmp_path):
        process = MagicMock()
        process.poll.return_value = None
        output = tmp_path / "probe.out"
        output.write_text("")
        session = ProcessTraceSession(processes=[process], output_files=[output])
        with patch("bashthing.impl.backends.base.time.monotonic", side_effect=[0.0, 0.0, 0.01, 0.06]):
            with patch("bashthing.impl.backends.base.time.sleep"):
                session.wait_ready(timeout=1)

    def test_process_exit_during_startup(self):
        process = MagicMock()
        process.poll.return_value = 1
        session = ProcessTraceSession(processes=[process], backend="dtrace")
        with pytest.raises(RuntimeError, match="dtrace tracer exited"):
            session.wait_ready()

    def test_startup_timeout(self):
        process = MagicMock()
        process.poll.return_value = None
        session = ProcessTraceSession(processes=[process], output_files=[Path("missing")])
        with patch("bashthing.impl.backends.base.time.monotonic", side_effect=[0.0, 0.0, 0.0, 0.0, 1.0]):
            with patch("bashthing.impl.backends.base.time.sleep"):
                with pytest.raises(TimeoutError):
                    session.wait_ready(timeout=1)

    def test_multiple_processes_one_timesout(self):
        healthy_proc = MagicMock(spec=subprocess.Popen)
        stuck_proc = MagicMock(spec=subprocess.Popen)
        stuck_proc.wait.side_effect = [subprocess.TimeoutExpired(cmd="x", timeout=5), None]
        session = ProcessTraceSession(processes=[healthy_proc, stuck_proc])
        session.terminate()
        healthy_proc.terminate.assert_called_once()
        healthy_proc.kill.assert_not_called()
        stuck_proc.kill.assert_called_once()


class TestCollectEvents:
    def test_parses_exec_line(self, tmp_path):
        output_file = tmp_path / "exec.out"
        output_file.write_text("exec|1234|5678|100|bash\n")
        session = ProcessTraceSession(output_files=[output_file])
        events = session.collect_events()
        assert len(events) == 1
        assert events[0] == (0, 1234, "exec", "syscall::execve", 100, "ppid=5678 cmd=bash", "probes")

    def test_parses_io_line(self, tmp_path):
        output_file = tmp_path / "io.out"
        output_file.write_text("io|100|50|read|path=/tmp/foo\n")
        session = ProcessTraceSession(output_files=[output_file])
        events = session.collect_events()
        assert len(events) == 1
        assert events[0] == (0, 100, "io", "syscall::read", 50, "path=/tmp/foo", "probes")

    def test_parses_cpu_line(self, tmp_path):
        output_file = tmp_path / "cpu.out"
        output_file.write_text("cpu|999|2000|python3\n")
        session = ProcessTraceSession(output_files=[output_file])
        events = session.collect_events()
        assert len(events) == 1
        assert events[0] == (0, 999, "cpu", "proc:::exit", 2000, "python3", "probes")

    def test_parses_bash_cmd_line(self, tmp_path):
        output_file = tmp_path / "cmd.out"
        output_file.write_text("bash_cmd|42|500\n")
        session = ProcessTraceSession(output_files=[output_file])
        events = session.collect_events()
        assert len(events) == 1
        assert events[0] == (0, 42, "bash_cmd", "pid:::execute_command_internal", 500, "", "probes")

    def test_multiple_files_combined(self, tmp_path):
        f1 = tmp_path / "f1.out"
        f2 = tmp_path / "f2.out"
        f1.write_text("exec|1|2|10|ls\n")
        f2.write_text("cpu|3|20|cat\n")
        session = ProcessTraceSession(output_files=[f1, f2])
        events = session.collect_events()
        assert len(events) == 2

    def test_missing_file_skipped(self, tmp_path):
        existing = tmp_path / "exists.out"
        existing.write_text("exec|1|2|10|ls\n")
        missing = tmp_path / "missing.out"
        session = ProcessTraceSession(output_files=[existing, missing])
        events = session.collect_events()
        assert len(events) == 1

    def test_unparseable_lines_skipped(self, tmp_path):
        output_file = tmp_path / "mixed.out"
        output_file.write_text("garbage line\nexec|1|2|10|ls\n\n   \n")
        session = ProcessTraceSession(output_files=[output_file])
        events = session.collect_events()
        assert len(events) == 1
        assert events[0][2] == "exec"

    def test_empty_file_returns_no_events(self, tmp_path):
        output_file = tmp_path / "empty.out"
        output_file.write_text("")
        session = ProcessTraceSession(output_files=[output_file])
        events = session.collect_events()
        assert events == []

    def test_no_output_files(self):
        session = ProcessTraceSession(output_files=[])
        events = session.collect_events()
        assert events == []


class TestCleanup:
    def test_unlinks_existing_files(self, tmp_path):
        f1 = tmp_path / "a.out"
        f2 = tmp_path / "b.out"
        f1.write_text("data")
        f2.write_text("data")
        session = ProcessTraceSession(output_files=[f1, f2])
        session.cleanup()
        assert not f1.exists()
        assert not f2.exists()

    def test_missing_files_no_error(self, tmp_path):
        missing = tmp_path / "gone.out"
        session = ProcessTraceSession(output_files=[missing])
        session.cleanup()

    def test_mixed_existing_and_missing(self, tmp_path):
        exists = tmp_path / "exists.out"
        exists.write_text("data")
        missing = tmp_path / "missing.out"
        session = ProcessTraceSession(output_files=[exists, missing])
        session.cleanup()
        assert not exists.exists()

    def test_empty_output_files_list(self):
        session = ProcessTraceSession(output_files=[])
        session.cleanup()

    def test_unlinks_script_files(self, tmp_path):
        script = tmp_path / "probe.bt"
        script.write_text("probe")
        session = ProcessTraceSession(script_files=[script])
        session.cleanup()
        assert not script.exists()

    def test_ignores_missing_script_files(self, tmp_path):
        session = ProcessTraceSession(script_files=[tmp_path / "missing.bt"])
        session.cleanup()
