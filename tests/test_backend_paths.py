"""Complete deterministic path coverage for platform backend adapters."""

import subprocess
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from bashthing.impl.backends import bpftrace, debug_trap, dtrace, execsnoop, syscalls


def test_bpftrace_probe_generation():
    assert "pid == 42" in bpftrace.exec_probe(42)
    assert "pid == 42" in bpftrace.io_probe(42)
    assert "parent->pid == 42" in bpftrace.cpu_probe(42)
    assert "uprobe:/bin/bash" in bpftrace.bash_cmd_probe("/bin/bash", 42)


@pytest.mark.parametrize(
    ("system", "binary", "expected"),
    [("Darwin", "/usr/bin/bpftrace", False), ("Linux", None, False), ("Linux", "/usr/bin/bpftrace", True)],
)
def test_bpftrace_availability(system, binary, expected):
    with (
        patch("bashthing.impl.backends.bpftrace.platform.system", return_value=system),
        patch("bashthing.impl.backends.bpftrace.which", return_value=binary),
    ):
        assert bpftrace.is_available() is expected


@pytest.mark.parametrize(("uid", "expected"), [(0, False), (501, True)])
def test_bpftrace_root_requirement(uid, expected):
    with patch("bashthing.impl.backends.bpftrace.os.geteuid", return_value=uid):
        assert bpftrace.needs_root() is expected


def test_bpftrace_attach_unavailable(tmp_path):
    with patch("bashthing.impl.backends.bpftrace.is_available", return_value=False):
        assert bpftrace.attach(1, "/bin/bash", tmp_path) is None


def test_bpftrace_attach_handles_partial_and_empty_launches(tmp_path):
    process = MagicMock(spec=subprocess.Popen)
    script_file = tmp_path / "probe.bt"
    with (
        patch("bashthing.impl.backends.bpftrace.is_available", return_value=True),
        patch(
            "bashthing.impl.backends.base.launch_tracer_script",
            side_effect=[(process, script_file), None, None, None],
        ),
    ):
        session = bpftrace.attach(7, "/bin/bash", tmp_path / "partial")
    assert session is not None
    assert session.processes == [process]
    assert session.script_files == [script_file]

    with (
        patch("bashthing.impl.backends.bpftrace.is_available", return_value=True),
        patch("bashthing.impl.backends.base.launch_tracer_script", return_value=None),
    ):
        assert bpftrace.attach(7, "/bin/bash", tmp_path / "empty") is None


def test_dtrace_probe_generation():
    assert "execute_command_internal" in dtrace.bash_cmd_probe("bash")


@pytest.mark.parametrize(
    ("system", "binary", "expected"),
    [("Linux", "/usr/sbin/dtrace", False), ("Darwin", None, False), ("Darwin", "/usr/sbin/dtrace", True)],
)
def test_dtrace_availability(system, binary, expected):
    with (
        patch("bashthing.impl.backends.dtrace.platform.system", return_value=system),
        patch("bashthing.impl.backends.dtrace.which", return_value=binary),
    ):
        assert dtrace.is_available() is expected


def test_dtrace_root_requirement_paths():
    with patch("bashthing.impl.backends.dtrace.os.geteuid", return_value=0):
        assert dtrace.needs_root() is False
    with (
        patch("bashthing.impl.backends.dtrace.os.geteuid", return_value=501),
        patch("bashthing.impl.backends.dtrace.subprocess.run", return_value=SimpleNamespace(returncode=0)),
    ):
        assert dtrace.needs_root() is False
    with (
        patch("bashthing.impl.backends.dtrace.os.geteuid", return_value=501),
        patch("bashthing.impl.backends.dtrace.subprocess.run", return_value=SimpleNamespace(returncode=1)),
    ):
        assert dtrace.needs_root() is True
    with (
        patch("bashthing.impl.backends.dtrace.os.geteuid", return_value=501),
        patch("bashthing.impl.backends.dtrace.subprocess.run", side_effect=subprocess.TimeoutExpired("dtrace", 5)),
    ):
        assert dtrace.needs_root() is True


def test_dtrace_attach_paths(tmp_path):
    with patch("bashthing.impl.backends.dtrace.is_available", return_value=False):
        assert dtrace.attach(1, "/bin/bash", tmp_path) is None

    process = MagicMock(spec=subprocess.Popen)
    script_file = tmp_path / "probe.d"
    with (
        patch("bashthing.impl.backends.dtrace.is_available", return_value=True),
        patch(
            "bashthing.impl.backends.base.launch_tracer_script",
            side_effect=[(process, script_file), None, None, None],
        ),
    ):
        session = dtrace.attach(8, "", tmp_path / "partial")
    assert session is not None
    assert session.processes == [process]

    with (
        patch("bashthing.impl.backends.dtrace.is_available", return_value=True),
        patch("bashthing.impl.backends.base.launch_tracer_script", return_value=None),
    ):
        assert dtrace.attach(8, "/bin/bash", tmp_path / "empty") is None


def test_debug_trap_find_bash_paths(capsys):
    debug_trap.find_bash5.cache_clear()
    result = SimpleNamespace(returncode=0, stdout="5\n")
    with (
        patch("bashthing.impl.backends.debug_trap.os.path.exists", return_value=True),
        patch("bashthing.impl.backends.debug_trap.subprocess.run", return_value=result),
    ):
        assert debug_trap.find_bash5() == "/opt/homebrew/bin/bash"

    debug_trap.find_bash5.cache_clear()
    old = SimpleNamespace(returncode=1, stdout="4\n")
    with (
        patch("bashthing.impl.backends.debug_trap.os.path.exists", side_effect=[True, False, False, False]),
        patch("bashthing.impl.backends.debug_trap.subprocess.run", return_value=old),
        pytest.raises(SystemExit),
    ):
        debug_trap.find_bash5()
    assert "cannot find bash" in capsys.readouterr().err
    debug_trap.find_bash5.cache_clear()


@pytest.mark.parametrize(
    ("quiet", "input_data", "tty"), [(True, b"hello", False), (False, None, True), (False, None, False)]
)
def test_debug_trap_run_paths(tmp_path, quiet, input_data, tty):
    process = MagicMock(spec=subprocess.Popen)
    with (
        patch("bashthing.impl.backends.debug_trap.find_bash5", return_value="/bin/bash"),
        patch("bashthing.impl.backends.debug_trap.subprocess.Popen", return_value=process) as popen,
        patch("bashthing.impl.backends.debug_trap.sys.stdin.isatty", return_value=tty),
    ):
        assert (
            debug_trap.run(str(tmp_path / "script.sh"), ["one"], 9, 10, quiet=quiet, input_data=input_data) is process
        )
    kwargs = popen.call_args.kwargs
    assert kwargs["env"]["BASHTHING_FD"] == "9"
    assert kwargs["env"]["BASHTHING_START_FD"] == "10"
    assert (kwargs["stdout"] is subprocess.DEVNULL) is quiet


@pytest.mark.parametrize(
    ("system", "first", "second", "expected"),
    [("Darwin", None, None, False), ("Linux", "/bin/execsnoop", None, True), ("Linux", None, None, False)],
)
def test_execsnoop_availability(system, first, second, expected):
    with (
        patch("bashthing.impl.backends.execsnoop.platform.system", return_value=system),
        patch("bashthing.impl.backends.execsnoop.which", side_effect=[first, second]),
    ):
        assert execsnoop.is_available() is expected


def test_execsnoop_start_paths(tmp_path):
    with patch("bashthing.impl.backends.execsnoop.which", return_value=None):
        assert execsnoop.start(1, tmp_path / "none") == (None, None)
    process = MagicMock(spec=subprocess.Popen)
    with (
        patch("bashthing.impl.backends.execsnoop.which", return_value="/bin/execsnoop"),
        patch("bashthing.impl.backends.execsnoop.subprocess.Popen", return_value=process),
    ):
        started, handle = execsnoop.start(2, tmp_path / "output")
    assert started is process
    assert handle is not None
    handle.close()


def test_execsnoop_parser_paths():
    assert execsnoop.parse_execsnoop_line("garbage") is None
    assert execsnoop.parse_execsnoop_line("PCOMM 1 2 0 ARGS") is None
    assert execsnoop.parse_execsnoop_line("echo 10 9 0 hello world") == (10, 9, "echo", "hello world")


@pytest.mark.parametrize(("uid", "expected"), [(0, False), (1, True)])
def test_execsnoop_root_requirement(uid, expected):
    with patch("bashthing.impl.backends.execsnoop.os.geteuid", return_value=uid):
        assert execsnoop.needs_root() is expected


def test_syscall_backend_paths(tmp_path):
    with (
        patch("bashthing.impl.backends.syscalls.platform.system", return_value="Linux"),
        patch("bashthing.impl.backends.syscalls.which", return_value="/bin/strace"),
    ):
        assert syscalls.is_available() is True
    with (
        patch("bashthing.impl.backends.syscalls.platform.system", return_value="Darwin"),
        patch("bashthing.impl.backends.syscalls.which", return_value="/usr/bin/dtruss"),
    ):
        assert syscalls.is_available() is True
    with (
        patch("bashthing.impl.backends.syscalls.platform.system", return_value="Darwin"),
        patch("bashthing.impl.backends.syscalls.which", return_value=None),
    ):
        assert syscalls.is_available() is False
    with patch("bashthing.impl.backends.syscalls.platform.system", return_value="Other"):
        assert syscalls.is_available() is False
        assert syscalls.attach(1, tmp_path / "other") is None
    with patch("bashthing.impl.backends.syscalls.os.geteuid", return_value=0):
        assert syscalls.needs_root() is False
    with patch("bashthing.impl.backends.syscalls.os.geteuid", return_value=1):
        assert syscalls.needs_root() is True

    with (
        patch("bashthing.impl.backends.syscalls.platform.system", return_value="Linux"),
        patch("bashthing.impl.backends.syscalls.which", return_value=None),
    ):
        assert syscalls.attach(1, tmp_path / "linux-none") is None
    process = MagicMock(spec=subprocess.Popen)
    with (
        patch("bashthing.impl.backends.syscalls.platform.system", return_value="Linux"),
        patch("bashthing.impl.backends.syscalls.which", return_value="/bin/strace"),
        patch("bashthing.impl.backends.syscalls.subprocess.Popen", return_value=process),
    ):
        assert syscalls.attach(1, tmp_path / "linux") is process
    with (
        patch("bashthing.impl.backends.syscalls.platform.system", return_value="Darwin"),
        patch("bashthing.impl.backends.syscalls.which", return_value=None),
    ):
        assert syscalls.attach(1, tmp_path / "darwin-none") is None
    with (
        patch("bashthing.impl.backends.syscalls.platform.system", return_value="Darwin"),
        patch("bashthing.impl.backends.syscalls.which", return_value="/usr/bin/dtruss"),
        patch("bashthing.impl.backends.syscalls.subprocess.Popen", return_value=process),
    ):
        assert syscalls.attach(1, tmp_path / "darwin") is process
