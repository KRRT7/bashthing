"""Tests for profiling orchestration."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from bashthing.api.v0.errors import BackendPermissionError, BackendUnavailableError, OutputExistsError, TraceFormatError
from bashthing.api.v0.models import BackendName, ProfileConfig, TraceEvent
from bashthing.impl.profiler import available_backends, compute_stats, profile, require_backend, select_probe_backend


def script_at(tmp_path: Path, body: str = "echo hello\n") -> Path:
    script = tmp_path / "target.sh"
    script.write_text(f"#!/bin/bash\n{body}")
    return script


def test_real_core_profile_writes_v1_metadata_stacks_and_stats(tmp_path):
    script = script_at(tmp_path, "work() { echo hello; }\nwork\n")
    output = tmp_path / "trace.db"
    result = profile(ProfileConfig(str(script), ["one", "two words"], output, quiet=True))
    assert result.database == output
    assert result.exit_code == 0
    with closing(sqlite3.connect(output)) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
        metadata = dict(connection.execute("SELECT key, value FROM metadata"))
        assert json.loads(metadata["args_json"]) == ["one", "two words"]
        assert int(metadata["duration_ns"]) >= 0
        stacks = [
            json.loads(row[0])
            for row in connection.execute("SELECT call_stack FROM trace_events WHERE event_type='cmd'")
        ]
        assert any("work" in stack for stack in stacks)
        assert connection.execute("SELECT COUNT(*) FROM stats").fetchone()[0] > 0


def test_nonzero_target_status_is_returned(tmp_path):
    result = profile(
        ProfileConfig(str(script_at(tmp_path, "exit 23\n")), output_db=tmp_path / "trace.db", quiet=True)
    )
    assert result.exit_code == 23


def test_output_requires_force_and_is_atomically_replaced(tmp_path):
    output = tmp_path / "trace.db"
    output.write_bytes(b"original")
    config = ProfileConfig(str(script_at(tmp_path)), output_db=output)
    with pytest.raises(OutputExistsError):
        profile(config)
    assert output.read_bytes() == b"original"
    result = profile(ProfileConfig(config.script, output_db=output, overwrite=True, quiet=True))
    assert result.database == output
    assert output.read_bytes().startswith(b"SQLite format 3")


def test_missing_script_fails_before_creating_output(tmp_path):
    output = tmp_path / "trace.db"
    with pytest.raises(FileNotFoundError):
        profile(ProfileConfig(str(tmp_path / "missing.sh"), output_db=output))
    assert not output.exists()


@pytest.mark.parametrize(
    ("system", "dtrace_available", "bpftrace_available", "selected"),
    [("Darwin", True, False, "dtrace"), ("Linux", False, True, "bpftrace"), ("Windows", True, True, None)],
)
def test_probe_selection(system, dtrace_available, bpftrace_available, selected):
    with (
        patch("bashthing.impl.profiler.platform.system", return_value=system),
        patch("bashthing.impl.profiler.dtrace.is_available", return_value=dtrace_available),
        patch("bashthing.impl.profiler.bpftrace.is_available", return_value=bpftrace_available),
    ):
        backend = select_probe_backend()
    assert (backend.BACKEND_NAME if backend else None) == selected


def test_available_backends_excludes_tools_requiring_privilege():
    backend = MagicMock(BACKEND_NAME="dtrace")
    backend.needs_root.return_value = True
    with (
        patch("bashthing.impl.profiler.shellcheck.is_available", return_value=True),
        patch("bashthing.impl.profiler.syscalls.is_available", return_value=True),
        patch("bashthing.impl.profiler.syscalls.needs_root", return_value=False),
        patch("bashthing.impl.profiler.execsnoop.is_available", return_value=True),
        patch("bashthing.impl.profiler.execsnoop.needs_root", return_value=True),
        patch("bashthing.impl.profiler.select_probe_backend", return_value=backend),
    ):
        assert available_backends() == {BackendName.SHELLCHECK, BackendName.SYSCALLS}


def test_available_backends_includes_every_permitted_tool():
    backend = MagicMock(BACKEND_NAME="bpftrace")
    backend.needs_root.return_value = False
    with (
        patch("bashthing.impl.profiler.shellcheck.is_available", return_value=False),
        patch("bashthing.impl.profiler.syscalls.is_available", return_value=False),
        patch("bashthing.impl.profiler.execsnoop.is_available", return_value=True),
        patch("bashthing.impl.profiler.execsnoop.needs_root", return_value=False),
        patch("bashthing.impl.profiler.select_probe_backend", return_value=backend),
    ):
        assert available_backends() == {BackendName.EXECS, BackendName.PROBES}


def test_required_unavailable_backend_is_fatal():
    with patch("bashthing.impl.profiler.backend_state", return_value=(False, False)):
        with pytest.raises(BackendUnavailableError, match="syscalls"):
            require_backend(BackendName.SYSCALLS)


def test_required_available_backend_returns_normally():
    with patch("bashthing.impl.profiler.backend_state", return_value=(True, False)):
        require_backend(BackendName.SHELLCHECK)


def test_required_permission_blocked_backend_is_fatal():
    with patch("bashthing.impl.profiler.backend_state", return_value=(True, True)):
        with pytest.raises(BackendPermissionError, match="elevated"):
            require_backend(BackendName.PROBES)


def test_explicit_stack_analysis_rejects_missing_stack(tmp_path):
    output = tmp_path / "trace.db"
    from bashthing.impl import db

    connection = db.create_db(output)
    db.insert_trace_events(connection, [TraceEvent(1, "cmd", "x.sh", 1, "main", "echo", ())])
    with pytest.raises(TraceFormatError):
        compute_stats(connection)
    connection.close()


def test_open_stack_is_closed_at_end_of_trace(tmp_path):
    from bashthing.impl import db

    connection = db.create_db(tmp_path / "open.db")
    db.insert_trace_events(
        connection,
        [
            TraceEvent(1, "cmd", "x.sh", 1, "main", "echo", ("main",)),
            TraceEvent(5, "cmd", "x.sh", 2, "main", "echo", ("main",)),
        ],
    )
    compute_stats(connection)
    assert connection.execute("SELECT max_time_us FROM stats WHERE function_name='main'").fetchone()[0] == 4
    connection.close()


def test_shellcheck_is_collected_only_when_selected(tmp_path):
    from bashthing.api.v0.models import ShellcheckFinding

    output = tmp_path / "trace.db"
    finding = ShellcheckFinding(str(tmp_path / "x.sh"), 1, 1, "style", "SC2002", "Useless cat")
    with (
        patch("bashthing.impl.profiler.backend_state", return_value=(True, False)),
        patch("bashthing.impl.profiler.shellcheck.run", return_value=[finding]),
    ):
        profile(
            ProfileConfig(
                str(script_at(tmp_path)),
                output_db=output,
                enabled_backends=frozenset({BackendName.SHELLCHECK}),
                quiet=True,
            )
        )
    with closing(sqlite3.connect(output)) as connection:
        assert connection.execute("SELECT code FROM shellcheck_findings").fetchone()[0] == "SC2002"


def test_trace_writes_are_batched_and_unparseable_lines_are_ignored(tmp_path):
    from bashthing.impl import db
    from bashthing.impl.backends.debug_trap import parse_trace_line

    script = script_at(tmp_path, ":\n" * 1005)
    output = tmp_path / "trace.db"
    real_insert = db.insert_trace_events
    batch_sizes = []
    calls = 0

    def parse_once_as_invalid(line):
        nonlocal calls
        calls += 1
        return None if calls == 1 else parse_trace_line(line)

    def record_batch(connection, events):
        materialized = list(events)
        batch_sizes.append(len(materialized))
        real_insert(connection, materialized)

    with (
        patch("bashthing.impl.profiler.debug_trap.parse_trace_line", side_effect=parse_once_as_invalid),
        patch("bashthing.impl.profiler.db.insert_trace_events", side_effect=record_batch),
    ):
        profile(ProfileConfig(str(script), output_db=output, quiet=True))
    assert 1000 in batch_sizes
    assert calls > 1000
