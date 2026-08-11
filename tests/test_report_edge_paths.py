"""Empty correlation paths in current-schema reports."""

from bashthing.api.v0.models import ProbeEvent, SyscallEvent, TraceEvent
from bashthing.impl import db
from bashthing.impl.report.table import render_report


def test_spawn_before_first_command_has_no_correlation(tmp_path):
    path = tmp_path / "uncorrelated.db"
    connection = db.create_db(path)
    db.insert_syscall_events(connection, [SyscallEvent(100, 1, "execve", "echo", 1, "0")])
    db.insert_trace_events(connection, [TraceEvent(200, "cmd", "test.sh", 1, "main", "echo", ("main",))])
    connection.commit()
    connection.close()
    rendered = render_report(path)
    assert "Subprocess activity" in rendered
    assert "Commands spawning" not in rendered


def test_probe_report_without_bash_command_events(tmp_path):
    path = tmp_path / "cpu-only.db"
    connection = db.create_db(path)
    db.insert_probe_events(connection, [ProbeEvent(1, 2, "cpu", "proc:::exit", 3, "echo", "bpftrace")])
    connection.commit()
    connection.close()
    rendered = render_report(path)
    assert "Probe analysis" in rendered
    assert "Bash command executions" not in rendered
