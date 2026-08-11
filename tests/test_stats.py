"""Tests for explicit-stack statistics."""

from bashthing.api.v0.models import TraceEvent
from bashthing.impl import db
from bashthing.impl.profiler import compute_stats, remove_return_echoes


def make_database(tmp_path, events):
    connection = db.create_db(tmp_path / "stats.db")
    db.insert_trace_events(connection, events)
    connection.commit()
    return connection


def test_nested_and_recursive_stacks_are_accounted_by_path(tmp_path):
    events = [
        TraceEvent(1000, "cmd", "test.sh", 1, "main", "outer", ("main",)),
        TraceEvent(1100, "cmd", "test.sh", 5, "outer", "recurse", ("main", "outer")),
        TraceEvent(1200, "cmd", "test.sh", 5, "outer", "echo", ("main", "outer", "outer")),
        TraceEvent(1500, "ret", "test.sh", 5, "outer", "", ()),
        TraceEvent(1800, "ret", "test.sh", 5, "outer", "", ()),
        TraceEvent(2000, "exit", "test.sh", 0, "main", "", ()),
    ]
    connection = make_database(tmp_path, events)
    compute_stats(connection)
    rows = connection.execute(
        "SELECT function_name, call_count, total_time_us, self_time_us FROM stats ORDER BY function_name, source_file"
    ).fetchall()
    assert ("outer", 2, 700, 400) in rows
    assert connection.execute("SELECT SUM(total_time_us) FROM line_stats").fetchone()[0] == 500
    connection.close()


def test_stack_transition_closes_invocation_and_recompute_replaces_rows(tmp_path):
    events = [
        TraceEvent(1000, "cmd", "test.sh", 1, "worker", "echo 1", ("main", "worker")),
        TraceEvent(1200, "cmd", "test.sh", 2, "main", "worker", ("main",)),
        TraceEvent(2000, "cmd", "test.sh", 1, "worker", "echo 2", ("main", "worker")),
        TraceEvent(3000, "ret", "test.sh", 1, "worker", "", ()),
        TraceEvent(3100, "exit", "test.sh", 0, "main", "", ()),
    ]
    connection = make_database(tmp_path, events)
    compute_stats(connection)
    compute_stats(connection)
    row = connection.execute(
        "SELECT call_count, total_time_us, min_time_us, max_time_us, mean_time_us "
        "FROM stats WHERE function_name='worker'"
    ).fetchone()
    assert row == (2, 1200, 200, 1000, 600)
    connection.close()


def test_mean_is_derived_from_accounted_total(tmp_path):
    events = [
        TraceEvent(1000, "cmd", "test.sh", 1, "main", "worker", ("main",)),
        TraceEvent(1100, "cmd", "test.sh", 2, "worker", "sleep 1", ("main", "worker")),
        TraceEvent(1500, "ret", "test.sh", 2, "worker", "", ()),
        TraceEvent(1700, "exit", "test.sh", 0, "main", "", ()),
    ]
    connection = make_database(tmp_path, events)

    compute_stats(connection)

    total, calls, mean = connection.execute(
        "SELECT total_time_us, call_count, mean_time_us FROM stats WHERE function_name = 'worker'"
    ).fetchone()
    assert mean == total // calls
    connection.close()


def test_invocation_bounds_use_the_same_accounted_durations_as_total(tmp_path):
    events = [
        TraceEvent(1000, "cmd", "test.sh", 1, "worker", "first", ("main", "worker")),
        TraceEvent(1200, "cmd", "test.sh", 2, "main", "between", ("main",)),
        TraceEvent(2000, "cmd", "test.sh", 1, "worker", "second", ("main", "worker")),
        TraceEvent(3000, "ret", "test.sh", 1, "worker", "", ()),
    ]
    connection = make_database(tmp_path, events)

    compute_stats(connection)

    total, minimum, maximum, mean = connection.execute(
        "SELECT total_time_us, min_time_us, max_time_us, mean_time_us FROM stats WHERE function_name = 'worker'"
    ).fetchone()
    assert (total, minimum, maximum, mean) == (1200, 200, 1000, 600)
    connection.close()


def test_empty_trace_produces_empty_summaries(tmp_path):
    connection = make_database(tmp_path, [])
    compute_stats(connection)
    assert connection.execute("SELECT COUNT(*) FROM stats").fetchone()[0] == 0
    assert connection.execute("SELECT COUNT(*) FROM line_stats").fetchone()[0] == 0
    connection.close()


def test_out_of_order_timestamps_do_not_create_negative_durations(tmp_path):
    events = [
        TraceEvent(2000, "cmd", "test.sh", 1, "main", "first", ("main",)),
        TraceEvent(1000, "cmd", "test.sh", 2, "main", "second", ("main",)),
    ]
    connection = make_database(tmp_path, events)

    compute_stats(connection)

    assert connection.execute("SELECT COUNT(*) FROM line_stats WHERE command = 'first'").fetchone()[0] == 0
    assert connection.execute("SELECT total_time_us FROM stats WHERE function_name = 'main'").fetchone()[0] == 0
    connection.close()


def test_return_echo_is_removed_without_collapsing_real_repeated_commands(tmp_path):
    events = [
        TraceEvent(1000, "cmd", "test.sh", 2, "worker", "echo hi", ("main", "worker")),
        TraceEvent(1100, "cmd", "test.sh", 2, "worker", "echo hi", ("main", "worker")),
        TraceEvent(1200, "cmd", "test.sh", 1, "worker", "echo hi", ("main", "worker")),
        TraceEvent(1300, "ret", "test.sh", 1, "worker", "", ()),
    ]
    connection = make_database(tmp_path, events)

    remove_return_echoes(connection)

    rows = connection.execute("SELECT timestamp_us FROM trace_events WHERE event_type = 'cmd' ORDER BY id").fetchall()
    assert rows == [(1000,), (1100,)]
    connection.close()
