"""Tests for optimize.py functions."""

from concurrent.futures import Future
from unittest.mock import patch

import pytest

from bashthing.api.v0.models import BackendName, ProfileResult, TraceEvent
from bashthing.impl import db
from bashthing.impl.optimize import WorkerConfig, print_aggregate_report, print_suggestions, profile_single


class FakeExecutor:
    def __init__(self, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def submit(self, fn, *args, **kwargs):
        f = Future()
        f.set_result(fn(*args, **kwargs))
        return f


class TestProfileSingle:
    def test_successful_profile_returns_path(self, tmp_path):
        db_path = tmp_path / "profile.db"
        profile_args = WorkerConfig(
            "script.sh", ("--flag",), db_path, frozenset({BackendName.SHELLCHECK}), None, False
        )
        with patch(
            "bashthing.impl.optimize.profiler.profile", return_value=ProfileResult(db_path, 0)
        ) as mock_profile:
            result = profile_single(profile_args)
        assert result == db_path
        mock_profile.assert_called_once()
        config = mock_profile.call_args[0][0]
        assert config.script == "script.sh"
        assert config.args == ["--flag"]
        assert config.output_db == db_path
        assert config.enabled_backends == {BackendName.SHELLCHECK}
        assert config.quiet is True

    def test_failed_profile_is_fatal(self, tmp_path):
        db_path = tmp_path / "profile.db"
        profile_args = WorkerConfig("script.sh", (), db_path, frozenset(), None, False)
        with patch("bashthing.impl.optimize.profiler.profile", side_effect=RuntimeError("boom")):
            with pytest.raises(RuntimeError, match="boom"):
                profile_single(profile_args)

    def test_passes_input_data(self, tmp_path):
        db_path = tmp_path / "profile.db"
        data = b"stdin content"
        backends = frozenset({BackendName.SYSCALLS, BackendName.EXECS, BackendName.PROBES})
        profile_args = WorkerConfig("script.sh", (), db_path, backends, data, True)
        with patch(
            "bashthing.impl.optimize.profiler.profile", return_value=ProfileResult(db_path, 0)
        ) as mock_profile:
            profile_single(profile_args)
        mock_profile.assert_called_once()
        config = mock_profile.call_args[0][0]
        assert config.enabled_backends == backends
        assert config.input_data == data
        assert config.overwrite is True


class TestPrintAggregateReport:
    def make_db(self, tmp_path, name, wall_start, wall_end, stats_rows):
        db_path = tmp_path / name
        conn = db.create_db(db_path)
        db.insert_metadata(conn, {"start_time": str(wall_start), "end_time": str(wall_end)})
        for func, source, total_us in stats_rows:
            conn.execute(
                "INSERT INTO stats (function_name, source_file, call_count, total_time_us, min_time_us, max_time_us, mean_time_us) "
                "VALUES (?, ?, 1, ?, ?, ?, ?)",
                (func, source, total_us, total_us, total_us, total_us),
            )
        conn.commit()
        conn.close()
        return db_path

    def test_single_db_wall_time(self, tmp_path, capsys):
        db_path = self.make_db(tmp_path, "a.db", 1000.0, 1000.5, [])
        print_aggregate_report([db_path])
        out = capsys.readouterr().out
        assert "500.0ms" in out
        assert "1 profiles" in out

    def test_monotonic_duration_metadata_is_preferred(self, tmp_path):
        from bashthing.impl.optimize import analyze_profiles

        db_path = self.make_db(tmp_path, "duration.db", 0, 99, [])
        connection = db.create_db(db_path)
        db.insert_metadata(connection, {"duration_ns": "2500000"})
        connection.commit()
        connection.close()
        assert analyze_profiles([db_path]).wall_times_ms == (2.5,)

    def test_multiple_dbs_aggregates_wall_time(self, tmp_path, capsys):
        db1 = self.make_db(tmp_path, "a.db", 1000.0, 1000.1, [])
        db2 = self.make_db(tmp_path, "b.db", 2000.0, 2000.3, [])
        print_aggregate_report([db1, db2])
        out = capsys.readouterr().out
        assert "Min: 100.0ms" in out
        assert "Max: 300.0ms" in out
        assert "Mean: 200.0ms" in out

    def test_function_stats_across_profiles(self, tmp_path, capsys):
        db1 = self.make_db(tmp_path, "a.db", 0, 1, [("setup", "s.sh", 5000)])
        db2 = self.make_db(tmp_path, "b.db", 0, 1, [("setup", "s.sh", 15000)])
        print_aggregate_report([db1, db2])
        out = capsys.readouterr().out
        assert "setup" in out
        assert "s.sh" in out

    def test_empty_db_no_crash(self, tmp_path, capsys):
        db_path = tmp_path / "empty.db"
        conn = db.create_db(db_path)
        db.insert_metadata(conn, {})
        conn.commit()
        conn.close()
        print_aggregate_report([db_path])
        out = capsys.readouterr().out
        assert "Wall time" not in out

    def test_sorts_functions_by_mean_descending(self, tmp_path, capsys):
        db_path = self.make_db(
            tmp_path,
            "a.db",
            0,
            1,
            [
                ("fast_fn", "x.sh", 100),
                ("slow_fn", "x.sh", 90000),
                ("med_fn", "x.sh", 5000),
            ],
        )
        print_aggregate_report([db_path])
        out = capsys.readouterr().out
        slow_pos = out.find("slow_fn")
        med_pos = out.find("med_fn")
        fast_pos = out.find("fast_fn")
        assert slow_pos < med_pos < fast_pos


class TestPrintSuggestions:
    def make_db(self, tmp_path, hotspots, stats_rows):
        db_path = tmp_path / "suggestions.db"
        conn = db.create_db(db_path)
        for cmd, source, line in hotspots:
            count = hotspots.count((cmd, source, line))
            for _ in range(count):
                conn.execute(
                    "INSERT INTO trace_events (timestamp_us, event_type, source_file, line_number, function_name, command, call_stack) "
                    "VALUES (1000, 'cmd', ?, ?, 'main', ?, '[\"main\"]')",
                    (source, line, cmd),
                )
        for func, total_us, calls, mean_us in stats_rows:
            conn.execute(
                "INSERT INTO stats (function_name, source_file, call_count, total_time_us, min_time_us, max_time_us, mean_time_us) "
                "VALUES (?, 'test.sh', ?, ?, 0, 0, ?)",
                (func, calls, total_us, mean_us),
            )
        conn.commit()
        conn.close()
        return db_path

    def test_detects_expensive_command_called_multiple_times(self, tmp_path, capsys):
        db_path = tmp_path / "s.db"
        conn = db.create_db(db_path)
        for _ in range(5):
            conn.execute(
                "INSERT INTO trace_events (timestamp_us, event_type, source_file, line_number, function_name, command, call_stack) "
                "VALUES (1000, 'cmd', 'test.sh', 10, 'main', 'grep pattern file', '[\"main\"]')",
            )
        conn.commit()
        conn.close()
        print_suggestions(db_path, [])
        out = capsys.readouterr().out
        assert "grep" in out
        assert "5x" in out
        assert "combining into a single invocation" in out

    def test_detects_slow_function(self, tmp_path, capsys):
        db_path = tmp_path / "s.db"
        conn = db.create_db(db_path)
        conn.execute(
            "INSERT INTO stats (function_name, source_file, call_count, total_time_us, min_time_us, max_time_us, mean_time_us) "
            "VALUES ('heavy_init', 'test.sh', 3, 150000, 40000, 60000, 50000)",
        )
        conn.commit()
        conn.close()
        print_suggestions(db_path, [])
        out = capsys.readouterr().out
        assert "heavy_init" in out
        assert "50.0ms mean per call" in out
        assert "3 calls" in out

    def test_detects_command_substitution(self, tmp_path, capsys):
        db_path = tmp_path / "s.db"
        conn = db.create_db(db_path)
        for _ in range(4):
            conn.execute(
                "INSERT INTO trace_events (timestamp_us, event_type, source_file, line_number, function_name, command, call_stack) "
                "VALUES (1000, 'cmd', 'test.sh', 7, 'main', 'VAR=$(date +%s)', '[\"main\"]')",
            )
        conn.commit()
        conn.close()
        print_suggestions(db_path, [])
        out = capsys.readouterr().out
        assert "Command substitution" in out
        assert "$(...)` called 4x" in out

    def test_does_not_treat_arithmetic_expansion_as_command_substitution(self, tmp_path, capsys):
        db_path = tmp_path / "s.db"
        conn = db.create_db(db_path)
        for _ in range(4):
            conn.execute(
                "INSERT INTO trace_events (timestamp_us, event_type, source_file, line_number, function_name, command, call_stack) "
                "VALUES (1000, 'cmd', 'test.sh', 7, 'main', 'value=$((count + 1))', '[\"main\"]')",
            )
        conn.commit()
        conn.close()

        print_suggestions(db_path, [])

        out = capsys.readouterr().out
        assert "Command substitution" not in out

    def test_includes_lint_findings(self, tmp_path, capsys):
        db_path = tmp_path / "s.db"
        conn = db.create_db(db_path)
        conn.commit()
        conn.close()
        lint_findings = [
            ("test.sh", 5, 1, "warning", "SC2086", "Double quote to prevent globbing"),
        ]
        print_suggestions(db_path, lint_findings)
        out = capsys.readouterr().out
        assert "SC2086" in out
        assert "Double quote to prevent globbing" in out

    def test_no_suggestions_prints_fallback(self, tmp_path, capsys):
        db_path = tmp_path / "s.db"
        conn = db.create_db(db_path)
        conn.commit()
        conn.close()
        print_suggestions(db_path, [])
        out = capsys.readouterr().out
        assert "No obvious optimization opportunities found" in out

    def test_does_not_flag_single_call_expensive_cmd(self, tmp_path, capsys):
        db_path = tmp_path / "s.db"
        conn = db.create_db(db_path)
        conn.execute(
            "INSERT INTO trace_events (timestamp_us, event_type, source_file, line_number, function_name, command, call_stack) "
            "VALUES (1000, 'cmd', 'test.sh', 10, 'main', 'curl https://example.com', '[\"main\"]')",
        )
        conn.commit()
        conn.close()
        print_suggestions(db_path, [])
        out = capsys.readouterr().out
        assert "curl" not in out
        assert "No obvious optimization opportunities found" in out

    def test_detects_source_command(self, tmp_path, capsys):
        db_path = tmp_path / "s.db"
        conn = db.create_db(db_path)
        for _ in range(3):
            conn.execute(
                "INSERT INTO trace_events (timestamp_us, event_type, source_file, line_number, function_name, command, call_stack) "
                "VALUES (1000, 'cmd', 'test.sh', 5, 'main', 'source /etc/profile', '[\"main\"]')",
            )
        conn.commit()
        conn.close()
        print_suggestions(db_path, [])
        out = capsys.readouterr().out
        assert "source" in out
        assert "3x" in out
        assert "sourcing files is expensive" in out


class TestOptimizeOrchestrator:
    def make_db(self, db_path):
        conn = db.create_db(db_path)
        db.insert_metadata(conn, {"script": "test.sh", "start_time": "1000.0", "end_time": "1000.5"})
        db.insert_trace_events(conn, [TraceEvent(1000, "cmd", "test.sh", 1, "main", "echo hi", ("main",))])
        conn.execute(
            "INSERT INTO stats (function_name, source_file, call_count, total_time_us, min_time_us, max_time_us, mean_time_us) "
            "VALUES ('main', 'test.sh', 1, 500000, 500000, 500000, 500000)"
        )
        conn.commit()
        conn.close()

    def test_optimize_script_not_found(self, tmp_path, capsys):
        from bashthing.impl.optimize import optimize

        with pytest.raises(SystemExit):
            optimize(str(tmp_path / "nonexistent.sh"), [])
        err = capsys.readouterr().err
        assert "script not found" in err

    def test_optimize_rejects_nonpositive_runs(self, tmp_path):
        from bashthing.impl.optimize import optimize

        script = tmp_path / "test.sh"
        script.write_text("#!/bin/bash\n")
        with pytest.raises(ValueError, match="greater than zero"):
            optimize(str(script), [], runs=0)

    def test_optimize_full_pipeline(self, tmp_path, capsys):
        from bashthing.impl.optimize import optimize

        script = tmp_path / "test.sh"
        script.write_text("#!/bin/bash\necho hello\n")
        output_dir = tmp_path / "output"

        def fake_profile_single(profile_args):
            db_path = profile_args.database

            self.make_db(db_path)
            return db_path

        with (
            patch("bashthing.impl.optimize.shellcheck.is_available", return_value=True),
            patch("bashthing.impl.optimize.shellcheck.run", return_value=[]),
            patch("bashthing.impl.optimize.profile_single", side_effect=fake_profile_single),
            patch("bashthing.impl.optimize.concurrent.futures.ProcessPoolExecutor", new=FakeExecutor),
            patch("bashthing.impl.optimize.table.print_report"),
            patch("bashthing.impl.optimize.flamegraph.generate"),
        ):
            optimize(str(script), [], output_dir=output_dir, runs=2)

        out = capsys.readouterr().out
        assert "[1/4] Static analysis" in out
        assert "[2/4] Profiling" in out
        assert "[3/4] Profile report" in out
        assert "[4/4] Flamegraph" in out
        assert "OPTIMIZATION SUMMARY" in out
        assert (output_dir / "test-profile1.db").exists()
        assert (output_dir / "test-profile2.db").exists()

    def test_optimize_shellcheck_unavailable(self, tmp_path, capsys):
        from bashthing.impl.optimize import optimize

        script = tmp_path / "test.sh"
        script.write_text("#!/bin/bash\necho hello\n")
        output_dir = tmp_path / "output"

        def fake_profile_single(profile_args):
            db_path = profile_args.database

            self.make_db(db_path)
            return db_path

        with (
            patch("bashthing.impl.optimize.shellcheck.is_available", return_value=False),
            patch("bashthing.impl.optimize.profile_single", side_effect=fake_profile_single),
            patch("bashthing.impl.optimize.concurrent.futures.ProcessPoolExecutor", new=FakeExecutor),
            patch("bashthing.impl.optimize.table.print_report"),
            patch("bashthing.impl.optimize.flamegraph.generate"),
        ):
            optimize(str(script), [], output_dir=output_dir, runs=1)

        out = capsys.readouterr().out
        assert "shellcheck not installed, skipping" in out

    def test_optimize_shellcheck_with_findings(self, tmp_path, capsys):
        from bashthing.impl.optimize import optimize

        script = tmp_path / "test.sh"
        script.write_text("#!/bin/bash\necho $x\n")
        output_dir = tmp_path / "output"
        findings = [("test.sh", 2, 6, "warning", "SC2086", "Double quote to prevent globbing")]

        def fake_profile_single(profile_args):
            db_path = profile_args.database

            self.make_db(db_path)
            return db_path

        with (
            patch("bashthing.impl.optimize.shellcheck.is_available", return_value=True),
            patch("bashthing.impl.optimize.shellcheck.run", return_value=findings),
            patch("bashthing.impl.optimize.profile_single", side_effect=fake_profile_single),
            patch("bashthing.impl.optimize.concurrent.futures.ProcessPoolExecutor", new=FakeExecutor),
            patch("bashthing.impl.optimize.table.print_report"),
            patch("bashthing.impl.optimize.flamegraph.generate"),
        ):
            optimize(str(script), [], output_dir=output_dir, runs=1)

        out = capsys.readouterr().out
        assert "SC2086" in out
        assert "Double quote to prevent globbing" in out

    def test_parallel_backend_failure_is_fatal(self, tmp_path):
        from bashthing.impl.optimize import optimize

        script = tmp_path / "test.sh"
        script.write_text("#!/bin/bash\necho hello\n")
        output_dir = tmp_path / "output"

        with (
            patch("bashthing.impl.optimize.shellcheck.is_available", return_value=False),
            patch("bashthing.impl.optimize.profile_single", side_effect=RuntimeError("backend failed")),
            patch("bashthing.impl.optimize.concurrent.futures.ProcessPoolExecutor", new=FakeExecutor),
        ):
            with pytest.raises(RuntimeError, match="backend failed"):
                optimize(str(script), [], output_dir=output_dir, runs=3)

    def test_optimize_single_profile_failure(self, tmp_path):
        from bashthing.impl.optimize import optimize

        script = tmp_path / "test.sh"
        script.write_text("#!/bin/bash\ntrue\n")
        with (
            patch("bashthing.impl.optimize.shellcheck.is_available", return_value=False),
            patch("bashthing.impl.optimize.profile_single", side_effect=RuntimeError("backend failed")),
            pytest.raises(RuntimeError, match="backend failed"),
        ):
            optimize(str(script), [], output_dir=tmp_path / "output", runs=1)

    def test_optimize_flamegraph_raises_valueerror(self, tmp_path, capsys):
        from bashthing.impl.optimize import optimize

        script = tmp_path / "test.sh"
        script.write_text("#!/bin/bash\necho hello\n")
        output_dir = tmp_path / "output"

        def fake_profile_single(profile_args):
            db_path = profile_args.database

            self.make_db(db_path)
            return db_path

        with (
            patch("bashthing.impl.optimize.shellcheck.is_available", return_value=False),
            patch("bashthing.impl.optimize.profile_single", side_effect=fake_profile_single),
            patch("bashthing.impl.optimize.concurrent.futures.ProcessPoolExecutor", new=FakeExecutor),
            patch("bashthing.impl.optimize.table.print_report"),
            patch("bashthing.impl.optimize.flamegraph.generate", side_effect=ValueError("no trace data")),
        ):
            optimize(str(script), [], output_dir=output_dir, runs=1)

        out = capsys.readouterr().out
        assert "skipped" in out
        assert "no trace data" in out

    def test_optimize_default_output_dir(self, tmp_path, capsys):
        from bashthing.impl.optimize import optimize

        script = tmp_path / "test.sh"
        script.write_text("#!/bin/bash\necho hello\n")

        def fake_profile_single(profile_args):
            db_path = profile_args.database

            self.make_db(db_path)
            return db_path

        with (
            patch("bashthing.impl.optimize.shellcheck.is_available", return_value=False),
            patch("bashthing.impl.optimize.profile_single", side_effect=fake_profile_single),
            patch("bashthing.impl.optimize.concurrent.futures.ProcessPoolExecutor", new=FakeExecutor),
            patch("bashthing.impl.optimize.table.print_report"),
            patch("bashthing.impl.optimize.flamegraph.generate"),
        ):
            optimize(str(script), [], output_dir=None, runs=1)

        out = capsys.readouterr().out
        assert "Output directory:" in out

    def test_suggestions_no_issues_with_fast_stats(self, tmp_path, capsys):
        db_path = tmp_path / "s.db"
        conn = db.create_db(db_path)
        conn.execute(
            "INSERT INTO stats (function_name, source_file, call_count, total_time_us, min_time_us, max_time_us, mean_time_us) "
            "VALUES ('fast_fn', 'test.sh', 10, 5000, 500, 500, 500)"
        )
        conn.commit()
        conn.close()
        print_suggestions(db_path, [])
        out = capsys.readouterr().out
        assert "No obvious optimization opportunities found" in out
