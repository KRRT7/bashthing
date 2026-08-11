"""Tests for bashthing.impl.report modules (compare, flamegraph, table)."""

from unittest.mock import MagicMock

from bashthing.api.v0.models import ProbeEvent, ShellcheckFinding, SyscallEvent, TraceEvent
from bashthing.impl import db
from bashthing.impl.report.compare import compare, fmt_seconds, get_stats, wall_time
from bashthing.impl.report.flamegraph import escape_xml, render_svg


class TestWallTime:
    def test_monotonic_duration(self):
        assert wall_time({"duration_ns": "1500000000"}) == 1.5

    def test_valid_timestamps(self):
        meta = {"start_time": "1000.0", "end_time": "1001.5"}
        assert wall_time(meta) == 1.5

    def test_integer_timestamps(self):
        meta = {"start_time": "100", "end_time": "200"}
        assert wall_time(meta) == 100.0

    def test_missing_start_time(self):
        meta = {"end_time": "1001.5"}
        assert wall_time(meta) is None

    def test_missing_end_time(self):
        meta = {"start_time": "1000.0"}
        assert wall_time(meta) is None

    def test_empty_dict(self):
        assert wall_time({}) is None

    def test_both_keys_empty_string(self):
        meta = {"start_time": "", "end_time": ""}
        assert wall_time(meta) is None

    def test_zero_duration(self):
        meta = {"start_time": "1000.0", "end_time": "1000.0"}
        assert wall_time(meta) == 0.0


class TestGetStats:
    def test_returns_dict_from_rows(self):
        conn = MagicMock()
        conn.execute.return_value.fetchall.return_value = [
            ("main", "a.sh", 5000, 10, 500),
            ("greet", "b.sh", 2000, 5, 400),
        ]
        result = get_stats(conn)
        assert result == {
            "main (a.sh)": (5000, 10, 500),
            "greet (b.sh)": (2000, 5, 400),
        }

    def test_empty_table(self):
        conn = MagicMock()
        conn.execute.return_value.fetchall.return_value = []
        result = get_stats(conn)
        assert result == {}

    def test_single_row(self):
        conn = MagicMock()
        conn.execute.return_value.fetchall.return_value = [
            ("slow_func", "slow.sh", 999999, 1, 999999),
        ]
        result = get_stats(conn)
        assert result == {"slow_func (slow.sh)": (999999, 1, 999999)}


class TestFmtSeconds:
    def test_one_millisecond(self):
        assert fmt_seconds(0.001) == "1.0ms"

    def test_one_second(self):
        assert fmt_seconds(1.0) == "1.00s"

    def test_zero(self):
        assert fmt_seconds(0) == "0µs"

    def test_fractional(self):
        assert fmt_seconds(0.0015) == "1.5ms"

    def test_large_value(self):
        assert fmt_seconds(10.0) == "10.00s"


class TestEscapeXml:
    def test_ampersand(self):
        assert escape_xml("foo & bar") == "foo &amp; bar"

    def test_less_than(self):
        assert escape_xml("a < b") == "a &lt; b"

    def test_greater_than(self):
        assert escape_xml("a > b") == "a &gt; b"

    def test_double_quote(self):
        assert escape_xml('say "hello"') == "say &quot;hello&quot;"

    def test_all_special_chars(self):
        assert escape_xml('<a & "b">') == "&lt;a &amp; &quot;b&quot;&gt;"

    def test_empty_string(self):
        assert escape_xml("") == ""

    def test_no_special_chars(self):
        assert escape_xml("hello world") == "hello world"

    def test_multiple_ampersands(self):
        assert escape_xml("a & b & c") == "a &amp; b &amp; c"


class TestRenderSvg:
    def test_creates_svg_file(self, tmp_path):
        output = tmp_path / "test.svg"
        stacks = {"main;greet": 1000, "main;slow_loop": 5000}
        render_svg(stacks, output)
        assert output.exists()
        content = output.read_text()
        assert content.startswith("<svg")
        assert "</svg>" in content

    def test_contains_frame_data(self, tmp_path):
        output = tmp_path / "test.svg"
        stacks = {"my_function": 10000}
        render_svg(stacks, output)
        content = output.read_text()
        assert "my_function" in content
        assert 'class="frame"' in content

    def test_empty_stacks_produces_valid_svg(self, tmp_path):
        output = tmp_path / "test.svg"
        stacks = {}
        render_svg(stacks, output)
        content = output.read_text()
        assert content.startswith("<svg")
        assert "</svg>" in content

    def test_single_stack_frame(self, tmp_path):
        output = tmp_path / "test.svg"
        stacks = {"root": 5000}
        render_svg(stacks, output)
        content = output.read_text()
        assert "root" in content

    def test_deep_nested_stacks(self, tmp_path):
        output = tmp_path / "test.svg"
        stacks = {"a;b;c;d;e": 1000}
        render_svg(stacks, output)
        content = output.read_text()
        assert "</svg>" in content

    def test_special_chars_escaped_in_svg(self, tmp_path):
        output = tmp_path / "test.svg"
        stacks = {"func<with>&special": 10000}
        render_svg(stacks, output)
        content = output.read_text()
        assert "&lt;" in content
        assert "&amp;" in content
        assert "&gt;" in content


class TestFlamegraphStackFolding:
    def test_cmd_ret_pair_builds_stack(self, tmp_path):
        from bashthing.impl import db
        from bashthing.impl.report.flamegraph import generate

        db_path = tmp_path / "trace.db"
        conn = db.create_db(db_path)
        db.insert_metadata(conn, {"script": "test.sh", "start_time": "0", "end_time": "1"})
        events = [
            TraceEvent(1000, "cmd", "test.sh", 1, "main", "echo hello", ("main",)),
            TraceEvent(2000, "cmd", "test.sh", 2, "main", "greet", ("main",)),
            TraceEvent(2000, "cmd", "test.sh", 5, "greet", "echo hi", ("main", "greet")),
            TraceEvent(3000, "ret", "test.sh", 5, "greet", "", ()),
        ]
        db.insert_trace_events(conn, events)
        conn.commit()
        conn.close()

        output = generate(db_path)
        assert output.exists()
        content = output.read_text()
        assert "greet" in content

    def test_empty_events_raises(self, tmp_path):
        import pytest

        from bashthing.impl import db
        from bashthing.impl.report.flamegraph import generate

        db_path = tmp_path / "empty.db"
        conn = db.create_db(db_path)
        db.insert_metadata(conn, {"script": "test.sh", "start_time": "0", "end_time": "1"})
        conn.commit()
        conn.close()

        with pytest.raises(ValueError, match="No timed command events"):
            generate(db_path)


class TestCompare:
    def make_db(self, tmp_path, name, meta, stats=None, event_count=0):
        db_path = tmp_path / name
        conn = db.create_db(db_path)
        db.insert_metadata(conn, meta)
        if stats:
            conn.executemany(
                "INSERT INTO stats (function_name, source_file, call_count, total_time_us, min_time_us, max_time_us, mean_time_us) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                stats,
            )
        for i in range(event_count):
            conn.execute(
                "INSERT INTO trace_events (timestamp_us, event_type, source_file, line_number, function_name, command, call_stack) "
                "VALUES (?, 'cmd', 'test.sh', ?, 'main', 'echo', '[\"main\"]')",
                (1000 + i, i),
            )
        conn.commit()
        conn.close()
        return db_path

    def test_compare_shows_wall_time_speedup(self, tmp_path, capsys):
        base = self.make_db(tmp_path, "base.db", {"script": "s.sh", "start_time": "0", "end_time": "2"}, event_count=5)
        opt = self.make_db(tmp_path, "opt.db", {"script": "s.sh", "start_time": "0", "end_time": "1"}, event_count=3)
        compare(base, opt)
        out = capsys.readouterr().out
        assert "A/B Comparison" in out
        assert "Wall time" in out
        assert "2.0x" in out

    def test_compare_shows_per_function_breakdown(self, tmp_path, capsys):
        stats = [("main", "s.sh", 10, 20000, 1000, 5000, 2000)]
        base = self.make_db(
            tmp_path, "base.db", {"script": "s.sh", "start_time": "0", "end_time": "2"}, stats=stats, event_count=2
        )
        opt_stats = [("main", "s.sh", 10, 10000, 500, 2500, 1000)]
        opt = self.make_db(
            tmp_path, "opt.db", {"script": "s.sh", "start_time": "0", "end_time": "1"}, stats=opt_stats, event_count=2
        )
        compare(base, opt)
        out = capsys.readouterr().out
        assert "Per-function breakdown" in out
        assert "main" in out
        assert "2.0x" in out

    def test_compare_handles_missing_timestamps(self, tmp_path, capsys):
        base = self.make_db(tmp_path, "base.db", {"script": "s.sh"}, event_count=1)
        opt = self.make_db(tmp_path, "opt.db", {"script": "s.sh"}, event_count=1)
        compare(base, opt)
        out = capsys.readouterr().out
        assert "A/B Comparison" in out
        assert "Wall time" not in out

    def test_compare_shows_event_counts(self, tmp_path, capsys):
        base = self.make_db(
            tmp_path, "base.db", {"script": "s.sh", "start_time": "0", "end_time": "1"}, event_count=100
        )
        opt = self.make_db(tmp_path, "opt.db", {"script": "s.sh", "start_time": "0", "end_time": "1"}, event_count=50)
        compare(base, opt)
        out = capsys.readouterr().out
        assert "100 (base)" in out
        assert "50 (opt)" in out

    def test_compare_function_only_in_baseline(self, tmp_path, capsys):
        stats = [("old_func", "s.sh", 5, 10000, 1000, 3000, 2000)]
        base = self.make_db(
            tmp_path, "base.db", {"script": "s.sh", "start_time": "0", "end_time": "2"}, stats=stats, event_count=1
        )
        opt = self.make_db(tmp_path, "opt.db", {"script": "s.sh", "start_time": "0", "end_time": "1"}, event_count=1)
        compare(base, opt)
        out = capsys.readouterr().out
        assert "old_func" in out


class TestFlamegraphFallbackStacks:
    def test_generate_fallback_stacks_no_returns(self, tmp_path):
        from bashthing.impl.report.flamegraph import generate

        db_path = tmp_path / "fallback.db"
        conn = db.create_db(db_path)
        db.insert_metadata(conn, {"script": "test.sh", "start_time": "0", "end_time": "1"})
        events = [
            TraceEvent(1000, "cmd", "test.sh", 1, "main", "echo a", ("main",)),
            TraceEvent(2000, "cmd", "test.sh", 2, "helper", "echo b", ("main", "helper")),
            TraceEvent(3000, "cmd", "test.sh", 3, "main", "echo c", ("main",)),
        ]
        db.insert_trace_events(conn, events)
        conn.commit()
        conn.close()

        output = generate(db_path)
        assert output.exists()
        content = output.read_text()
        assert "main" in content
        assert "helper" in content

    def test_render_svg_narrow_frame_skipped(self, tmp_path):
        output = tmp_path / "narrow.svg"
        stacks = {
            "big_function": 1000000,
            "tiny_function": 1,
        }
        render_svg(stacks, output)
        content = output.read_text()
        assert "big_function" in content
        assert "tiny_function" not in content

    def test_render_svg_narrow_frame_no_text(self, tmp_path):
        output = tmp_path / "notext.svg"
        total = 100000
        narrow_duration = int(total * 35 / 1180)
        stacks = {
            "wide_function": total,
            "medium": narrow_duration,
        }
        render_svg(stacks, output)
        content = output.read_text()
        assert 'data-name="wide_function"' in content
        assert 'data-name="medium"' in content
        parts = content.split('data-name="medium"')
        frame_section = parts[1].split("</g>")[0]
        assert "<text" not in frame_section

    def test_generate_with_explicit_output_path(self, tmp_path):
        from bashthing.impl.report.flamegraph import generate

        db_path = tmp_path / "trace.db"
        conn = db.create_db(db_path)
        db.insert_metadata(conn, {"script": "test.sh", "start_time": "0", "end_time": "1"})
        events = [
            TraceEvent(1000, "cmd", "test.sh", 1, "main", "echo a", ("main",)),
            TraceEvent(2000, "cmd", "test.sh", 2, "main", "echo b", ("main",)),
        ]
        db.insert_trace_events(conn, events)
        conn.commit()
        conn.close()

        custom_output = tmp_path / "custom.svg"
        result = generate(db_path, output_svg=custom_output)
        assert result == custom_output
        assert custom_output.exists()

    def test_generate_ret_with_empty_stack(self, tmp_path):
        from bashthing.impl.report.flamegraph import generate

        db_path = tmp_path / "retonly.db"
        conn = db.create_db(db_path)
        db.insert_metadata(conn, {"script": "test.sh", "start_time": "0", "end_time": "1"})
        events = [
            TraceEvent(1000, "ret", "test.sh", 1, "main", "", ()),
            TraceEvent(2000, "cmd", "test.sh", 2, "helper", "echo a", ("helper",)),
            TraceEvent(3000, "cmd", "test.sh", 3, "helper", "echo b", ("helper",)),
        ]
        db.insert_trace_events(conn, events)
        conn.commit()
        conn.close()

        output = generate(db_path)
        assert output.exists()
        content = output.read_text()
        assert "helper" in content


class TestTableReport:
    def make_full_db(self, tmp_path, name="test.db"):
        db_path = tmp_path / name
        conn = db.create_db(db_path)
        db.insert_metadata(
            conn,
            {
                "script": "/tmp/test.sh",
                "start_time": "1000.0",
                "end_time": "1001.5",
                "exit_code": "0",
            },
        )
        return db_path, conn

    def test_print_report_with_populated_db(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path, conn = self.make_full_db(tmp_path)
        conn.commit()
        conn.close()

        print_report(db_path)
        captured = capsys.readouterr()
        assert "Script: /tmp/test.sh" in captured.out
        assert "Total wall time:" in captured.out

    def test_print_report_shows_exit_code(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path, conn = self.make_full_db(tmp_path)
        conn.commit()
        conn.close()

        print_report(db_path)
        captured = capsys.readouterr()
        assert "Exit code: 0" in captured.out

    def test_report_prefers_monotonic_duration(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path, conn = self.make_full_db(tmp_path)
        db.insert_metadata(conn, {"duration_ns": "2500000"})
        conn.commit()
        conn.close()
        print_report(db_path)
        assert "Total wall time: 2.5ms" in capsys.readouterr().out

    def test_print_report_truncates_long_function_names(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path, conn = self.make_full_db(tmp_path)
        long_name = "a_very_long_function_name_that_exceeds_the_limit"
        conn.execute(
            "INSERT INTO stats (function_name, source_file, call_count, total_time_us, min_time_us, max_time_us, mean_time_us) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (long_name, "/tmp/test.sh", 1, 5000, 5000, 5000, 5000),
        )
        conn.commit()
        conn.close()

        print_report(db_path)
        captured = capsys.readouterr()
        assert "..." in captured.out

    def test_print_report_empty_stats(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path = tmp_path / "empty.db"
        conn = db.create_db(db_path)
        db.insert_metadata(conn, {"script": "test.sh", "start_time": "0", "end_time": "1"})
        conn.commit()
        conn.close()

        print_report(db_path)
        captured = capsys.readouterr()
        assert "Script: test.sh" in captured.out
        assert "Exit code:" in captured.out

    def test_print_report_shows_line_stats(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path, conn = self.make_full_db(tmp_path)
        conn.execute(
            "INSERT INTO line_stats (source_file, line_number, command, hit_count, total_time_us, mean_time_us, max_time_us) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("/tmp/test.sh", 5, "sleep 1", 3, 3000000, 1000000, 1200000),
        )
        conn.commit()
        conn.close()

        print_report(db_path)
        out = capsys.readouterr().out
        assert "test.sh:5" in out
        assert "sleep 1" in out
        assert "3" in out

    def test_print_report_truncates_long_commands(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path, conn = self.make_full_db(tmp_path)
        long_cmd = "curl -s https://example.com/api/v1/very/long/endpoint/that/goes/on"
        conn.execute(
            "INSERT INTO line_stats (source_file, line_number, command, hit_count, total_time_us, mean_time_us, max_time_us) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("/tmp/test.sh", 10, long_cmd, 1, 5000, 5000, 5000),
        )
        conn.commit()
        conn.close()

        print_report(db_path)
        out = capsys.readouterr().out
        assert "..." in out

    def test_print_report_shows_shellcheck_findings(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path, conn = self.make_full_db(tmp_path)
        db.insert_shellcheck_findings(
            conn,
            [
                ShellcheckFinding("/tmp/test.sh", 3, 1, "warning", "SC2086", "Double quote to prevent globbing"),
            ],
        )
        conn.commit()
        conn.close()

        print_report(db_path)
        out = capsys.readouterr().out
        assert "ShellCheck" in out
        assert "SC2086" in out
        assert "Double quote" in out

    def test_print_report_shows_syscall_subprocess_activity(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path, conn = self.make_full_db(tmp_path)
        db.insert_trace_events(
            conn,
            [
                TraceEvent(1000, "cmd", "/tmp/test.sh", 1, "main", "curl http://example.com", ("main",)),
                TraceEvent(2000, "cmd", "/tmp/test.sh", 2, "main", "jq .name", ("main",)),
            ],
        )
        db.insert_syscall_events(
            conn,
            [
                SyscallEvent(1500, 100, "execve", "/usr/bin/curl", 500, "0"),
                SyscallEvent(2500, 101, "execve", "/usr/bin/jq", 300, "0"),
                SyscallEvent(2600, 101, "clone", "", 100, "102"),
            ],
        )
        conn.commit()
        conn.close()

        print_report(db_path)
        out = capsys.readouterr().out
        assert "Subprocess activity" in out
        assert "execve" in out
        assert "Commands spawning subprocesses" in out

    def test_print_report_shows_dtrace_analysis(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path, conn = self.make_full_db(tmp_path)
        db.insert_probe_events(
            conn,
            [
                ProbeEvent(1000, 99, "bash_cmd", "bash::command-entry", 500, "echo hello", "dtrace"),
                ProbeEvent(1500, 99, "bash_cmd", "bash::command-entry", 1200, "sleep 1", "dtrace"),
                ProbeEvent(2000, 99, "cpu", "profile:::profile-1001", 800, "curl", "dtrace"),
                ProbeEvent(3000, 99, "io", "syscall::write:entry", 300, "/tmp/out.log", "dtrace"),
                ProbeEvent(4000, 99, "exec", "proc:::exec-success", 2000, "/usr/bin/curl", "dtrace"),
            ],
        )
        conn.commit()
        conn.close()

        print_report(db_path)
        out = capsys.readouterr().out
        assert "Probe analysis" in out
        assert "Bash command executions" in out
        assert "curl" in out

    def test_print_report_no_timestamps(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path = tmp_path / "notime.db"
        conn = db.create_db(db_path)
        db.insert_metadata(conn, {"script": "test.sh"})
        conn.commit()
        conn.close()

        print_report(db_path)
        out = capsys.readouterr().out
        assert "Script: test.sh" in out
        assert "Total wall time" not in out

    def test_print_report_syscall_table_no_spawn_syscalls(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path, conn = self.make_full_db(tmp_path, "nosyscall.db")
        db.insert_syscall_events(
            conn,
            [
                SyscallEvent(1000, 100, "read", "/dev/null", 50, "0"),
                SyscallEvent(2000, 100, "write", "/tmp/out", 30, "1"),
            ],
        )
        conn.commit()
        conn.close()

        print_report(db_path)
        out = capsys.readouterr().out
        assert "Subprocess activity" not in out

    def test_print_report_syscall_spawn_but_no_cmd_events(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path, conn = self.make_full_db(tmp_path, "noevent.db")
        db.insert_syscall_events(
            conn,
            [
                SyscallEvent(1500, 100, "execve", "/usr/bin/ls", 500, "0"),
            ],
        )
        conn.commit()
        conn.close()

        print_report(db_path)
        out = capsys.readouterr().out
        assert "Subprocess activity" in out
        assert "execve" in out
        assert "Commands spawning" not in out

    def test_print_report_dtrace_table_empty(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path, conn = self.make_full_db(tmp_path, "dtrace_empty.db")
        conn.commit()
        conn.close()

        print_report(db_path)
        out = capsys.readouterr().out
        assert "Probe analysis" not in out

    def test_print_report_dtrace_no_cpu_io_exec(self, tmp_path, capsys):
        from bashthing.impl.report.table import print_report

        db_path, conn = self.make_full_db(tmp_path, "dtrace_partial.db")
        db.insert_probe_events(
            conn,
            [
                ProbeEvent(1000, 99, "bash_cmd", "bash::command-entry", 500, "echo hello", "dtrace"),
            ],
        )
        conn.commit()
        conn.close()

        print_report(db_path)
        out = capsys.readouterr().out
        assert "Probe analysis" in out
        assert "Bash command executions" in out
        assert "Top subprocesses by CPU" not in out
        assert "I/O hotspots" not in out
        assert "Subprocess spawn costs" not in out
