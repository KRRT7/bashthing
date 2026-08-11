"""End-to-end tests for bashthing CLI commands."""

import shutil
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

SAMPLE_SCRIPT = str(Path(__file__).parent / "sample.sh")


def runbashthing_cli(*args) -> subprocess.CompletedProcess:
    bashthing_bin = shutil.which("bashthing")
    assert bashthing_bin is not None, "bashthing CLI not found on PATH"
    return subprocess.run(
        [bashthing_bin, *args],
        capture_output=True,
        text=True,
        timeout=60,
    )


class TestProfile:
    def test_produces_sqlite_db(self, tmp_path):
        db_path = tmp_path / "trace.db"
        result = runbashthing_cli("profile", SAMPLE_SCRIPT, "-o", str(db_path), "--no-report")
        assert result.returncode == 0, result.stderr
        assert db_path.exists()

    def test_db_has_trace_events(self, tmp_path):
        db_path = tmp_path / "trace.db"
        runbashthing_cli("profile", SAMPLE_SCRIPT, "-o", str(db_path), "--no-report")
        conn = sqlite3.connect(str(db_path))
        count = conn.execute("SELECT COUNT(*) FROM trace_events").fetchone()[0]
        conn.close()
        assert count > 0

    def test_db_has_stats(self, tmp_path):
        db_path = tmp_path / "trace.db"
        runbashthing_cli("profile", SAMPLE_SCRIPT, "-o", str(db_path), "--no-report")
        conn = sqlite3.connect(str(db_path))
        count = conn.execute("SELECT COUNT(*) FROM stats").fetchone()[0]
        conn.close()
        assert count > 0

    def test_db_has_metadata(self, tmp_path):
        db_path = tmp_path / "trace.db"
        runbashthing_cli("profile", SAMPLE_SCRIPT, "-o", str(db_path), "--no-report")
        conn = sqlite3.connect(str(db_path))
        meta = dict(conn.execute("SELECT key, value FROM metadata").fetchall())
        conn.close()
        assert "script" in meta
        assert "start_time" in meta
        assert "end_time" in meta
        assert "exit_code" in meta

    def test_function_commands_are_not_duplicated_by_tracer(self, tmp_path):
        script = tmp_path / "functions.sh"
        script.write_text(
            "#!/usr/bin/env bash\n"
            "transform() { printf '%s' \"$1\" | tr '[:lower:]' '[:upper:]'; }\n"
            'for name in alice bob carol; do value="$(transform "$name")"; printf \'%s\\n\' "$value"; done\n'
        )
        db_path = tmp_path / "trace.db"

        result = runbashthing_cli("profile", str(script), "-o", str(db_path), "--no-report")

        assert result.returncode == 0, result.stderr
        with closing(sqlite3.connect(db_path)) as connection:
            tr_count = connection.execute(
                "SELECT COUNT(*) FROM trace_events WHERE event_type = 'cmd' AND command LIKE 'tr %'"
            ).fetchone()[0]
            function_stats = connection.execute(
                "SELECT call_count, total_time_us, mean_time_us FROM stats WHERE function_name = 'transform'"
            ).fetchone()
        assert tr_count == 3
        assert function_stats is not None
        calls, total, mean = function_stats
        assert calls == 3
        assert mean == total // calls

    def test_nonexistent_script_fails(self, tmp_path):
        result = runbashthing_cli(
            "profile", "/nonexistent/script.sh", "-o", str(tmp_path / "out.db"), "--no-report"
        )
        assert result.returncode != 0


class TestOptimize:
    def test_optimize_completes(self, tmp_path):
        result = runbashthing_cli("optimize", SAMPLE_SCRIPT, "-n", "1", "-o", str(tmp_path / "opt"))
        assert result.returncode == 0, result.stderr
        assert "Profile report" in result.stdout or "Profiling" in result.stdout


class TestLint:
    def test_lint_runs_without_error(self):
        result = runbashthing_cli("lint", SAMPLE_SCRIPT)
        # Lint may or may not find issues; it should not crash
        assert result.returncode == 0, result.stderr


class TestCompare:
    def test_compare_two_dbs(self, tmp_path):
        db1 = tmp_path / "base.db"
        db2 = tmp_path / "opt.db"
        runbashthing_cli("profile", SAMPLE_SCRIPT, "-o", str(db1), "--no-report")
        runbashthing_cli("profile", SAMPLE_SCRIPT, "-o", str(db2), "--no-report")
        result = runbashthing_cli("compare", str(db1), str(db2))
        assert result.returncode == 0, result.stderr
        assert "Comparison" in result.stdout or "Baseline" in result.stdout or "base" in result.stdout.lower()


class TestFlamegraph:
    def test_flamegraph_produces_svg(self, tmp_path):
        db_path = tmp_path / "trace.db"
        svg_path = tmp_path / "flame.svg"
        runbashthing_cli("profile", SAMPLE_SCRIPT, "-o", str(db_path), "--no-report")
        result = runbashthing_cli("flamegraph", str(db_path), "-o", str(svg_path))
        assert result.returncode == 0, result.stderr
        assert svg_path.exists()
        content = svg_path.read_text()
        assert "<svg" in content
