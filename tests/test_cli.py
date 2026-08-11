"""Tests for bashthing CLI read_input and argument parsing."""

import runpy
import sys
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import pytest

from bashthing.api.v0.models import BackendName, ProfileResult
from bashthing.cli import main, read_input


class TestReadInput:
    def test_none_returns_none(self):
        assert read_input(None) is None

    def test_dash_reads_stdin(self):
        fake_stdin = BytesIO(b"hello from stdin")
        with patch.object(sys, "stdin", wraps=sys.stdin) as mock_stdin:
            mock_stdin.buffer = fake_stdin
            result = read_input("-")
        assert result == b"hello from stdin"

    def test_valid_file_returns_bytes(self, tmp_path):
        f = tmp_path / "data.txt"
        f.write_bytes(b"file content here")
        result = read_input(str(f))
        assert result == b"file content here"

    def test_empty_file_returns_empty_bytes(self, tmp_path):
        f = tmp_path / "empty.txt"
        f.write_bytes(b"")
        result = read_input(str(f))
        assert result == b""

    def test_nonexistent_file_exits(self, capsys):
        with pytest.raises(SystemExit) as exc_info:
            read_input("/no/such/file.txt")
        assert exc_info.value.code == 1
        captured = capsys.readouterr()
        assert "input file not found" in captured.err
        assert "/no/such/file.txt" in captured.err

    def test_binary_file_content(self, tmp_path):
        f = tmp_path / "binary.bin"
        data = bytes(range(256))
        f.write_bytes(data)
        result = read_input(str(f))
        assert result == data


class TestArgParser:
    def test_no_subcommand_exits(self):
        with patch("sys.argv", ["bashthing"]):
            with pytest.raises(SystemExit) as exc_info:
                main()
            assert exc_info.value.code == 2

    def test_profile_subcommand_requires_script(self):
        with patch("sys.argv", ["bashthing", "profile"]):
            with pytest.raises(SystemExit) as exc_info:
                main()
            assert exc_info.value.code == 2

    def test_run_subcommand_is_rejected(self):
        with patch("sys.argv", ["bashthing", "run", "script.sh"]):
            with pytest.raises(SystemExit) as exc_info:
                main()
            assert exc_info.value.code == 2

    def test_report_subcommand_requires_db(self):
        with patch("sys.argv", ["bashthing", "report"]):
            with pytest.raises(SystemExit) as exc_info:
                main()
            assert exc_info.value.code == 2

    def test_flamegraph_subcommand_requires_db(self):
        with patch("sys.argv", ["bashthing", "flamegraph"]):
            with pytest.raises(SystemExit) as exc_info:
                main()
            assert exc_info.value.code == 2

    def test_compare_subcommand_requires_two_args(self):
        with patch("sys.argv", ["bashthing", "compare", "base.db"]):
            with pytest.raises(SystemExit) as exc_info:
                main()
            assert exc_info.value.code == 2

    def test_lint_subcommand_requires_script(self):
        with patch("sys.argv", ["bashthing", "lint"]):
            with pytest.raises(SystemExit) as exc_info:
                main()
            assert exc_info.value.code == 2

    def test_optimize_subcommand_requires_script(self):
        with patch("sys.argv", ["bashthing", "optimize"]):
            with pytest.raises(SystemExit) as exc_info:
                main()
            assert exc_info.value.code == 2

    def test_profile_dispatches_to_profiler(self, tmp_path):
        script = tmp_path / "test.sh"
        script.write_text("#!/bin/bash\necho hi\n")
        script.chmod(0o755)
        db_out = tmp_path / "out.db"
        with patch("sys.argv", ["bashthing", "profile", str(script), "-o", str(db_out), "--no-report"]):
            with patch("bashthing.impl.profiler.profile", return_value=ProfileResult(db_out, 0)) as mock_profile:
                main()
        mock_profile.assert_called_once()
        config = mock_profile.call_args[0][0]
        assert config.script == str(script)
        assert config.output_db == db_out

    def test_profile_all_enables_usable_and_reports_unusable_backends(self, tmp_path, capsys):
        script = tmp_path / "test.sh"
        script.write_text("#!/bin/bash\n")
        script.chmod(0o755)
        db_out = tmp_path / "out.db"
        available = frozenset({BackendName.SYSCALLS, BackendName.PROBES})
        inventory = {
            BackendName.SHELLCHECK: "not installed or unsupported on this platform",
            BackendName.SYSCALLS: None,
            BackendName.EXECS: "requires elevated tracing permission",
            BackendName.PROBES: None,
        }
        with patch("sys.argv", ["bashthing", "profile", str(script), "-o", str(db_out), "--all", "--no-report"]):
            with patch("bashthing.impl.profiler.backend_inventory", return_value=inventory):
                with patch(
                    "bashthing.impl.profiler.profile", return_value=ProfileResult(db_out, 0)
                ) as mock_profile:
                    main()
        config = mock_profile.call_args[0][0]
        assert config.enabled_backends == available
        error = capsys.readouterr().err
        assert "--all skipping shellcheck: not installed" in error
        assert "--all skipping execs: requires elevated" in error

    def test_profile_repeatable_backend_option(self, tmp_path):
        script = tmp_path / "test.sh"
        script.write_text("#!/bin/bash\n")
        script.chmod(0o755)
        db_out = tmp_path / "out.db"
        argv = [
            "bashthing",
            "profile",
            str(script),
            "-o",
            str(db_out),
            "--backend",
            "shellcheck",
            "--backend",
            "execs",
            "--no-report",
        ]
        with patch("sys.argv", argv):
            with patch("bashthing.impl.profiler.profile", return_value=ProfileResult(db_out, 0)) as mock_profile:
                main()
        config = mock_profile.call_args[0][0]
        assert config.enabled_backends == frozenset({BackendName.SHELLCHECK, BackendName.EXECS})

    def test_lint_when_shellcheck_unavailable(self, capsys):
        with patch("sys.argv", ["bashthing", "lint", "test.sh"]):
            with patch("bashthing.impl.backends.shellcheck.is_available", return_value=False):
                with pytest.raises(SystemExit) as exc_info:
                    main()
        assert exc_info.value.code == 1
        assert "shellcheck not found" in capsys.readouterr().err

    def test_lint_no_findings(self, capsys):
        with patch("sys.argv", ["bashthing", "lint", "test.sh"]):
            with patch("bashthing.impl.backends.shellcheck.is_available", return_value=True):
                with patch("bashthing.impl.backends.shellcheck.run", return_value=[]):
                    main()
        assert "No performance issues found" in capsys.readouterr().out

    def test_lint_with_findings(self, capsys):
        findings = [("test.sh", 10, 1, "style", "SC2002", "Useless cat")]
        with patch("sys.argv", ["bashthing", "lint", "test.sh"]):
            with patch("bashthing.impl.backends.shellcheck.is_available", return_value=True):
                with patch("bashthing.impl.backends.shellcheck.run", return_value=findings):
                    main()
        out = capsys.readouterr().out
        assert "1 performance issue(s)" in out
        assert "SC2002" in out

    def test_profile_file_not_found_exits(self, tmp_path):
        with patch("sys.argv", ["bashthing", "profile", "/no/script.sh", "--no-report"]):
            with patch("bashthing.impl.profiler.profile", side_effect=FileNotFoundError("script not found")):
                with pytest.raises(SystemExit) as exc_info:
                    main()
        assert exc_info.value.code == 1

    def test_optimize_rejects_nonpositive_runs(self, tmp_path, capsys):
        with patch("sys.argv", ["bashthing", "optimize", str(tmp_path / "x.sh"), "-n", "0"]):
            with pytest.raises(SystemExit) as error:
                main()
        assert error.value.code == 1
        assert "runs must be greater than zero" in capsys.readouterr().err

    def test_profile_default_output_and_target_exit_status(self, tmp_path):
        generated = tmp_path / "generated.db"
        generated.write_text("")
        with (
            patch("sys.argv", ["bashthing", "profile", "script.sh", "--no-report"]),
            patch("bashthing.cli.tempfile.mkstemp", return_value=(10, str(generated))) as mock_mkstemp,
            patch("bashthing.cli.os.close"),
            patch("bashthing.cli.profiler.profile", return_value=ProfileResult(generated, 17)),
            pytest.raises(SystemExit) as error,
        ):
            main()
        mock_mkstemp.assert_called_once_with(suffix=".bashthing.db")
        assert error.value.code == 17
        assert not generated.exists()


class TestMainDispatch:
    def test_optimize_dispatches(self, tmp_path):
        script = tmp_path / "test.sh"
        script.write_text("#!/bin/bash\necho hi\n")
        with patch("sys.argv", ["bashthing", "optimize", str(script)]):
            with patch("bashthing.cli.optimize_mod.optimize") as mock_opt:
                main()
        mock_opt.assert_called_once()
        kwargs = mock_opt.call_args.kwargs
        assert kwargs["script"] == str(script)
        assert kwargs["args"] == []
        assert kwargs["output_dir"] is None
        assert kwargs["runs"] == 5
        assert kwargs["input_data"] is None
        assert kwargs["overwrite"] is False

    def test_optimize_with_options(self, tmp_path):
        script = tmp_path / "test.sh"
        script.write_text("#!/bin/bash\n")
        out_dir = tmp_path / "output"
        with patch("sys.argv", ["bashthing", "optimize", str(script), "-o", str(out_dir), "-n", "3"]):
            with patch("bashthing.cli.optimize_mod.optimize") as mock_opt:
                main()
        kwargs = mock_opt.call_args.kwargs
        assert kwargs["output_dir"] == Path(str(out_dir))
        assert kwargs["runs"] == 3

    def test_profile_prints_report_when_no_report_not_set(self, tmp_path, capsys):
        script = tmp_path / "test.sh"
        script.write_text("#!/bin/bash\n")
        script.chmod(0o755)
        db_out = tmp_path / "out.db"
        with patch("sys.argv", ["bashthing", "profile", str(script), "-o", str(db_out)]):
            with patch("bashthing.cli.profiler.profile", return_value=ProfileResult(db_out, 0)) as mock_profile:
                with patch("bashthing.cli.table.print_report") as mock_report:
                    main()
        mock_profile.assert_called_once()
        mock_report.assert_called_once_with(db_out)
        out = capsys.readouterr().out
        assert f"Trace saved to: {db_out}" in out

    def test_report_dispatches(self, tmp_path):
        db = tmp_path / "trace.db"
        db.write_text("")
        with patch("sys.argv", ["bashthing", "report", str(db)]):
            with patch("bashthing.cli.table.print_report") as mock_report:
                main()
        mock_report.assert_called_once_with(Path(str(db)), top_n=20)

    def test_report_with_top_n(self, tmp_path):
        db = tmp_path / "trace.db"
        db.write_text("")
        with patch("sys.argv", ["bashthing", "report", str(db), "-n", "5"]):
            with patch("bashthing.cli.table.print_report") as mock_report:
                main()
        mock_report.assert_called_once_with(Path(str(db)), top_n=5)

    def test_flamegraph_dispatches(self, tmp_path, capsys):
        db = tmp_path / "trace.db"
        db.write_text("")
        svg_out = tmp_path / "flame.svg"
        with patch("sys.argv", ["bashthing", "flamegraph", str(db), "-o", str(svg_out)]):
            with patch("bashthing.cli.flamegraph.generate", return_value=svg_out) as mock_fg:
                main()
        mock_fg.assert_called_once_with(Path(str(db)), Path(str(svg_out)))
        assert f"Flamegraph written to: {svg_out}" in capsys.readouterr().out

    def test_flamegraph_no_output_arg(self, tmp_path, capsys):
        db = tmp_path / "trace.db"
        db.write_text("")
        svg_result = tmp_path / "default.svg"
        with patch("sys.argv", ["bashthing", "flamegraph", str(db)]):
            with patch("bashthing.cli.flamegraph.generate", return_value=svg_result) as mock_fg:
                main()
        mock_fg.assert_called_once_with(Path(str(db)), None)
        assert f"Flamegraph written to: {svg_result}" in capsys.readouterr().out

    def test_compare_dispatches(self, tmp_path):
        base = tmp_path / "base.db"
        optimized = tmp_path / "opt.db"
        base.write_text("")
        optimized.write_text("")
        with patch("sys.argv", ["bashthing", "compare", str(base), str(optimized)]):
            with patch("bashthing.cli.compare.compare") as mock_cmp:
                main()
        mock_cmp.assert_called_once_with(Path(str(base)), Path(str(optimized)))

    def test_lint_shellcheck_unavailable(self, capsys):
        with patch("sys.argv", ["bashthing", "lint", "test.sh"]):
            with patch("bashthing.cli.shellcheck.is_available", return_value=False):
                with pytest.raises(SystemExit) as exc_info:
                    main()
        assert exc_info.value.code == 1
        assert "shellcheck not found" in capsys.readouterr().err

    def test_lint_shellcheck_no_findings(self, capsys):
        with patch("sys.argv", ["bashthing", "lint", "test.sh"]):
            with patch("bashthing.cli.shellcheck.is_available", return_value=True):
                with patch("bashthing.cli.shellcheck.run", return_value=[]):
                    main()
        assert "No performance issues found" in capsys.readouterr().out

    def test_lint_shellcheck_with_findings(self, capsys):
        findings = [("test.sh", 10, 1, "style", "SC2002", "Useless cat")]
        with patch("sys.argv", ["bashthing", "lint", "test.sh"]):
            with patch("bashthing.cli.shellcheck.is_available", return_value=True):
                with patch("bashthing.cli.shellcheck.run", return_value=findings):
                    main()
        out = capsys.readouterr().out
        assert "1 performance issue(s)" in out
        assert "SC2002" in out


def test_module_entry_point() -> None:
    with patch("bashthing.cli.main") as mock_main:
        runpy.run_module("bashthing", run_name="__main__")

    mock_main.assert_called_once_with()
