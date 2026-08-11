"""bashthing command-line interface."""

import argparse
import os
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

from bashthing.api.v0.errors import BashthingError, ConfigurationError
from bashthing.api.v0.models import BackendName, ProfileConfig
from bashthing.impl import optimize as optimize_mod
from bashthing.impl import profiler
from bashthing.impl.backends import shellcheck
from bashthing.impl.report import compare, flamegraph, table


def read_input(input_arg: str | None) -> bytes | None:
    """Read input data from a path or stdin when ``input_arg`` is ``-``."""
    if input_arg is None:
        return None
    if input_arg == "-":
        return sys.stdin.buffer.read()
    path = Path(input_arg)
    if not path.exists():
        print(f"bashthing: input file not found: {input_arg}", file=sys.stderr)
        raise SystemExit(1)
    return path.read_bytes()


def main() -> None:
    """Run the CLI and translate domain failures to concise diagnostics."""
    try:
        dispatch()
    except (BashthingError, FileNotFoundError, ValueError) as error:
        print(f"bashthing: {error}", file=sys.stderr)
        raise SystemExit(1) from error


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bashthing", description="Deterministic profiler for bash scripts")
    commands = parser.add_subparsers(dest="command", required=True)

    optimize_parser = commands.add_parser("optimize", help="Lint, profile, graph, and suggest optimizations")
    optimize_parser.add_argument("script", help="Path to the bash script to optimize")
    optimize_parser.add_argument("args", nargs="*", help="Arguments passed to the script")
    optimize_parser.add_argument("-o", "--output-dir", help="Output directory")
    optimize_parser.add_argument("-n", "--runs", type=int, default=5, help="Profiling runs (default: 5)")
    optimize_parser.add_argument("--force", action="store_true", help="Replace existing profile databases")
    add_input_argument(optimize_parser)

    profile_parser = commands.add_parser("profile", help="Profile a bash script")
    profile_parser.add_argument("script", help="Path to the bash script to profile")
    profile_parser.add_argument("args", nargs="*", help="Arguments passed to the script")
    profile_parser.add_argument("-o", "--output", help="Output database path")
    profile_parser.add_argument(
        "--backend",
        action="append",
        type=BackendName,
        choices=list(BackendName),
        default=[],
        metavar="NAME",
        help="Enable a backend; repeat for multiple backends",
    )
    profile_parser.add_argument("--all", action="store_true", help="Enable every currently usable backend")
    profile_parser.add_argument("--force", action="store_true", help="Atomically replace an existing output database")
    profile_parser.add_argument("--no-report", action="store_true", help="Skip the report")
    add_input_argument(profile_parser)

    report_parser = commands.add_parser("report", help="Show a saved trace")
    report_parser.add_argument("db", help="Trace database")
    report_parser.add_argument("-n", "--top", type=int, default=20, help="Number of entries")
    flamegraph_parser = commands.add_parser("flamegraph", help="Generate an SVG flamegraph")
    flamegraph_parser.add_argument("db", help="Trace database")
    flamegraph_parser.add_argument("-o", "--output", help="Output SVG path")
    compare_parser = commands.add_parser("compare", help="Compare two traces")
    compare_parser.add_argument("base", help="Baseline trace database")
    compare_parser.add_argument("optimized", help="Optimized trace database")
    lint_parser = commands.add_parser("lint", help="Run performance-focused ShellCheck analysis")
    lint_parser.add_argument("script", help="Bash script")
    return parser


def add_input_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-i", "--input", metavar="FILE", help="Script stdin; use '-' for this process's stdin")


def dispatch() -> None:
    arguments = build_parser().parse_args()
    handlers: dict[str, Callable[[argparse.Namespace], None]] = {
        "optimize": handle_optimize,
        "profile": handle_profile,
        "report": handle_report,
        "flamegraph": handle_flamegraph,
        "compare": handle_compare,
        "lint": handle_lint,
    }
    handlers[arguments.command](arguments)


def handle_optimize(arguments: argparse.Namespace) -> None:
    if arguments.runs <= 0:
        raise ConfigurationError("runs must be greater than zero")
    optimize_mod.optimize(
        script=arguments.script,
        args=arguments.args,
        output_dir=Path(arguments.output_dir) if arguments.output_dir else None,
        runs=arguments.runs,
        input_data=read_input(arguments.input),
        overwrite=arguments.force,
    )


def handle_profile(arguments: argparse.Namespace) -> None:
    if arguments.output:
        output = Path(arguments.output)
    else:
        descriptor, name = tempfile.mkstemp(suffix=".bashthing.db")
        os.close(descriptor)
        output = Path(name)
        output.unlink()
    if arguments.all:
        inventory = profiler.backend_inventory()
        enabled = frozenset(name for name, reason in inventory.items() if reason is None)
        for name, reason in inventory.items():
            if reason is not None:
                print(f"bashthing: --all skipping {name}: {reason}", file=sys.stderr)
    else:
        enabled = frozenset(arguments.backend)
    result = profiler.profile(
        ProfileConfig(
            script=arguments.script,
            args=arguments.args,
            output_db=output,
            enabled_backends=enabled,
            overwrite=arguments.force,
            input_data=read_input(arguments.input),
        )
    )
    if not arguments.no_report:
        print()
        table.print_report(result.database)
    print(f"Trace saved to: {result.database}")
    if result.exit_code:
        raise SystemExit(result.exit_code)


def handle_report(arguments: argparse.Namespace) -> None:
    table.print_report(Path(arguments.db), top_n=arguments.top)


def handle_flamegraph(arguments: argparse.Namespace) -> None:
    result = flamegraph.generate(Path(arguments.db), Path(arguments.output) if arguments.output else None)
    print(f"Flamegraph written to: {result}")


def handle_compare(arguments: argparse.Namespace) -> None:
    compare.compare(Path(arguments.base), Path(arguments.optimized))


def handle_lint(arguments: argparse.Namespace) -> None:
    if not shellcheck.is_available():
        print("bashthing: shellcheck not found. Install with: brew install shellcheck", file=sys.stderr)
        raise SystemExit(1)
    findings = shellcheck.run(arguments.script)
    if not findings:
        print("No performance issues found.")
        return
    print(f"Found {len(findings)} performance issue(s):\n")
    for source, line, column, _, code, message in findings:
        location = f"{Path(source).name}:{line}:{column}"
        print(f"  {location:<30} [{code}] {message}")
