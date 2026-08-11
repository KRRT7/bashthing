"""bashthing optimize — single command that profiles, analyzes, generates flamegraph, and reports."""

import concurrent.futures
import os
import re
import sqlite3
import sys
import tempfile
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path

from bashthing.api.v0.models import BackendName, ProfileConfig, ShellcheckFinding
from bashthing.impl import profiler
from bashthing.impl.backends import shellcheck
from bashthing.impl.report import flamegraph, table
from bashthing.impl.util import fmt_us

COMMAND_SUBSTITUTION = re.compile(r"\$\((?!\()")


@dataclass(frozen=True)
class AggregateProfile:
    """Structured cross-profile statistics, independent of console rendering."""

    wall_times_ms: tuple[float, ...]
    function_totals_us: dict[tuple[str, str], tuple[int, ...]]
    profile_count: int


@dataclass(frozen=True)
class OptimizationSuggestions:
    """Structured suggestions produced from trace and lint evidence."""

    items: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class WorkerConfig:
    script: str
    arguments: tuple[str, ...]
    database: Path
    backends: frozenset[BackendName]
    input_data: bytes | None
    overwrite: bool


def profile_single(profile_config: WorkerConfig) -> Path:
    """Worker function for parallel profiles."""
    config = ProfileConfig(
        script=profile_config.script,
        args=list(profile_config.arguments),
        output_db=profile_config.database,
        enabled_backends=profile_config.backends,
        overwrite=profile_config.overwrite,
        quiet=True,
        input_data=profile_config.input_data,
    )
    return profiler.profile(config).database


def optimize(
    script: str,
    args: list[str],
    output_dir: Path | None = None,
    runs: int = 5,
    input_data: bytes | None = None,
    overwrite: bool = False,
) -> None:
    """Run the full optimization pipeline in a single pass:

    1. Lint (ShellCheck static analysis)
    2. Profile N times for statistical confidence
    3. Generate per-line report
    4. Generate flamegraph
    5. Print optimization suggestions based on findings
    """
    script_path = Path(script).resolve()
    if not script_path.exists():
        print(f"bashthing: script not found: {script}", file=sys.stderr)
        sys.exit(1)
    if runs <= 0:
        raise ValueError("runs must be greater than zero")

    if output_dir is None:
        output_dir = Path(tempfile.mkdtemp(prefix="bashthing-"))
    output_dir.mkdir(parents=True, exist_ok=True)

    lint_findings = run_static_analysis(script_path)
    trace_dbs = execute_profiles(script_path, args, output_dir, runs, input_data, overwrite)
    render_optimization_results(script_path, output_dir, trace_dbs, lint_findings)


def run_static_analysis(script_path: Path) -> list[ShellcheckFinding]:
    print(f"[1/4] Static analysis ({script_path.name})")
    print("-" * 60)
    if not shellcheck.is_available():
        print("  shellcheck not installed, skipping.\n")
        return []
    findings = shellcheck.run(str(script_path))
    if not findings:
        print("  No performance anti-patterns found.")
    for source, line, _, _, code, message in findings:
        location = f"{Path(source).name}:{line}"
        print(f"  {location:<25} [{code}] {message}")
    print()
    return findings


def execute_profiles(
    script_path: Path,
    arguments: list[str],
    output_dir: Path,
    runs: int,
    input_data: bytes | None,
    overwrite: bool,
) -> list[Path]:
    print(f"[2/4] Profiling ({runs} profile{'s' if runs > 1 else ''})")
    print("-" * 60)
    backends = profiler.available_backends()
    workers = [
        WorkerConfig(
            str(script_path),
            tuple(arguments),
            output_dir / f"{script_path.stem}-profile{i + 1}.db",
            backends,
            input_data,
            overwrite,
        )
        for i in range(runs)
    ]
    completed: dict[int, Path] = {}
    if runs == 1:
        completed[0] = profile_single(workers[0])
        print("  Profile 1/1 complete")
    else:
        max_workers = min(runs, os.cpu_count() or 4)
        with concurrent.futures.ProcessPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(profile_single, worker): i for i, worker in enumerate(workers)}
            for future in concurrent.futures.as_completed(futures):
                i = futures[future]
                completed[i] = future.result()
                sys.stdout.write(f"  Profile {i + 1}/{runs} complete\n")
    print()
    return [completed[index] for index in sorted(completed)]


def render_optimization_results(
    script_path: Path, output_dir: Path, trace_dbs: list[Path], lint_findings: list[ShellcheckFinding]
) -> None:
    primary_db = trace_dbs[0]
    print("[3/4] Profile report (aggregated across profiles)")
    print("-" * 60)
    print_aggregate_report(trace_dbs)
    print()
    print("Detailed per-line report (profile 1):")
    print("-" * 60)
    table.print_report(primary_db)

    svg_path = output_dir / f"{script_path.stem}-flamegraph.svg"
    try:
        flamegraph.generate(primary_db, svg_path)
        print(f"[4/4] Flamegraph: {svg_path}")
    except ValueError as e:
        print(f"[4/4] Flamegraph: skipped ({e})")
    print()

    print("=" * 60)
    print("OPTIMIZATION SUMMARY")
    print("=" * 60)
    print_suggestions(primary_db, lint_findings)
    print()
    print(f"Output directory: {output_dir}")
    if len(trace_dbs) > 1:
        print(f"Trace databases: {len(trace_dbs)} profiles saved for comparison")
        print(f"  Compare profiles: bashthing compare {trace_dbs[0]} {trace_dbs[-1]}")


def print_aggregate_report(trace_dbs: list[Path]) -> None:
    """Aggregate timing across all trace databases and print min/mean/p95/max stats."""
    profile = analyze_profiles(trace_dbs)
    wall_times = list(profile.wall_times_ms)
    func_totals = {key: list(values) for key, values in profile.function_totals_us.items()}
    n = profile.profile_count

    # Wall time summary
    if wall_times:
        wall_times.sort()
        p95_idx = min(int(len(wall_times) * 0.95), len(wall_times) - 1)
        print(f"  Wall time ({n} profiles):")
        print(f"    Min: {min(wall_times):.1f}ms")
        print(f"    Mean: {sum(wall_times) / len(wall_times):.1f}ms")
        print(f"    P95: {wall_times[p95_idx]:.1f}ms")
        print(f"    Max: {max(wall_times):.1f}ms")
        print()

    if func_totals:
        print_function_totals(func_totals)


def analyze_profiles(trace_dbs: list[Path]) -> AggregateProfile:
    """Read databases and return aggregate data without producing output."""
    wall_times: list[float] = []
    # (func, source) -> list of total_time_us across profiles
    func_totals: dict[tuple[str, str], list[int]] = {}

    for db_path in trace_dbs:
        with closing(sqlite3.connect(db_path)) as conn:
            meta = dict(conn.execute("SELECT key, value FROM metadata").fetchall())
            if meta.get("duration_ns"):
                wall_times.append(int(meta["duration_ns"]) / 1_000_000)
            elif meta.get("start_time") and meta.get("end_time"):
                wall_ms = (float(meta["end_time"]) - float(meta["start_time"])) * 1000
                wall_times.append(wall_ms)
            stats = conn.execute("SELECT function_name, source_file, total_time_us FROM stats").fetchall()
            for func, source, total_us in stats:
                key = (func, source or "")
                func_totals.setdefault(key, []).append(total_us)

    return AggregateProfile(
        tuple(wall_times),
        {key: tuple(values) for key, values in func_totals.items()},
        len(trace_dbs),
    )


def print_function_totals(func_totals: dict[tuple[str, str], list[int]]) -> None:
    print(f"  {'Function':<30} {'Profiles':>8} {'Min':>10} {'Mean':>10} {'P95':>10} {'Max':>10}")
    print(f"  {'-' * 30} {'--------':>8} {'-' * 10} {'-' * 10} {'-' * 10} {'-' * 10}")

    # Sort by mean total time descending
    sorted_funcs = sorted(func_totals.items(), key=lambda x: sum(x[1]) / len(x[1]), reverse=True)

    for (func, source), totals in sorted_funcs[:15]:
        totals_sorted = sorted(totals)
        p95_idx = min(int(len(totals_sorted) * 0.95), len(totals_sorted) - 1)
        mean_us = sum(totals_sorted) // len(totals_sorted)
        src_short = Path(source).name if source else "?"
        label = f"{func} ({src_short})"
        if len(label) > 29:
            label = label[:26] + "..."
        print(
            f"  {label:<30} {len(totals):>8} "
            f"{fmt_us(min(totals_sorted)):>10} {fmt_us(mean_us):>10} "
            f"{fmt_us(totals_sorted[p95_idx]):>10} {fmt_us(max(totals_sorted)):>10}"
        )
    print()


def print_suggestions(db_path: Path, lint_findings: list[ShellcheckFinding]) -> None:
    """Analyze profile data and print actionable optimization suggestions."""
    suggestions = analyze_suggestions(db_path, lint_findings).items
    if suggestions:
        print()
        print("Suggestions:")
        for i, suggestion in enumerate(suggestions, 1):
            print(f"  {i}. {suggestion}")
    else:
        print()
        print("  No obvious optimization opportunities found.")
        print("  Consider: reducing external process spawns, caching repeated computations,")
        print("  or backgrounding non-blocking operations.")


def analyze_suggestions(db_path: Path, lint_findings: list[ShellcheckFinding]) -> OptimizationSuggestions:
    """Return actionable suggestions without producing console output."""

    with closing(sqlite3.connect(db_path)) as conn:
        hotspots = conn.execute(
            "SELECT command, source_file, line_number, COUNT(*) as hits "
            "FROM trace_events WHERE event_type = 'cmd' "
            "GROUP BY command ORDER BY hits DESC LIMIT 10"
        ).fetchall()
        stats = conn.execute(
            "SELECT function_name, total_time_us, call_count, mean_time_us "
            "FROM stats ORDER BY total_time_us DESC LIMIT 5"
        ).fetchall()

    suggestions = []

    # Check for expensive external commands
    expensive_cmds = {
        "jq",
        "sed",
        "awk",
        "grep",
        "curl",
        "wget",
        "find",
        "sort",
        "date",
    }
    for cmd, _, line, hits in hotspots:
        first_word = cmd.split()[0] if cmd else ""
        if first_word in expensive_cmds and hits > 1:
            suggestions.append(
                f"Line {line}: `{first_word}` called {hits}x — consider combining into a single invocation"
            )
        if first_word == "source" and hits > 1:
            suggestions.append(f"Line {line}: `source` called {hits}x — sourcing files is expensive, consider inlining")

    # Check for process spawns (command substitutions)
    for cmd, _, line, hits in hotspots:
        if COMMAND_SUBSTITUTION.search(cmd) and hits > 2:
            suggestions.append(f"Line {line}: Command substitution `$(...)` called {hits}x — each spawns a subshell")

    # Check for slow functions
    for func, total_us, calls, mean_us in stats:
        if mean_us > 10_000:  # >10ms per call
            mean_ms = mean_us / 1000
            total_ms = total_us / 1000
            suggestions.append(
                f"Function `{func}`: {mean_ms:.1f}ms mean per call ({calls} calls, {total_ms:.1f}ms total)"
            )

    # Add ShellCheck findings as suggestions
    for _, line, _, _, code, message in lint_findings[:5]:
        suggestions.append(f"Line {line}: [{code}] {message}")

    return OptimizationSuggestions(tuple(suggestions))
