"""Console and markdown report generation from trace databases."""

import builtins
import sqlite3
from contextlib import closing
from io import StringIO
from pathlib import Path
from typing import Protocol

from bashthing.impl.util import fmt_us


class Emitter(Protocol):
    def __call__(self, *values: object) -> None: ...


def print_report(db_path: Path, top_n: int = 20) -> None:
    """Print a formatted profiling report to stdout."""
    builtins.print(render_report(db_path, top_n), end="")


def render_report(db_path: Path, top_n: int = 20) -> str:
    """Render a report to text without writing to process-global stdout."""
    output = StringIO()
    render_report_to_stream(db_path, output, top_n)
    return output.getvalue()


def render_report_to_stream(db_path: Path, output: StringIO, top_n: int) -> None:
    def emit(*values: object) -> None:
        builtins.print(*values, file=output)

    with closing(sqlite3.connect(db_path)) as conn:
        print_metadata(conn, emit)
        print_function_stats(conn, emit, top_n)
        print_line_stats(conn, emit, top_n)
        print_shellcheck_findings(conn, emit)
        print_syscall_report(conn, emit, top_n)
        if conn.execute("SELECT COUNT(*) FROM probe_events").fetchone()[0]:
            print_probe_report(conn, emit, top_n)


def print_metadata(conn: sqlite3.Connection, emit: Emitter) -> None:
    meta = dict(conn.execute("SELECT key, value FROM metadata").fetchall())
    emit(f"Script: {meta.get('script', '?')}")
    if meta.get("duration_ns"):
        emit(f"Total wall time: {int(meta['duration_ns']) / 1_000_000:.1f}ms")
    elif meta.get("start_time") and meta.get("end_time"):
        total = float(meta["end_time"]) - float(meta["start_time"])
        emit(f"Total wall time: {total * 1000:.1f}ms")
    emit(f"Exit code: {meta.get('exit_code', '?')}")
    emit()


def print_function_stats(conn: sqlite3.Connection, emit: Emitter, top_n: int) -> None:
    stats = conn.execute(
        "SELECT function_name, source_file, call_count, total_time_us, self_time_us, "
        "min_time_us, max_time_us, mean_time_us "
        "FROM stats ORDER BY self_time_us DESC LIMIT ?",
        (top_n,),
    ).fetchall()

    if stats:
        emit(f"{'Function':<30} {'Calls':>6} {'Self':>10} {'Total':>10} {'Mean':>10} {'Min':>10} {'Max':>10}")
        emit("-" * 90)
        for func, source, calls, total, self_t, min_t, max_t, mean_t in stats:
            src_short = Path(source).name if source else "?"
            label = f"{func} ({src_short})"
            if len(label) > 29:
                label = label[:26] + "..."
            self_str = fmt_us(self_t) if self_t is not None else "-"
            row = f"{label:<30} {calls:>6} {self_str:>10} {fmt_us(total):>10} {fmt_us(mean_t):>10}"
            row += f" {fmt_us(min_t):>10} {fmt_us(max_t):>10}"
            emit(row)
        emit()


def print_line_stats(conn: sqlite3.Connection, emit: Emitter, top_n: int) -> None:
    line_stats = conn.execute(
        "SELECT source_file, line_number, command, hit_count, total_time_us, mean_time_us, max_time_us "
        "FROM line_stats ORDER BY total_time_us DESC LIMIT ?",
        (top_n,),
    ).fetchall()

    if line_stats:
        emit(f"{'Source:Line':<30} {'Hits':>6} {'Total':>10} {'Mean':>10} {'Max':>10}  {'Command'}")
        emit("-" * 100)
        for source, line, cmd, hits, total, mean, max_t in line_stats:
            src_short = f"{Path(source).name}:{line}"
            cmd_short = (cmd[:35] + "...") if cmd and len(cmd) > 38 else (cmd or "")
            emit(f"{src_short:<30} {hits:>6} {fmt_us(total):>10} {fmt_us(mean):>10} {fmt_us(max_t):>10}  {cmd_short}")
        emit()


def print_shellcheck_findings(conn: sqlite3.Connection, emit: Emitter) -> None:
    findings = conn.execute("SELECT source_file, line_number, code, level, message FROM shellcheck_findings").fetchall()

    if findings:
        emit("ShellCheck performance findings:")
        emit("-" * 80)
        for source, line, code, _, message in findings:
            src_short = f"{Path(source).name}:{line}"
            emit(f"  {src_short:<30} [{code}] {message}")
        emit()


def print_syscall_report(conn: sqlite3.Connection, emit: Emitter, top_n: int) -> None:
    if not conn.execute("SELECT COUNT(*) FROM syscall_events").fetchone()[0]:
        return
    syscall_counts = conn.execute(
        "SELECT syscall, COUNT(*) FROM syscall_events "
        "WHERE syscall IN ('execve', 'clone', 'fork', 'vfork', 'clone3', 'posix_spawn') "
        "GROUP BY syscall ORDER BY COUNT(*) DESC"
    ).fetchall()
    if not syscall_counts:
        return
    emit("Subprocess activity (from strace):")
    emit("-" * 80)
    emit(f"  {'Syscall':<20} {'Count':>8}")
    emit(f"  {'-------':<20} {'-----':>8}")
    for syscall, count in syscall_counts:
        emit(f"  {syscall:<20} {count:>8}")
    emit()
    spawn_times = [
        row[0]
        for row in conn.execute(
            "SELECT timestamp_us FROM syscall_events "
            "WHERE syscall IN ('execve', 'clone', 'fork', 'vfork', 'clone3', 'posix_spawn') ORDER BY timestamp_us"
        )
    ]
    commands = conn.execute(
        "SELECT timestamp_us, source_file, line_number, command FROM trace_events "
        "WHERE event_type = 'cmd' ORDER BY timestamp_us"
    ).fetchall()
    correlations = correlate_spawns(spawn_times, commands)
    if correlations:
        emit("  Commands spawning subprocesses:")
        emit(f"  {'Source:Line':<30} {'Spawns':>8}  {'Command'}")
        emit(f"  {'-' * 30} {'------':>8}  {'-' * 35}")
        for (source, line_number, command), count in sorted(
            correlations.items(), key=lambda item: item[1], reverse=True
        )[:top_n]:
            location = f"{Path(source).name}:{line_number}" if source else "?:?"
            command_label = (command[:35] + "...") if len(command) > 38 else command
            emit(f"  {location:<30} {count:>8}  {command_label}")
        emit()


def correlate_spawns(
    spawn_times: list[int], commands: list[tuple[int, str | None, int, str | None]]
) -> dict[tuple[str, int, str], int]:
    correlations: dict[tuple[str, int, str], int] = {}
    command_index = 0
    for timestamp in spawn_times:
        while command_index < len(commands) - 1 and commands[command_index + 1][0] <= timestamp:
            command_index += 1
        if commands and commands[command_index][0] <= timestamp:
            _, source, line_number, command = commands[command_index]
            key = (source or "", line_number, command or "")
            correlations[key] = correlations.get(key, 0) + 1
    return correlations


def print_probe_report(conn: sqlite3.Connection, emit: Emitter, top_n: int = 20) -> None:
    """Print probe-derived findings: CPU attribution, I/O hotspots, subprocess spawn costs."""
    emit("Probe analysis:")
    emit("-" * 80)

    # Top commands by CPU time (bash_cmd events)
    bash_cmds = conn.execute(
        "SELECT COUNT(*) as cnt, SUM(duration_us) as total_us, "
        "AVG(duration_us) as avg_us, MAX(duration_us) as max_us "
        "FROM probe_events WHERE event_type = 'bash_cmd'"
    ).fetchone()

    if bash_cmds and bash_cmds[0] > 0:
        cnt, total_us, avg_us, max_us = bash_cmds
        emit(f"  Bash command executions: {cnt} calls, {fmt_us(int(total_us))} total")
        emit(f"    Mean: {fmt_us(int(avg_us))}, Max: {fmt_us(int(max_us))}")
        emit()

    # Per-process CPU attribution
    cpu_events = conn.execute(
        "SELECT detail, COUNT(*) as cnt, SUM(duration_us) as total_us "
        "FROM probe_events WHERE event_type = 'cpu' "
        "GROUP BY detail ORDER BY total_us DESC LIMIT ?",
        (top_n,),
    ).fetchall()

    if cpu_events:
        emit("  Top subprocesses by CPU time:")
        emit(f"  {'Process':<25} {'Count':>6} {'Total':>10}")
        emit(f"  {'-' * 25} {'-----':>6} {'-' * 10}")
        for detail, cnt, total_us in cpu_events:
            emit(f"  {detail:<25} {cnt:>6} {fmt_us(int(total_us)):>10}")
        emit()

    # I/O hotspots
    io_events = conn.execute(
        "SELECT probe, detail, COUNT(*) as cnt, SUM(duration_us) as total_us, "
        "AVG(duration_us) as avg_us "
        "FROM probe_events WHERE event_type = 'io' "
        "GROUP BY probe, detail ORDER BY total_us DESC LIMIT ?",
        (top_n,),
    ).fetchall()

    if io_events:
        emit("  I/O hotspots:")
        emit(f"  {'Operation':<15} {'Target':<30} {'Count':>6} {'Total':>10} {'Avg':>10}")
        emit(f"  {'-' * 15} {'-' * 30} {'-----':>6} {'-' * 10} {'-' * 10}")
        for probe, detail, cnt, total_us, avg_us in io_events:
            op = probe.split("::")[-1] if "::" in probe else probe
            detail_short = (detail[:28] + "..") if detail and len(detail) > 30 else (detail or "")
            emit(f"  {op:<15} {detail_short:<30} {cnt:>6} {fmt_us(int(total_us)):>10} {fmt_us(int(avg_us)):>10}")
        emit()

    # Subprocess spawn costs (exec events)
    exec_events = conn.execute(
        "SELECT detail, COUNT(*) as cnt, SUM(duration_us) as total_us, "
        "AVG(duration_us) as avg_us, MAX(duration_us) as max_us "
        "FROM probe_events WHERE event_type = 'exec' "
        "GROUP BY detail ORDER BY total_us DESC LIMIT ?",
        (top_n,),
    ).fetchall()

    if exec_events:
        emit("  Subprocess spawn costs (exec):")
        emit(f"  {'Detail':<35} {'Count':>6} {'Total':>10} {'Avg':>10} {'Max':>10}")
        emit(f"  {'-' * 35} {'-----':>6} {'-' * 10} {'-' * 10} {'-' * 10}")
        for detail, cnt, total_us, avg_us, max_us in exec_events:
            detail_short = (detail[:33] + "..") if detail and len(detail) > 35 else (detail or "")
            emit(
                f"  {detail_short:<35} {cnt:>6} {fmt_us(int(total_us)):>10} "
                f"{fmt_us(int(avg_us)):>10} {fmt_us(int(max_us)):>10}"
            )
        emit()
