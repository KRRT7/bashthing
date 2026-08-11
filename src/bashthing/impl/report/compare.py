"""A/B comparison between two trace databases."""

import sqlite3
from contextlib import closing
from pathlib import Path

from bashthing.impl.util import fmt_us


def compare(base_db: Path, opt_db: Path) -> None:
    """Print a markdown comparison table between baseline and optimized traces."""
    with closing(sqlite3.connect(base_db)) as base_conn, closing(sqlite3.connect(opt_db)) as opt_conn:
        print_comparison(base_conn, opt_conn)


def print_comparison(base_conn: sqlite3.Connection, opt_conn: sqlite3.Connection) -> None:
    base_meta = dict(base_conn.execute("SELECT key, value FROM metadata").fetchall())
    opt_meta = dict(opt_conn.execute("SELECT key, value FROM metadata").fetchall())

    base_wall = wall_time(base_meta)
    opt_wall = wall_time(opt_meta)

    print("## A/B Comparison")
    print()
    print("| Metric | Baseline | Optimized | Speedup |")
    print("|--------|----------|-----------|---------|")
    if base_wall and opt_wall:
        speedup = base_wall / opt_wall if opt_wall > 0 else float("inf")
        print(f"| Wall time | {fmt_seconds(base_wall)} | {fmt_seconds(opt_wall)} | **{speedup:.1f}x** |")
    print()

    # Per-function comparison
    base_stats = get_stats(base_conn)
    opt_stats = get_stats(opt_conn)

    all_funcs = set(base_stats.keys()) | set(opt_stats.keys())
    if all_funcs:
        print("### Per-function breakdown")
        print()
        print("| Function | Base (total) | Opt (total) | Base (mean) | Opt (mean) | Speedup |")
        print("|----------|-------------|-------------|-------------|------------|---------|")

        rows = []
        for func in all_funcs:
            b = base_stats.get(func, (0, 0, 0))
            o = opt_stats.get(func, (0, 0, 0))
            b_total, _, b_mean = b
            o_total, _, o_mean = o
            speedup = b_mean / o_mean if o_mean > 0 else 0
            rows.append((func, b_total, o_total, b_mean, o_mean, speedup))

        rows.sort(key=lambda r: r[1], reverse=True)
        for func, b_total, o_total, b_mean, o_mean, speedup in rows[:20]:
            sp = f"**{speedup:.1f}x**" if speedup > 1 else f"{speedup:.1f}x"
            print(f"| {func} | {fmt_us(b_total)} | {fmt_us(o_total)} | {fmt_us(b_mean)} | {fmt_us(o_mean)} | {sp} |")
        print()

    # Event count comparison
    base_count = base_conn.execute("SELECT COUNT(*) FROM trace_events").fetchone()[0]
    opt_count = opt_conn.execute("SELECT COUNT(*) FROM trace_events").fetchone()[0]
    print(f"Trace events: {base_count} (base) → {opt_count} (opt)")


def wall_time(meta: dict[str, str]) -> float | None:
    if meta.get("duration_ns"):
        return int(meta["duration_ns"]) / 1_000_000_000
    start = meta.get("start_time")
    end = meta.get("end_time")
    if start and end:
        return float(end) - float(start)
    return None


def get_stats(conn: sqlite3.Connection) -> dict[str, tuple[int, int, int]]:
    """Get stats keyed by source and function, preserving same-named functions."""
    rows = conn.execute(
        "SELECT function_name, source_file, total_time_us, call_count, mean_time_us FROM stats"
    ).fetchall()
    return {f"{row[0]} ({Path(row[1]).name if row[1] else '?'})": (row[2], row[3], row[4]) for row in rows}


def fmt_seconds(seconds: float) -> str:
    return fmt_us(int(seconds * 1_000_000))
