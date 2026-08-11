"""Shared utilities for bashthing."""

import shutil


def fmt_us(us: int) -> str:
    """Format microseconds into a human-readable string."""
    if us < 1000:
        return f"{us}µs"
    elif us < 1_000_000:
        return f"{us / 1000:.1f}ms"
    else:
        return f"{us / 1_000_000:.2f}s"


def which(cmd: str) -> str | None:
    return shutil.which(cmd)
