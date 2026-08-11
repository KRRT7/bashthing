"""SQLite schema and write logic for bashthing traces."""

import sqlite3
from collections.abc import Iterable
from contextlib import AbstractContextManager
from json import dumps
from pathlib import Path
from types import TracebackType
from typing import Self

from bashthing.api.v0.models import ExecEvent, ProbeEvent, ShellcheckFinding, SyscallEvent, TraceEvent

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS trace_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_us INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    source_file TEXT,
    line_number INTEGER,
    function_name TEXT,
    command TEXT,
    call_stack TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS syscall_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_us INTEGER NOT NULL,
    pid INTEGER,
    syscall TEXT,
    args TEXT,
    duration_us INTEGER,
    result TEXT
);

CREATE TABLE IF NOT EXISTS exec_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_us INTEGER NOT NULL,
    pid INTEGER,
    ppid INTEGER,
    command TEXT,
    args TEXT
);

CREATE TABLE IF NOT EXISTS shellcheck_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_file TEXT,
    line_number INTEGER,
    column_number INTEGER,
    level TEXT,
    code TEXT,
    message TEXT
);

CREATE TABLE IF NOT EXISTS stats (
    function_name TEXT,
    source_file TEXT,
    call_count INTEGER,
    total_time_us INTEGER,
    self_time_us INTEGER,
    min_time_us INTEGER,
    max_time_us INTEGER,
    mean_time_us INTEGER,
    PRIMARY KEY (function_name, source_file)
);

CREATE TABLE IF NOT EXISTS line_stats (
    source_file TEXT,
    line_number INTEGER,
    command TEXT,
    hit_count INTEGER,
    total_time_us INTEGER,
    mean_time_us INTEGER,
    max_time_us INTEGER,
    PRIMARY KEY (source_file, line_number, command)
);

CREATE TABLE IF NOT EXISTS probe_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_us INTEGER NOT NULL,
    pid INTEGER,
    event_type TEXT,
    probe TEXT,
    duration_us INTEGER,
    detail TEXT,
    backend TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_trace_ts ON trace_events(timestamp_us);
CREATE INDEX IF NOT EXISTS idx_trace_source ON trace_events(source_file, line_number);
CREATE INDEX IF NOT EXISTS idx_syscall_ts ON syscall_events(timestamp_us);
CREATE INDEX IF NOT EXISTS idx_exec_ts ON exec_events(timestamp_us);
CREATE INDEX IF NOT EXISTS idx_probe_ts ON probe_events(timestamp_us);
CREATE INDEX IF NOT EXISTS idx_probe_type ON probe_events(event_type);
CREATE INDEX IF NOT EXISTS idx_probe_backend ON probe_events(backend);
"""


class DatabaseVersionError(RuntimeError):
    """Raised when a trace database is newer than this bashthing build."""


def schema_version(conn: sqlite3.Connection) -> int:
    """Return the schema version stored in a SQLite connection."""
    return int(conn.execute("PRAGMA user_version").fetchone()[0])


def initialize_schema(conn: sqlite3.Connection) -> None:
    """Create or validate the first-release schema."""
    current_version = schema_version(conn)
    if current_version == SCHEMA_VERSION:
        return
    if current_version != 0:
        raise DatabaseVersionError(f"database schema {current_version} is unsupported; expected {SCHEMA_VERSION}")
    user_tables = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    ).fetchone()
    if user_tables is not None:
        raise DatabaseVersionError("unversioned databases are unsupported")
    try:
        conn.executescript(f"BEGIN IMMEDIATE;\n{SCHEMA}\nPRAGMA user_version={SCHEMA_VERSION};\nCOMMIT;")
    except sqlite3.Error:
        conn.rollback()
        raise


def create_db(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=OFF")
        initialize_schema(conn)
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn
    except Exception:
        conn.close()
        raise


class TraceDatabase(AbstractContextManager["TraceDatabase"]):
    """Context-managed access to a validated trace database."""

    def __init__(self, path: Path, *, create: bool = False) -> None:
        self.path = path
        self.connection = create_db(path) if create else sqlite3.connect(path)
        try:
            initialize_schema(self.connection)
        except Exception:
            self.connection.close()
            raise

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if exc_type is None:
            self.connection.commit()
        else:
            self.connection.rollback()
        self.connection.close()


def insert_metadata(conn: sqlite3.Connection, data: dict[str, str]) -> None:
    conn.executemany(
        "INSERT OR REPLACE INTO metadata (key, value) VALUES (?, ?)",
        data.items(),
    )


def insert_trace_events(conn: sqlite3.Connection, events: Iterable[TraceEvent]) -> None:
    rows = [(*event[:6], dumps(event.call_stack)) for event in events]
    conn.executemany(
        "INSERT INTO trace_events "
        "(timestamp_us, event_type, source_file, line_number, function_name, command, call_stack) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        rows,
    )


def insert_syscall_events(conn: sqlite3.Connection, events: Iterable[SyscallEvent]) -> None:
    conn.executemany(
        "INSERT INTO syscall_events (timestamp_us, pid, syscall, args, duration_us, result) VALUES (?, ?, ?, ?, ?, ?)",
        events,
    )


def insert_exec_events(conn: sqlite3.Connection, events: Iterable[ExecEvent]) -> None:
    conn.executemany(
        "INSERT INTO exec_events (timestamp_us, pid, ppid, command, args) VALUES (?, ?, ?, ?, ?)",
        events,
    )


def insert_shellcheck_findings(conn: sqlite3.Connection, findings: Iterable[ShellcheckFinding]) -> None:
    conn.executemany(
        "INSERT INTO shellcheck_findings (source_file, line_number, column_number, level, code, message) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        findings,
    )


def insert_probe_events(conn: sqlite3.Connection, events: Iterable[ProbeEvent]) -> None:
    conn.executemany(
        "INSERT INTO probe_events (timestamp_us, pid, event_type, probe, duration_us, detail, backend) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        events,
    )
