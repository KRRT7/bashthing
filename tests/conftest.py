"""Shared fixtures for bashthing tests."""

from pathlib import Path

import pytest

from bashthing.api.v0.models import TraceEvent
from bashthing.impl import db


@pytest.fixture
def tmp_dir(tmp_path):
    """Provide a temporary directory."""
    return tmp_path


@pytest.fixture
def sample_script():
    """Path to the sample.sh test script."""
    return Path(__file__).parent / "sample.sh"


@pytest.fixture
def simple_script(tmp_path):
    """Create a minimal bash script for fast tests."""
    script = tmp_path / "simple.sh"
    script.write_text("#!/bin/bash\necho hello\n")
    script.chmod(0o755)
    return script


@pytest.fixture
def trace_db(tmp_path):
    """Create a fresh empty trace database."""
    db_path = tmp_path / "test.db"
    conn = db.create_db(db_path)
    conn.close()
    return db_path


@pytest.fixture
def populated_trace_db(tmp_path):
    """Create a trace database populated with known events for deterministic testing."""
    db_path = tmp_path / "populated.db"
    conn = db.create_db(db_path)

    db.insert_metadata(conn, {"script": "/tmp/test.sh", "start_time": "1000.0", "end_time": "1001.5"})

    events = [
        TraceEvent(1000000, "cmd", "/tmp/test.sh", 1, "main", "echo hello", ("main",)),
        TraceEvent(1000500, "cmd", "/tmp/test.sh", 2, "main", "greet world", ("main",)),
        TraceEvent(1001000, "cmd", "/tmp/test.sh", 5, "greet", "echo Hello, world", ("main", "greet")),
        TraceEvent(1002000, "ret", "/tmp/test.sh", 5, "greet", "", ()),
        TraceEvent(1003000, "cmd", "/tmp/test.sh", 8, "main", "slow_loop", ("main",)),
        TraceEvent(1003100, "cmd", "/tmp/test.sh", 10, "slow_loop", "echo iteration 1", ("main", "slow_loop")),
        TraceEvent(1003200, "cmd", "/tmp/test.sh", 10, "slow_loop", "echo iteration 2", ("main", "slow_loop")),
        TraceEvent(1003300, "cmd", "/tmp/test.sh", 10, "slow_loop", "echo iteration 3", ("main", "slow_loop")),
        TraceEvent(1004000, "ret", "/tmp/test.sh", 10, "slow_loop", "", ()),
        TraceEvent(1005000, "cmd", "/tmp/test.sh", 15, "main", "echo done", ("main",)),
    ]
    db.insert_trace_events(conn, events)
    conn.close()
    return db_path
