"""Contract tests for the maintainability-oriented public boundaries."""

import sqlite3
from unittest.mock import MagicMock, patch

import pytest

import bashthing
import bashthing.api.v0 as api_v0
import bashthing.api.v0.models as api_models
from bashthing.api.v0.models import ExecEvent, TraceEvent
from bashthing.impl import db
from bashthing.impl.backends.base import ProcessTraceSession
from bashthing.impl.backends.debug_trap import parse_trace_line
from bashthing.impl.optimize import AggregateProfile, OptimizationSuggestions, analyze_profiles, analyze_suggestions
from bashthing.impl.report.table import render_report


def test_public_profile_api_replaces_run_api():
    assert bashthing.profile is api_v0.profile
    assert bashthing.ProfileConfig is api_v0.ProfileConfig
    assert bashthing.ProfileResult is api_v0.ProfileResult
    assert bashthing.__all__ == ["BackendName", "ProfileConfig", "ProfileResult", "profile"]
    for namespace in (bashthing, api_v0):
        assert not hasattr(namespace, "run")
        assert not hasattr(namespace, "RunConfig")
        assert not hasattr(namespace, "RunResult")
    assert not hasattr(api_models, "RunConfig")
    assert not hasattr(api_models, "RunResult")


def test_database_records_schema_version(tmp_path):
    connection = db.create_db(tmp_path / "trace.db")
    assert connection.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION
    connection.close()


def test_unversioned_existing_database_is_rejected(tmp_path):
    path = tmp_path / "unversioned.db"
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT)")
    connection.commit()
    with pytest.raises(db.DatabaseVersionError, match="unversioned"):
        db.initialize_schema(connection)
    connection.close()


def test_schema_initialization_is_idempotent(tmp_path):
    connection = db.create_db(tmp_path / "trace.db")
    db.initialize_schema(connection)
    assert db.schema_version(connection) == db.SCHEMA_VERSION
    connection.close()


def test_schema_initialization_rejects_other_versions(tmp_path):
    connection = sqlite3.connect(tmp_path / "future.db")
    connection.execute(f"PRAGMA user_version={db.SCHEMA_VERSION + 1}")
    with pytest.raises(db.DatabaseVersionError, match="unsupported"):
        db.initialize_schema(connection)
    connection.close()


def test_create_database_closes_connection_after_setup_error(tmp_path):
    connection = MagicMock(spec=sqlite3.Connection)
    connection.execute.side_effect = sqlite3.Error("setup failed")
    with patch("bashthing.impl.db.sqlite3.connect", return_value=connection), pytest.raises(sqlite3.Error):
        db.create_db(tmp_path / "broken.db")
    connection.close.assert_called_once()


def test_schema_setup_rolls_back_invalid_ddl(tmp_path, monkeypatch):
    connection = sqlite3.connect(tmp_path / "broken.db")
    monkeypatch.setattr(db, "SCHEMA", "CREATE TABLE partial(value TEXT); INVALID SQL;")
    with pytest.raises(sqlite3.Error):
        db.initialize_schema(connection)
    assert db.schema_version(connection) == 0
    connection.close()


def test_trace_database_closes_connection_after_validation_error(tmp_path):
    connection = MagicMock(spec=sqlite3.Connection)
    connection.execute.return_value.fetchone.return_value = (2,)
    with patch("bashthing.impl.db.sqlite3.connect", return_value=connection):
        with pytest.raises(db.DatabaseVersionError):
            db.TraceDatabase(tmp_path / "future.db")
    connection.close.assert_called_once()


def test_all_typed_insert_helpers(tmp_path):
    connection = db.create_db(tmp_path / "events.db")
    db.insert_exec_events(connection, [ExecEvent(1, 2, 3, "echo", "hello")])
    assert connection.execute("SELECT command FROM exec_events").fetchone()[0] == "echo"
    connection.close()


def test_parser_returns_typed_tuple_compatible_event():
    event = parse_trace_line("1.000000\tcmd\ttest.sh\t2\tmain\tmain\techo hi")
    assert isinstance(event, TraceEvent)
    assert event == (1_000_000, "cmd", "test.sh", 2, "main", "echo hi", ("main",))
    assert event.command == "echo hi"


def test_trace_session_context_manager_owns_cleanup(tmp_path):
    output = tmp_path / "probe.out"
    output.write_text("")
    with ProcessTraceSession(output_files=[output]):
        assert output.exists()
    assert not output.exists()


def test_report_can_be_rendered_without_stdout(populated_trace_db, capsys):
    rendered = render_report(populated_trace_db)
    assert rendered.startswith("Script:")
    assert capsys.readouterr().out == ""


def test_analysis_returns_structured_results(populated_trace_db):
    aggregate = analyze_profiles([populated_trace_db])
    suggestions = analyze_suggestions(populated_trace_db, [])
    assert isinstance(aggregate, AggregateProfile)
    assert aggregate.profile_count == 1
    assert isinstance(suggestions, OptimizationSuggestions)
