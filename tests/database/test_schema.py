import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from database import db_manager
from database.db_manager import connect_database, initialize_database


def test_initialization_is_repeatable_and_preserves_data(tmp_path, monkeypatch):
    path = tmp_path / "private store" / "trapnet.sqlite3"
    monkeypatch.setenv("TRAPNET_DB_PATH", str(path))
    assert initialize_database() == path

    with connect_database() as connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (1,)
        assert connection.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert connection.execute("PRAGMA foreign_keys").fetchone() == (1,)
        assert connection.execute("PRAGMA busy_timeout").fetchone() == (5000,)
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        tables = connection.execute("SELECT name FROM sqlite_schema WHERE type = 'table'")
        assert {name for (name,) in tables} == {
            "sessions", "events", "alerts", "source_profiles", "ingestion_state",
        }
        indexes = connection.execute("SELECT name FROM sqlite_schema WHERE type = 'index'")
        assert {name for (name,) in indexes} >= {
            "events_time", "events_session_time", "events_source_time", "events_type_time",
            "alerts_severity_time",
        }
        connection.execute("INSERT INTO sessions (session_id) VALUES ('session-1')")

    assert initialize_database() == path
    with connect_database() as connection:
        assert connection.execute("SELECT session_id FROM sessions").fetchall() == [("session-1",)]


def test_event_nullability_foreign_key_unique_id_and_json_shape(tmp_path):
    path = initialize_database(tmp_path / "db.sqlite3")
    insert = """
        INSERT INTO events (event_id, timestamp, event_type, session_id, event_data)
        VALUES (?, '2026-12-15T10:30:00.000000Z', 'cowrie.session.connect', ?, ?)
    """
    with connect_database(path) as connection:
        connection.execute(insert, ("event-1", None, "{}"))
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            connection.execute(insert, ("event-2", "absent", "{}"))
        with pytest.raises(sqlite3.IntegrityError, match="UNIQUE"):
            connection.execute(insert, ("event-1", None, "{}"))
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            connection.execute(insert, ("event-3", None, "[]"))
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            connection.execute(insert, ("event-4", None, "{invalid"))


@pytest.mark.parametrize(
    ("score", "severity"),
    [(0, "Low"), (24, "Low"), (25, "Medium"), (49, "Medium"),
     (50, "High"), (79, "High"), (80, "Critical"), (100, "Critical")],
)
def test_alert_severity_boundaries(tmp_path, score, severity):
    path = initialize_database(tmp_path / "db.sqlite3")
    insert = """
        INSERT INTO alerts
            (alert_id, timestamp, rule_id, attack_type, risk_score, severity, description,
             evidence, mitre_techniques, score_reasons)
        VALUES (?, '2026-12-15T10:30:00.000000Z', 'TEST-001', 'Fixture', ?, ?, 'Fixture',
                '{}', '[]', '[]')
    """
    with connect_database(path) as connection:
        connection.execute(insert, ("alert-1", score, severity))
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            connection.execute(insert, ("alert-2", score, "Unknown"))
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            connection.execute(insert, ("alert-3", 101, "Critical"))


def test_reader_sees_only_committed_writes(tmp_path):
    path = initialize_database(tmp_path / "db.sqlite3")
    with connect_database(path) as writer, connect_database(path) as reader:
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("INSERT INTO sessions (session_id) VALUES ('session-1')")
        assert reader.execute("SELECT count(*) FROM sessions").fetchone() == (0,)
        writer.execute("COMMIT")
        assert reader.execute("SELECT count(*) FROM sessions").fetchone() == (1,)


def test_concurrent_initialization(tmp_path):
    path = tmp_path / "new directory" / "db.sqlite3"
    ready = Barrier(4, timeout=5)

    def initialize():
        ready.wait()
        return initialize_database(path)

    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(initialize) for _ in range(4)]
        assert [job.result() for job in jobs] == [path] * 4


def test_failed_initialization_rolls_back_schema(tmp_path, monkeypatch):
    path = tmp_path / "db.sqlite3"
    bad_schema = tmp_path / "invalid.sql"
    bad_schema.write_text("CREATE TABLE test (id INTEGER); CREATE nonsense;", encoding="utf-8")
    schema = db_manager._SCHEMA
    monkeypatch.setattr(db_manager, "_SCHEMA", bad_schema)
    with pytest.raises(sqlite3.OperationalError):
        initialize_database(path)
    with connect_database(path) as connection:
        assert connection.execute("SELECT name FROM sqlite_schema").fetchall() == []
        assert connection.execute("PRAGMA user_version").fetchone() == (0,)
    monkeypatch.setattr(db_manager, "_SCHEMA", schema)
    assert initialize_database(path) == path


def test_refuses_unknown_and_unversioned_nonempty_files(tmp_path):
    path = initialize_database(tmp_path / "future.sqlite3")
    with connect_database(path) as connection:
        connection.execute("PRAGMA user_version = 99")
    with pytest.raises(RuntimeError, match="schema version 99"):
        initialize_database(path)

    unknown = tmp_path / "unversioned.sqlite3"
    with sqlite3.connect(unknown) as connection:
        connection.execute("CREATE TABLE saved_data (id INTEGER)")
    connection.close()
    with pytest.raises(RuntimeError, match="nonempty, unversioned"):
        initialize_database(unknown)


def test_connect_requires_existing_file(tmp_path):
    missing = tmp_path / "missing.sqlite3"
    with pytest.raises(sqlite3.OperationalError), connect_database(missing):
        pytest.fail("Opening a missing database should fail")
    assert not missing.exists()
