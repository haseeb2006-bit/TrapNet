
import sqlite3
from datetime import UTC, datetime

from database.db_manager import connect_database
from database.repository import get_source_profile
from detection.models import NormalizedEvent
from detection.parser import ParseStatus, parse_file
from detection.storage import process_and_store

FIXTURE = "tests/fixtures/synthetic_cowrie.jsonl"


def load_events():
    return [
        result.event
        for result in parse_file(FIXTURE)
        if result.status == ParseStatus.OK and result.event is not None
    ]


def make_failed_login(event_id, minute):
    return NormalizedEvent(
        event_id=event_id,
        timestamp=datetime(
            2026, 1, 1, 12, minute, tzinfo=UTC
        ),
        event_type="cowrie.login.failed",
        session_id=None,
        source_ip="192.0.2.10",
        protocol="ssh",
        sensor_id="test-sensor",
        event_data={"username": "root"},
    )


def test_events_and_alerts_are_saved(tmp_path):
    db_path = tmp_path / "trapnet_test.sqlite3"
    result = process_and_store(load_events(), db_path)

    assert result["events_inserted"] == 6
    assert result["alerts_inserted"] == 1
    assert result["detections"] == 1


def test_replaying_events_does_not_create_duplicates(tmp_path):
    db_path = tmp_path / "trapnet_test.sqlite3"
    events = load_events()

    first = process_and_store(events, db_path)
    second = process_and_store(events, db_path)

    assert first["events_inserted"] == 6
    assert first["alerts_inserted"] == 1
    assert second["events_inserted"] == 0
    assert second["alerts_inserted"] == 0


def test_authentication_detection_across_batches(tmp_path):
    db_path = tmp_path / "cross_batch_test.sqlite3"

    batch_one = [
        make_failed_login("failure-001", 0),
        make_failed_login("failure-002", 1),
    ]

    first = process_and_store(batch_one, db_path)

    assert first["events_inserted"] == 2
    assert first["detections"] == 0
    assert first["alerts_inserted"] == 0

    batch_two = [
        make_failed_login("failure-003", 2),
    ]

    second = process_and_store(batch_two, db_path)

    assert second["events_inserted"] == 1
    assert second["detections"] == 1
    assert second["alerts_inserted"] == 1

    replay = process_and_store(batch_two, db_path)

    assert replay["events_inserted"] == 0
    assert replay["detections"] == 0
    assert replay["alerts_inserted"] == 0


def test_source_profile_stores_aggregate_risk(tmp_path):
    db_path = tmp_path / "source_risk_test.sqlite3"

    events = [
        make_failed_login("risk-001", 0),
        make_failed_login("risk-002", 1),
        make_failed_login("risk-003", 2),
    ]

    result = process_and_store(events, db_path)

    assert result["alerts_inserted"] == 1

    with connect_database(db_path) as connection:
        profile = get_source_profile(connection, "192.0.2.10")

    assert profile is not None
    assert profile["event_count"] == 3
    assert profile["activity_stats"]["alert_count"] == 1
    assert profile["activity_stats"]["risk_score"] == 30
    assert profile["activity_stats"]["severity"] == "Medium"


def test_alert_id_remains_deterministic_after_database_reopen(tmp_path):
    db_path = tmp_path / "restart_test.sqlite3"

    events = [
        make_failed_login("restart-001", 0),
        make_failed_login("restart-002", 1),
        make_failed_login("restart-003", 2),
    ]

    first = process_and_store(events, db_path)
    assert first["alerts_inserted"] == 1

    with sqlite3.connect(db_path) as connection:
        first_alert_id = connection.execute(
            "SELECT alert_id FROM alerts"
        ).fetchone()[0]

    # Reopen and process the same events.
    second = process_and_store(events, db_path)
    assert second["alerts_inserted"] == 0

    with sqlite3.connect(db_path) as connection:
        second_alert_id = connection.execute(
            "SELECT alert_id FROM alerts"
        ).fetchone()[0]

    assert first_alert_id == second_alert_id
