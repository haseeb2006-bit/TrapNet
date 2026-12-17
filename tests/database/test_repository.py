import sqlite3

import pytest

from database.db_manager import connect_database, initialize_database, write_transaction
from database.repository import (
    get_checkpoint,
    get_source_profile,
    insert_alert,
    insert_event,
    overview,
    query_alerts,
    query_events,
    query_sessions,
    set_checkpoint,
    update_alert,
    update_session,
    update_source_profile,
)

EVENT = {
    "event_id": "event-1", "timestamp": "2026-12-15T12:30:00+02:00",
    "event_type": "cowrie.login.failed", "source_ip": "192.0.2.1",
    "session_id": "s1", "event_data": {"username": "demo"},
}
ALERT = {
    "alert_id": "alert-1", "timestamp": EVENT["timestamp"], "rule_id": "DEMO",
    "attack_type": "Synthetic test", "risk_score": 75, "severity": "High",
    "description": "Synthetic only", "evidence": {"event_ids": ["event-1"]},
    "mitre_techniques": [], "score_reasons": ["Fixture"],
}


def test_duplicate_events_and_alerts_and_explicit_alert_updates(tmp_path):
    path = initialize_database(tmp_path / "trapnet.sqlite3")
    with write_transaction(path) as db:
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            insert_event(db, EVENT)
        update_session(db, "s1", source_ip="192.0.2.1", start_time=EVENT["timestamp"])
        assert insert_event(db, EVENT)
        assert not insert_event(db, EVENT | {"event_data": {}})
        assert insert_alert(db, ALERT)
        replacement = ALERT | {"risk_score": 85, "severity": "Critical"}
        assert not insert_alert(db, replacement)
        assert query_alerts(db)[0]["severity"] == "High"
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            update_alert(db, replacement | {"severity": "Medium"})
        assert update_alert(db, replacement)
        assert not update_alert(db, replacement | {"alert_id": "missing"})
        update_session(db, "s1", status="closed", end_time="2026-12-15T10:31:00Z")
        update_session(db, "s1", start_time="2026-12-15T10:31:00Z")

    with connect_database(path, read_only=True) as db:
        assert query_events(db)[0]["event_data"] == {"username": "demo"}
        assert query_sessions(db)[0]["start_time"] == "2026-12-15T10:30:00.000000Z"
        assert query_sessions(db)[0]["status"] == "closed"
        assert query_alerts(db)[0]["risk_score"] == 85
        assert overview(db) == {
            "events": 1, "sources": 1, "sessions": 1, "failed_logins": 1,
            "alerts": 1, "Low": 0, "Medium": 0, "High": 0, "Critical": 1,
        }
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            update_session(db, "other")


def test_query_bounds_filters_and_limits(tmp_path):
    path = initialize_database(tmp_path / "trapnet.sqlite3")
    with write_transaction(path) as db:
        insert_event(db, EVENT | {"session_id": None})
        insert_event(db, EVENT | {"event_id": "second", "session_id": None,
                                  "timestamp": "2026-12-15T10:31:00Z", "event_type": "different"})
        insert_alert(db, ALERT)
        filters = {"start": "2026-12-15T10:30:00Z", "end": "2026-12-15T10:31:00Z"}
        assert [row["event_id"] for row in query_events(
            db, source_ip="192.0.2.1", event_type="cowrie.login.failed", **filters,
        )] == ["event-1"]
        assert query_events(db, limit=1)[0]["event_id"] == "second"
        assert query_events(db, source_ip="' OR 1=1 --") == []
        assert len(query_alerts(db, severity="High", **filters)) == 1
        assert query_alerts(db, severity="Low", **filters) == []
        with pytest.raises(ValueError, match="limit"):
            query_events(db, limit=0)


def test_transaction_rolls_back_profile_session_event_and_checkpoint(tmp_path):
    path = initialize_database(tmp_path / "trapnet.sqlite3")
    with connect_database(path, read_only=True) as reader:
        with pytest.raises(RuntimeError, match="interrupted"), write_transaction(path) as writer:
            update_session(writer, "s1")
            insert_event(writer, EVENT)
            update_source_profile(writer, "192.0.2.1", event_count=1, activity_stats={"test": True})
            set_checkpoint(writer, "generation", 20)
            assert query_events(reader) == []
            raise RuntimeError("interrupted")
        assert query_sessions(reader) == []
        assert get_source_profile(reader, "192.0.2.1") is None
        assert get_checkpoint(reader, "generation") is None
        with write_transaction(path) as writer:
            update_source_profile(writer, "192.0.2.1", event_count=1)
            update_source_profile(writer, "192.0.2.1", event_count=1)
            set_checkpoint(writer, "generation", 20)
            set_checkpoint(writer, "generation", 10)
        assert get_source_profile(reader, "192.0.2.1")["event_count"] == 1
        assert get_checkpoint(reader, "generation") == 20
