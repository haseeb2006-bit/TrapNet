import sqlite3
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from database.db_manager import connect_database, initialize_database, write_transaction
from database.repository import (
    alert_context,
    dashboard_analytics,
    data_freshness,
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


def test_concurrent_writers_insert_a_shared_event_once(tmp_path):
    path = initialize_database(tmp_path / "concurrent.sqlite3")
    ready = Barrier(2, timeout=5)

    def replay():
        ready.wait()
        with write_transaction(path) as db:
            return insert_event(db, EVENT | {"session_id": None})

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [pool.submit(replay) for _ in range(2)]
        assert sorted(result.result() for result in results) == [False, True]
    with connect_database(path, read_only=True) as db:
        assert overview(db)["events"] == 1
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


def test_dashboard_aggregates_all_records_and_filters_alert_context(tmp_path):
    path = initialize_database(tmp_path / "trapnet.sqlite3")
    with write_transaction(path) as db:
        update_session(db, "s1", source_ip="192.0.2.1", start_time=EVENT["timestamp"])
        for index in range(105):
            insert_event(db, EVENT | {"event_id": f"ev-{index}"})
        insert_event(db, EVENT | {"event_id": "success", "event_type": "cowrie.login.success",
                                 "timestamp": "2026-12-15T11:30:00Z"})
        insert_alert(db, ALERT | {"session_id": "s1", "evidence": {"event_ids": ["ev-0", "missing"]}})
        insert_alert(db, ALERT | {"alert_id": "another", "severity": "Low", "risk_score": 15,
                                "attack_type": "Other", "source_ip": "192.0.2.2"})
    with connect_database(path, read_only=True) as db:
        all_records = dashboard_analytics(db)
        assert all_records["events"] == 106
        assert sum(row["count"] for row in all_records["activity"]) == 106
        assert all_records["logins"][0]["failed"] == 105
        assert all_records["logins"][1]["successful"] == 1
        filters = {"session_id": "s1", "event_type": "cowrie.login.failed",
                   "attack_type": ALERT["attack_type"], "severity": "High",
                   "min_score": 70, "max_score": 90, "start": "2026-12-15T10:00:00Z",
                   "end": "2026-12-15T11:00:00Z"}
        filtered = dashboard_analytics(db, **filters)
        assert (filtered["events"], filtered["alerts"], filtered["sessions"]) == (105, 1, 1)
        assert filtered["risk_scores"] == [{"risk_score": 75, "count": 1}]
        assert filtered["sources_rank"] == [{"source_ip": "192.0.2.1", "count": 105}]
        alert = query_alerts(db, session_id="s1", min_score=70, max_score=90)[0]
        context = alert_context(db, alert)
        assert [event["event_id"] for event in context["events"]] == ["ev-0"]
        assert context["missing_ids"] == ["missing"]
        assert context["session"]["session_id"] == "s1"
        assert len(context["activity"]) == 100
        assert data_freshness(db)["event_time"] == "2026-12-15T11:30:00.000000Z"
