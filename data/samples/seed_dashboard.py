"""Create a separate synthetic database for the Day 3–4 dashboard."""

import argparse
from datetime import UTC, datetime, timedelta
from random import Random

from database.db_manager import database_path, initialize_database, write_transaction
from database.repository import insert_alert, insert_event, update_session


def seed_dashboard(path, *, expanded=True):
    path = database_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(exist_ok=False)
    initialize_database(path)
    end = datetime.now(UTC).replace(second=0, microsecond=0)
    start = end - timedelta(days=5)
    timestamp = start.isoformat() if expanded else "2026-12-15T10:30:00Z"
    with write_transaction(path) as connection:
        update_session(connection, "demo-session", source_ip="192.0.2.10", start_time=timestamp)
        insert_event(connection, {
            "event_id": "demo-event", "timestamp": timestamp, "session_id": "demo-session",
            "source_ip": "192.0.2.10", "protocol": "ssh", "event_type": "cowrie.login.failed",
            "event_data": {"username": "demo-user"},
        })
        insert_alert(connection, {
            "alert_id": "demo-alert", "timestamp": timestamp, "session_id": "demo-session",
            "source_ip": "192.0.2.10", "rule_id": "DEMO-001", "attack_type": "Synthetic alert",
            "risk_score": 75, "severity": "High", "description": "Synthetic dashboard fixture",
            "evidence": {"event_ids": ["demo-event"]}, "mitre_techniques": [],
            "score_reasons": ["Fixed synthetic fixture score"],
        })
        if expanded:
            add_demo_activity(connection, start, end)
    return path


def add_demo_activity(connection, start, end):
    rng = Random(57)
    sources = [f"192.0.2.{i}" for i in (10, 14, 23, 31, 42, 57, 68, 81)]
    outcomes = ["cowrie.session.connect", "cowrie.login.failed", "cowrie.login.success",
                "cowrie.command.input", "cowrie.session.closed"]
    categories = [("Repeated authentication failures", "AUTH-001"),
                  ("Reconnaissance-like activity", "RECON-001"),
                  ("Suspicious command activity", "CMD-001"),
                  ("Repeated source activity", "ACT-001")]
    scores = [(15, "Low"), (35, "Medium"), (65, "High"), (90, "Critical")]
    for index in range(1, 400):
        burst = index >= 376
        timestamp = (end - timedelta(minutes=400 - index) if burst else
                     start + timedelta(minutes=int(index * (5 * 1440 - 60) / 375)))
        session_id = "demo-burst" if burst else f"demo-session-{index // 8:03d}"
        source_ip = "192.0.2.99" if burst else sources[(index // 8) % len(sources)]
        event_type = "cowrie.login.failed" if burst else rng.choices(outcomes, [2, 4, 2, 2, 1])[0]
        event_id = f"demo-event-{index:03d}"
        update_session(connection, session_id, source_ip=source_ip, protocol="ssh",
                       start_time=timestamp, end_time=timestamp)
        insert_event(connection, {
            "event_id": event_id, "timestamp": timestamp, "session_id": session_id,
            "source_ip": source_ip, "protocol": "ssh", "event_type": event_type,
            "event_data": {"username": "demo-user"} if "login" in event_type else {},
        })
        if index % 15 == 0 and not burst or index == 399:
            score, severity = scores[(index // 15) % 4] if not burst else scores[-1]
            category, rule = categories[(index // 15) % 4] if not burst else categories[0]
            insert_alert(connection, {
                "alert_id": f"demo-alert-{index:03d}", "timestamp": timestamp,
                "source_ip": source_ip, "session_id": session_id, "rule_id": rule,
                "attack_type": category, "risk_score": score, "severity": severity,
                "description": "Synthetic failed-login burst" if burst else "Synthetic demonstration fixture",
                "evidence": {"event_ids": [f"demo-event-{i:03d}" for i in range(376, 400)] if burst else [event_id]},
                "mitre_techniques": [], "score_reasons": ["Fixed synthetic fixture score"],
            })


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="New SQLite file for synthetic data")
    args = parser.parse_args()
    try:
        print(seed_dashboard(args.path))
    except FileExistsError:
        parser.error("Choose a new SQLite file. Existing files are preserved.")
