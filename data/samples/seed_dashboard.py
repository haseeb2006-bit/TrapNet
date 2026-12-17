"""Create a separate synthetic database for the Day 3–4 dashboard."""

import argparse

from database.db_manager import database_path, initialize_database, write_transaction
from database.repository import insert_alert, insert_event, update_session


def seed_dashboard(path):
    path = database_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(exist_ok=False)
    initialize_database(path)
    timestamp = "2026-12-15T10:30:00Z"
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
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="New SQLite file for synthetic data")
    args = parser.parse_args()
    try:
        print(seed_dashboard(args.path))
    except FileExistsError:
        parser.error("Choose a new SQLite file. Existing files are preserved.")
