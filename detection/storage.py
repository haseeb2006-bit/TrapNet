"""Persist detection results and normalized events in TrapNet SQLite."""

import hashlib
import json
from pathlib import Path

from database.db_manager import initialize_database, write_transaction
from database.repository import insert_alert, insert_event, update_session
from detection.engine import analyse_events
from detection.models import NormalizedEvent


def _alert_id(detection) -> str:
    """Generate a stable ID so replaying the same detection creates no duplicate."""
    identity = {
        "rule_id": detection.rule_id,
        "evidence": detection.evidence,
    }
    raw = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _alert_record(detection, events, risk):
    """Convert a detection into the database alert format."""
    event_ids = set(detection.evidence.get("event_ids", []))
    single_event_id = detection.evidence.get("event_id")

    related = [
        event for event in events
        if event.event_id in event_ids or event.event_id == single_event_id
    ]

    if not related:
        source_ip = detection.evidence.get("source_ip")
        related = [event for event in events if event.source_ip == source_ip]

    latest = max(related, key=lambda event: event.timestamp) if related else events[-1]

    return {
        "alert_id": _alert_id(detection),
        "timestamp": latest.timestamp,
        "session_id": latest.session_id,
        "source_ip": latest.source_ip or detection.evidence.get("source_ip"),
        "rule_id": detection.rule_id,
        "attack_type": detection.attack_type,
        "risk_score": risk.risk_score,
        "severity": risk.severity,
        "description": detection.description,
        "evidence": detection.evidence,
        "mitre_techniques": detection.mitre_techniques,
        "score_reasons": risk.score_reasons,
    }


def process_and_store(
    events: list[NormalizedEvent],
    db_path: str | Path | None = None,
) -> dict:
    """Store events and generated alerts atomically; return insertion counts."""
    if not events:
        return {"events_inserted": 0, "alerts_inserted": 0, "detections": 0}

    initialize_database(db_path)

    result = analyse_events(events)
    events_inserted = 0
    alerts_inserted = 0

    with write_transaction(db_path) as connection:
        for event in events:
            if event.session_id:
                update_session(
                    connection,
                    event.session_id,
                    sensor_id=event.sensor_id,
                    source_ip=event.source_ip,
                    protocol=event.protocol,
                    start_time=event.timestamp,
                    end_time=event.timestamp,
                )

            record = event.model_dump()
            if insert_event(connection, record):
                events_inserted += 1

        for detection in result.detections:
            alert = _alert_record(detection, events, result.risk)
            if insert_alert(connection, alert):
                alerts_inserted += 1

    return {
        "events_inserted": events_inserted,
        "alerts_inserted": alerts_inserted,
        "detections": len(result.detections),
    }
