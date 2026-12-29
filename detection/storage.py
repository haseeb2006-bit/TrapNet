
"""Persist events, alerts, source risk profiles, and ingestion checkpoints."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from database.db_manager import initialize_database, write_transaction
from database.repository import (
    get_source_profile,
    insert_alert,
    insert_event,
    set_checkpoint,
    update_session,
    update_source_profile,
)
from detection.engine import analyse_events
from detection.models import NormalizedEvent
from detection.scoring import calculate_risk

CORRELATION_WINDOW = timedelta(minutes=10)


def _alert_id(detection) -> str:
    """Generate a deterministic alert ID from canonical evidence."""
    evidence = dict(detection.evidence)

    if isinstance(evidence.get("event_ids"), list):
        evidence["event_ids"] = sorted(evidence["event_ids"])

    identity = {
        "rule_id": detection.rule_id,
        "evidence": evidence,
    }

    raw = json.dumps(
        identity,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )

    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _timestamp_string(value: datetime) -> str:
    """Convert a timezone-aware datetime into the database UTC format."""
    if value.utcoffset() is None:
        raise ValueError("Timestamps must include a UTC offset.")

    return (
        value.astimezone(UTC)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _severity(score: int) -> str:
    """Convert a numeric risk score into a severity."""
    if score < 25:
        return "Low"
    if score < 50:
        return "Medium"
    if score < 80:
        return "High"
    return "Critical"


def _load_context_events(
    connection,
    inserted_events: list[NormalizedEvent],
) -> list[NormalizedEvent]:
    """Load previous events within the correlation window of new events."""
    if not inserted_events:
        return []

    context: dict[str, NormalizedEvent] = {
        event.event_id: event
        for event in inserted_events
    }

    for event in inserted_events:
        if not event.source_ip:
            continue

        start = event.timestamp - CORRELATION_WINDOW
        end = event.timestamp + timedelta(microseconds=1)

        rows = connection.execute(
            """
            SELECT event_id, timestamp, event_type, session_id,
                   source_ip, protocol, sensor_id, event_data
            FROM events
            WHERE source_ip = ?
              AND timestamp >= ?
              AND timestamp < ?
            ORDER BY timestamp ASC, event_id ASC
            """,
            (
                event.source_ip,
                _timestamp_string(start),
                _timestamp_string(end),
            ),
        ).fetchall()

        for row in rows:
            context[row[0]] = NormalizedEvent(
                event_id=row[0],
                timestamp=datetime.fromisoformat(row[1]),
                event_type=row[2],
                session_id=row[3],
                source_ip=row[4],
                protocol=row[5],
                sensor_id=row[6],
                event_data=json.loads(row[7]),
            )

    return sorted(
        context.values(),
        key=lambda item: (item.timestamp, item.event_id),
    )


def _alert_record(detection, events) -> dict[str, Any]:
    """Build an alert with a risk score based on its own detection."""
    event_ids = set(detection.evidence.get("event_ids", []))
    single_event_id = detection.evidence.get("event_id")

    related = [
        event
        for event in events
        if (
            event.event_id in event_ids
            or event.event_id == single_event_id
        )
    ]

    if not related:
        source_ip = detection.evidence.get("source_ip")

        related = [
            event
            for event in events
            if source_ip and event.source_ip == source_ip
        ]

    if not related:
        related = events

    if not related:
        raise ValueError("Cannot create an alert without related events.")

    latest = max(
        related,
        key=lambda event: (event.timestamp, event.event_id),
    )

    risk = calculate_risk([detection])

    return {
        "alert_id": _alert_id(detection),
        "timestamp": latest.timestamp,
        "session_id": latest.session_id,
        "source_ip": (
            latest.source_ip
            or detection.evidence.get("source_ip")
        ),
        "rule_id": detection.rule_id,
        "attack_type": detection.attack_type,
        "risk_score": risk.risk_score,
        "severity": risk.severity,
        "description": detection.description,
        "evidence": detection.evidence,
        "mitre_techniques": detection.mitre_techniques,
        "score_reasons": risk.score_reasons,
    }


def _update_source_profiles(
    connection,
    source_ips: set[str],
) -> None:
    """Recalculate source statistics and aggregate risk."""
    for source_ip in source_ips:
        event_rows = connection.execute(
            """
            SELECT timestamp, event_type
            FROM events
            WHERE source_ip = ?
            ORDER BY timestamp ASC, event_id ASC
            """,
            (source_ip,),
        ).fetchall()

        if not event_rows:
            continue

        first_seen = event_rows[0][0]
        last_seen = event_rows[-1][0]
        event_count = len(event_rows)

        event_types: dict[str, int] = {}

        for _, event_type in event_rows:
            event_types[event_type] = (
                event_types.get(event_type, 0) + 1
            )

        session_count = connection.execute(
            """
            SELECT COUNT(*)
            FROM sessions
            WHERE source_ip = ?
            """,
            (source_ip,),
        ).fetchone()[0]

        alert_rows = connection.execute(
            """
            SELECT alert_id, risk_score, score_reasons
            FROM alerts
            WHERE source_ip = ?
            ORDER BY timestamp ASC, alert_id ASC
            """,
            (source_ip,),
        ).fetchall()

        raw_source_score = sum(
            row[1] for row in alert_rows
        )

        source_score = min(100, max(0, raw_source_score))

        source_reasons = []

        for _, _, reasons_json in alert_rows:
            source_reasons.extend(json.loads(reasons_json))

        if raw_source_score > 100:
            source_reasons.append(
                "Source risk score capped at 100."
            )

        previous = get_source_profile(connection, source_ip)

        activity_stats = (
            previous.get("activity_stats", {})
            if previous
            else {}
        )

        activity_stats.update({
            "event_types": event_types,
            "alert_count": len(alert_rows),
            "risk_score": source_score,
            "severity": _severity(source_score),
            "score_reasons": source_reasons,
        })

        update_source_profile(
            connection,
            source_ip,
            first_seen=first_seen,
            last_seen=last_seen,
            event_count=event_count,
            session_count=session_count,
            activity_stats=activity_stats,
        )


def process_and_store(
    events: list[NormalizedEvent],
    db_path: str | Path | None = None,
    *,
    checkpoint: tuple[str, int] | None = None,
) -> dict:
    """
    Deduplicate, persist, correlate, score, and save ingestion checkpoints.

    Events, alerts, source profiles, and checkpoints are committed
    within the same database transaction.
    """
    if not events and checkpoint is None:
        return {
            "events_inserted": 0,
            "alerts_inserted": 0,
            "detections": 0,
        }

    if checkpoint is not None:
        stream_id, position = checkpoint

        if not isinstance(stream_id, str) or not stream_id.strip():
            raise ValueError("Invalid checkpoint stream ID.")

        if (
            not isinstance(position, int)
            or isinstance(position, bool)
            or position < 0
        ):
            raise ValueError("Invalid checkpoint position.")

    initialize_database(db_path)

    events_inserted = 0
    alerts_inserted = 0
    detections_count = 0

    with write_transaction(db_path) as connection:
        new_events = []

        for event in sorted(
            events,
            key=lambda item: (item.timestamp, item.event_id),
        ):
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

            if insert_event(connection, event.model_dump()):
                new_events.append(event)
                events_inserted += 1

        if not new_events:
            if checkpoint is not None:
                set_checkpoint(
                    connection,
                    checkpoint[0],
                    checkpoint[1],
                )

            return {
                "events_inserted": 0,
                "alerts_inserted": 0,
                "detections": 0,
            }

        source_ips = {
            event.source_ip
            for event in new_events
            if event.source_ip
        }

        context_events = _load_context_events(
            connection,
            new_events,
        )

        result = analyse_events(context_events)

        new_event_ids = {
            event.event_id
            for event in new_events
        }

        relevant_detections = []

        for detection in result.detections:
            evidence = detection.evidence

            evidence_event_ids = set(
                evidence.get("event_ids", [])
            )

            single_event_id = evidence.get("event_id")

            if (
                evidence_event_ids.intersection(new_event_ids)
                or single_event_id in new_event_ids
            ):
                relevant_detections.append(detection)

        detections_count = len(relevant_detections)

        for detection in relevant_detections:
            alert = _alert_record(
                detection,
                context_events,
            )

            if insert_alert(connection, alert):
                alerts_inserted += 1

        _update_source_profiles(
            connection,
            source_ips,
        )

        if checkpoint is not None:
            set_checkpoint(
                connection,
                checkpoint[0],
                checkpoint[1],
            )

    return {
        "events_inserted": events_inserted,
        "alerts_inserted": alerts_inserted,
        "detections": detections_count,
    }
