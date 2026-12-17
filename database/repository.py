"""Read and write TrapNet schema v1 using caller-owned SQLite connections."""

import json
import sqlite3
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

SEVERITIES = ("Low", "Medium", "High", "Critical")
_EVENT_FIELDS = (
    "event_id", "timestamp", "session_id", "source_ip", "protocol", "event_type",
    "sensor_id", "event_data",
)
_ALERT_FIELDS = (
    "alert_id", "timestamp", "session_id", "source_ip", "rule_id", "attack_type",
    "risk_score", "severity", "description", "evidence", "mitre_techniques", "score_reasons",
)
_JSON_FIELDS = {"event_data", "evidence", "mitre_techniques", "score_reasons", "activity_stats"}
_OPTIONAL_EVENT_FIELDS = {"session_id", "source_ip", "protocol", "sensor_id"}


def _utc(value: datetime | str) -> str:
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if value.utcoffset() is None:
        raise ValueError("Timestamps must include a UTC offset")
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _encode(value: object) -> str:
    return json.dumps(value, allow_nan=False, separators=(",", ":"))


def _parameters(record: Mapping[str, Any], fields: tuple[str, ...], optional: set[str]) -> tuple:
    values = []
    for name in fields:
        value = record.get(name) if name in optional else record[name]
        if name == "timestamp":
            value = _utc(value)
        elif name in _JSON_FIELDS:
            value = _encode(value)
        values.append(value)
    return tuple(values)


def _insert(connection, table, fields, values) -> bool:
    names = ", ".join(fields)
    placeholders = ", ".join("?" for _ in fields)
    return connection.execute(
        f"INSERT INTO {table} ({names}) VALUES ({placeholders}) ON CONFLICT({fields[0]}) DO NOTHING",
        values,
    ).rowcount == 1


def insert_event(connection: sqlite3.Connection, event: Mapping[str, Any]) -> bool:
    """Store a sanitized normalized event. Return False for an existing ID."""
    return _insert(connection, "events", _EVENT_FIELDS, _parameters(
        event, _EVENT_FIELDS, _OPTIONAL_EVENT_FIELDS,
    ))


def insert_alert(connection: sqlite3.Connection, alert: Mapping[str, Any]) -> bool:
    """Store a validated alert. Return False for an existing ID."""
    fields = _parameters(alert, _ALERT_FIELDS, {"session_id", "source_ip"})
    return _insert(connection, "alerts", _ALERT_FIELDS, fields)


def update_alert(connection: sqlite3.Connection, alert: Mapping[str, Any]) -> bool:
    """Replace an existing alert's fields. Return False if its ID is absent."""
    values = _parameters(alert, _ALERT_FIELDS, {"session_id", "source_ip"})
    assignments = ", ".join(f"{field} = ?" for field in _ALERT_FIELDS[1:])
    return connection.execute(
        f"UPDATE alerts SET {assignments} WHERE alert_id = ?", (*values[1:], values[0]),
    ).rowcount == 1


def update_session(
    connection: sqlite3.Connection, session_id: str, *, sensor_id: str | None = None,
    source_ip: str | None = None, protocol: str | None = None,
    start_time: datetime | str | None = None, end_time: datetime | str | None = None,
    status: str | None = None,
) -> None:
    """Create a session or update its supplied values. None preserves known metadata."""
    connection.execute(
        """INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(session_id) DO UPDATE SET
               sensor_id = coalesce(excluded.sensor_id, sessions.sensor_id),
               source_ip = coalesce(excluded.source_ip, sessions.source_ip),
               protocol = coalesce(excluded.protocol, sessions.protocol),
               start_time = coalesce(min(sessions.start_time, excluded.start_time),
                                     sessions.start_time, excluded.start_time),
               end_time = coalesce(max(sessions.end_time, excluded.end_time),
                                   sessions.end_time, excluded.end_time),
               status = coalesce(excluded.status, sessions.status)""",
        (session_id, sensor_id, source_ip, protocol, _utc(start_time) if start_time else None,
         _utc(end_time) if end_time else None, status),
    )


def update_source_profile(
    connection: sqlite3.Connection, source_ip: str, *,
    first_seen: datetime | str | None = None, last_seen: datetime | str | None = None,
    event_count: int = 0, session_count: int = 0, activity_stats: Mapping | None = None,
) -> None:
    """Replace a profile snapshot. Counts are totals supplied by the caller."""
    connection.execute(
        """INSERT INTO source_profiles VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(source_ip) DO UPDATE SET
               first_seen = excluded.first_seen, last_seen = excluded.last_seen,
               event_count = excluded.event_count, session_count = excluded.session_count,
               activity_stats = excluded.activity_stats""",
        (source_ip, _utc(first_seen) if first_seen else None, _utc(last_seen) if last_seen else None,
         event_count, session_count, _encode(dict(activity_stats or {}))),
    )


def get_source_profile(connection: sqlite3.Connection, source_ip: str) -> dict | None:
    rows = _records(connection.execute("SELECT * FROM source_profiles WHERE source_ip = ?", (source_ip,)))
    return rows[0] if rows else None


def get_checkpoint(connection: sqlite3.Connection, stream_id: str) -> int | None:
    row = connection.execute(
        "SELECT last_committed_position FROM ingestion_state WHERE stream_id = ?", (stream_id,),
    ).fetchone()
    return row[0] if row else None


def set_checkpoint(connection: sqlite3.Connection, stream_id: str, position: int) -> None:
    """Save a nondecreasing position for the caller's opaque stream ID."""
    connection.execute(
        """INSERT INTO ingestion_state VALUES (?, ?)
           ON CONFLICT(stream_id) DO UPDATE SET last_committed_position =
               max(ingestion_state.last_committed_position, excluded.last_committed_position)""",
        (stream_id, position),
    )


def _records(cursor: sqlite3.Cursor) -> list[dict]:
    names = [column[0] for column in cursor.description]
    return [
        {key: json.loads(value) if key in _JSON_FIELDS else value for key, value in zip(names, row)}
        for row in cursor
    ]


def _query(connection, table, time_column, order_key, start, end, filters, limit):
    if not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000")
    clauses = []
    values = []
    for column, operator, value in (
        (time_column, ">=", _utc(start) if start is not None else None),
        (time_column, "<", _utc(end) if end is not None else None),
        *((field, "=", value) for field, value in filters.items()),
    ):
        if value is not None:
            clauses.append(f"{column} {operator} ?")
            values.append(value)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    return _records(connection.execute(
        f"SELECT * FROM {table}{where} ORDER BY {time_column} DESC, {order_key} DESC LIMIT ?",
        (*values, limit),
    ))


def query_events(connection, *, start=None, end=None, source_ip=None, event_type=None, limit=100):
    """Return newest events in the requested UTC time and exact field filters."""
    return _query(connection, "events", "timestamp", "event_id", start, end,
                  {"source_ip": source_ip, "event_type": event_type}, limit)


def query_alerts(connection, *, start=None, end=None, source_ip=None, severity=None, limit=100):
    """Return newest alerts in the requested UTC time and exact field filters."""
    return _query(connection, "alerts", "timestamp", "alert_id", start, end,
                  {"source_ip": source_ip, "severity": severity}, limit)


def query_sessions(connection, *, start=None, end=None, source_ip=None, limit=100):
    """Return newest sessions using start time for the date bounds."""
    return _query(connection, "sessions", "start_time", "session_id", start, end,
                  {"source_ip": source_ip}, limit)


def overview(connection: sqlite3.Connection) -> dict:
    """Read stored counts and severity totals in a single SQLite snapshot."""
    return _records(connection.execute(
        """SELECT
            (SELECT count(*) FROM events) AS events,
            (SELECT count(*) FROM (SELECT source_ip FROM events WHERE source_ip IS NOT NULL
                 UNION SELECT source_ip FROM sessions WHERE source_ip IS NOT NULL
                 UNION SELECT source_ip FROM alerts WHERE source_ip IS NOT NULL)) AS sources,
            (SELECT count(*) FROM sessions) AS sessions,
            (SELECT count(*) FROM events WHERE event_type = 'cowrie.login.failed') AS failed_logins,
            count(*) AS alerts,
            count(*) FILTER (WHERE severity = 'Low') AS "Low",
            count(*) FILTER (WHERE severity = 'Medium') AS "Medium",
            count(*) FILTER (WHERE severity = 'High') AS "High",
            count(*) FILTER (WHERE severity = 'Critical') AS "Critical"
           FROM alerts"""
    ))[0]
