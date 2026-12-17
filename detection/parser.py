
"""Cowrie JSONL parser and event normaliser.

Cowrie logs are JSONL: one JSON object per line. Log content is
attacker-influenced, so everything is treated as untrusted data.
It is parsed and stored, never executed or followed.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from detection.models import NormalizedEvent

_SECRET_KEYS = {
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "api_key",
    "private_key",
    "credential",
    "credentials",
}

_EVENT_ALLOWED_FIELDS = {
    "cowrie.session.connect": {
        "dst_ip",
        "dst_port",
        "src_port",
        "realm",
    },
    "cowrie.login.failed": {
        "username",
        "realm",
    },
    "cowrie.login.success": {
        "username",
        "realm",
    },
    "cowrie.command.input": {
        "input",
    },
    "cowrie.session.closed": {
        "duration",
    },
}

_EVENT_FIELD_TYPES = {
    "cowrie.session.connect": {
        "dst_ip": str,
        "dst_port": int,
        "src_port": int,
        "realm": str,
    },
    "cowrie.login.failed": {
        "username": str,
        "realm": str,
    },
    "cowrie.login.success": {
        "username": str,
        "realm": str,
    },
    "cowrie.command.input": {
        "input": str,
    },
    "cowrie.session.closed": {
        "duration": (int, float),
    },
}

_DEFAULT_STREAM_ID = "cowrie-default-stream"
_DEFAULT_FILE_GENERATION_ID = "default-generation"


class ParseStatus(str, Enum):
    OK = "ok"
    BLANK = "blank"
    MALFORMED = "malformed"
    INVALID = "invalid"
    INCOMPLETE = "incomplete"


@dataclass(frozen=True)
class ParseResult:
    line_number: int
    status: ParseStatus
    event: NormalizedEvent | None = None
    error: str | None = None


class _NonFiniteJSON(ValueError):
    """Raised when JSON contains a non-finite numeric value."""


def _reject_constant(value: str) -> None:
    """Reject JSON NaN and Infinity constants."""
    raise _NonFiniteJSON("non-finite JSON number")


def _parse_json_float(value: str) -> float:
    """Parse a JSON float while rejecting numeric overflow."""
    parsed = float(value)

    if not math.isfinite(parsed):
        raise _NonFiniteJSON("non-finite JSON number")

    return parsed


def _sha256(text: str) -> str:
    """Generate a deterministic SHA-256 event identifier."""
    return hashlib.sha256(
        text.encode("utf-8", errors="replace")
    ).hexdigest()


def _parse_timestamp(value: Any) -> datetime:
    """Parse an ISO 8601 timestamp and convert it to UTC."""

    if not isinstance(value, str):
        raise TypeError("timestamp must be a string")

    try:
        parsed = datetime.fromisoformat(value)

        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")

        return parsed.astimezone(UTC)

    except (ValueError, OverflowError):
        raise ValueError("invalid timestamp") from None


def _validate_optional_string(
    record: dict[str, Any],
    field: str,
) -> str | None:
    """Validate an optional string without coercing its value."""

    value = record.get(field)

    if value is not None and not isinstance(value, str):
        raise TypeError(f"{field} must be a string or null")

    return value


def _sanitize_value(value: Any) -> Any:
    """Recursively remove credential-related fields."""

    if isinstance(value, dict):
        sanitized = {}

        for key, item in value.items():
            if not isinstance(key, str):
                continue

            normalized_key = key.lower().replace("-", "_")

            if normalized_key in _SECRET_KEYS:
                continue

            sanitized[key] = _sanitize_value(item)

        return sanitized

    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]

    return value


def _validate_event_fields(
    event_type: str,
    record: dict[str, Any],
) -> dict[str, Any]:
    """Validate and sanitise approved event-specific fields."""

    allowed_fields = _EVENT_ALLOWED_FIELDS.get(event_type, set())
    expected_types = _EVENT_FIELD_TYPES.get(event_type, {})
    event_data = {}

    for key in allowed_fields:
        if key not in record:
            continue

        value = record[key]
        expected_type = expected_types[key]

        if isinstance(value, bool) or not isinstance(value, expected_type):
            raise TypeError(f"{key} has an invalid type")

        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError(f"{key} must be finite")

        event_data[key] = _sanitize_value(value)

    return event_data


def normalize(
    record: dict[str, Any],
    raw_line: str,
    *,
    stream_id: str = _DEFAULT_STREAM_ID,
    file_generation_id: str = _DEFAULT_FILE_GENERATION_ID,
    record_position: int = 0,
) -> NormalizedEvent:
    """Convert a decoded Cowrie record into a NormalizedEvent."""

    event_type = record.get("eventid")

    if not isinstance(event_type, str) or not event_type:
        raise ValueError("missing or invalid eventid")

    if "timestamp" not in record:
        raise ValueError("missing timestamp")

    if not isinstance(stream_id, str) or not stream_id:
        raise ValueError("invalid stream identifier")

    if not isinstance(file_generation_id, str) or not file_generation_id:
        raise ValueError("invalid file generation identifier")

    if (
        not isinstance(record_position, int)
        or isinstance(record_position, bool)
        or record_position < 0
    ):
        raise ValueError("invalid record position")

    session_id = _validate_optional_string(record, "session")
    protocol = _validate_optional_string(record, "protocol")
    sensor_id = _validate_optional_string(record, "sensor")

    source_ip = record.get("src_ip")

    if source_ip is not None:
        if not isinstance(source_ip, str):
            raise TypeError("invalid source IP")

        try:
            source_ip = str(ipaddress.ip_address(source_ip))
        except ValueError:
            raise ValueError("invalid source IP") from None

    event_data = _validate_event_fields(event_type, record)

    try:
        return NormalizedEvent(
            event_id=_sha256(
                f"{stream_id}:{file_generation_id}:{record_position}"
            ),
            timestamp=_parse_timestamp(record["timestamp"]),
            event_type=event_type,
            session_id=session_id,
            source_ip=source_ip,
            protocol=protocol,
            sensor_id=sensor_id,
            event_data=event_data,
        )

    except ValidationError as exc:
        raise ValueError("invalid normalized event") from exc


def parse_line(
    line: str,
    line_number: int = 0,
    *,
    is_last_unterminated: bool = False,
    stream_id: str = _DEFAULT_STREAM_ID,
    file_generation_id: str = _DEFAULT_FILE_GENERATION_ID,
) -> ParseResult:
    """Parse one JSONL line without exposing parsing exceptions."""

    if not line.strip():
        return ParseResult(line_number, ParseStatus.BLANK)

    try:
        record = json.loads(
            line,
            parse_constant=_reject_constant,
            parse_float=_parse_json_float,
        )

    except _NonFiniteJSON:
        return ParseResult(
            line_number,
            ParseStatus.MALFORMED,
            error="non-finite JSON number",
        )

    except (json.JSONDecodeError, RecursionError, ValueError):
        status = (
            ParseStatus.INCOMPLETE
            if is_last_unterminated
            else ParseStatus.MALFORMED
        )

        return ParseResult(
            line_number,
            status,
            error="invalid JSON",
        )

    if not isinstance(record, dict):
        return ParseResult(
            line_number,
            ParseStatus.MALFORMED,
            error="JSON value is not an object",
        )

    try:
        event = normalize(
            record,
            line,
            stream_id=stream_id,
            file_generation_id=file_generation_id,
            record_position=line_number,
        )

    except (TypeError, ValueError, ValidationError, OverflowError):
        return ParseResult(
            line_number,
            ParseStatus.INVALID,
            error="invalid event",
        )

    return ParseResult(
        line_number,
        ParseStatus.OK,
        event=event,
    )


def parse_lines(
    lines: Iterable[str],
    *,
    stream_id: str = _DEFAULT_STREAM_ID,
    file_generation_id: str = _DEFAULT_FILE_GENERATION_ID,
) -> Iterator[ParseResult]:
    """Parse lines one at a time, preserving their line endings."""

    for number, line in enumerate(lines, start=1):
        unterminated = not line.endswith("\n")

        yield parse_line(
            line,
            number,
            is_last_unterminated=unterminated,
            stream_id=stream_id,
            file_generation_id=file_generation_id,
        )


def parse_file(
    path: str | Path,
    *,
    stream_id: str = _DEFAULT_STREAM_ID,
    file_generation_id: str = _DEFAULT_FILE_GENERATION_ID,
) -> Iterator[ParseResult]:
    """Parse a JSONL file, replacing undecodable bytes."""

    with open(
        path,
        encoding="utf-8",
        errors="replace",
        newline="",
    ) as handle:
        yield from parse_lines(
            handle,
            stream_id=stream_id,
            file_generation_id=file_generation_id,
        )
