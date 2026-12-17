
"""Cowrie JSONL parser and event normaliser.

Cowrie logs are JSONL: one JSON object per line. Log content is
attacker-influenced, so everything is treated as untrusted data.
It is parsed and stored, never executed or followed.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from detection.models import NormalizedEvent

_PROMOTED = {
    "eventid",
    "timestamp",
    "session",
    "src_ip",
    "protocol",
    "sensor",
}

_SECRET_KEYS = {"password"}

# Stable defaults for local fixtures and basic testing.
# Production ingestion should supply its own persistent identifiers.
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


def _sha256(text: str) -> str:
    """Generate a deterministic SHA-256 event identifier."""
    return hashlib.sha256(
        text.encode("utf-8", errors="replace")
    ).hexdigest()


def _parse_timestamp(value: Any) -> datetime:
    """Parse an ISO 8601 timestamp and convert it to UTC."""

    if not isinstance(value, str):
        raise TypeError("timestamp must be a string")

    parsed = datetime.fromisoformat(value)

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware")

    return parsed.astimezone(UTC)


def _optional_str(value: Any) -> str | None:
    """Convert an optional value to a string."""
    return None if value is None else str(value)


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

    source_ip = record.get("src_ip")

    if source_ip is not None:
        source_ip = str(
            ipaddress.ip_address(str(source_ip))
        )

    event_data: dict[str, Any] = {}

    for key, value in record.items():
        if key in _PROMOTED or key in _SECRET_KEYS:
            continue

        event_data[key] = value

    try:
        return NormalizedEvent(
            event_id=_sha256(
                f"{stream_id}:{file_generation_id}:{record_position}"
            ),
            timestamp=_parse_timestamp(record["timestamp"]),
            event_type=event_type,
            session_id=_optional_str(record.get("session")),
            source_ip=source_ip,
            protocol=_optional_str(record.get("protocol")),
            sensor_id=_optional_str(record.get("sensor")),
            event_data=event_data,
        )

    except ValidationError as exc:
        raise ValueError(str(exc)) from exc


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
        return ParseResult(
            line_number,
            ParseStatus.BLANK,
        )

    try:
        record = json.loads(line)

    except (json.JSONDecodeError, RecursionError) as exc:
        status = (
            ParseStatus.INCOMPLETE
            if is_last_unterminated
            else ParseStatus.MALFORMED
        )

        return ParseResult(
            line_number,
            status,
            error=f"invalid JSON: {exc}",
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

    except (TypeError, ValueError, ValidationError) as exc:
        return ParseResult(
            line_number,
            ParseStatus.INVALID,
            error=str(exc),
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
