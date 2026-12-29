
"""Shared data models for the TrapNet detection engine."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class NormalizedEvent(BaseModel):
    """A Cowrie event after normalisation.

    Only fields Cowrie actually provided are filled in.
    Optional fields remain None rather than being invented.
    """

    model_config = ConfigDict(
        frozen=True,
        strict=True,
    )

    event_id: str
    timestamp: datetime
    event_type: str
    session_id: str | None = None
    source_ip: str | None = None
    protocol: str | None = None
    sensor_id: str | None = None
    event_data: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def must_be_utc(cls, value: datetime) -> datetime:
        """Require a timezone-aware UTC timestamp."""

        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")

        if value.utcoffset().total_seconds() != 0:
            raise ValueError("timestamp must be UTC")

        return value
