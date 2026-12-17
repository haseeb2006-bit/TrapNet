
"""Fixture replay runner: push a JSONL file through the parser.

Usage:
    python -m detection.replay tests/fixtures/synthetic_cowrie.jsonl
"""

from __future__ import annotations

import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from detection.models import NormalizedEvent
from detection.parser import (
    ParseStatus,
    parse_file,
)

_DEFAULT_STREAM_ID = "cowrie-default-stream"
_DEFAULT_FILE_GENERATION_ID = "default-generation"


@dataclass
class ReplayStats:
    events: list[NormalizedEvent] = field(default_factory=list)
    status_counts: Counter[str] = field(default_factory=Counter)
    duplicates: int = 0
    errors: list[tuple[int, str]] = field(default_factory=list)


def replay_file(
    path: str | Path,
    seen_ids: set[str] | None = None,
    *,
    stream_id: str = _DEFAULT_STREAM_ID,
    file_generation_id: str = _DEFAULT_FILE_GENERATION_ID,
) -> ReplayStats:
    """Replay a file and skip event IDs that have already been seen."""

    seen = seen_ids if seen_ids is not None else set()
    stats = ReplayStats()

    for result in parse_file(
        path,
        stream_id=stream_id,
        file_generation_id=file_generation_id,
    ):
        stats.status_counts[result.status.value] += 1

        if result.status is ParseStatus.OK and result.event is not None:
            if result.event.event_id in seen:
                stats.duplicates += 1
                continue

            seen.add(result.event.event_id)
            stats.events.append(result.event)

        elif result.status in (
            ParseStatus.MALFORMED,
            ParseStatus.INVALID,
            ParseStatus.INCOMPLETE,
        ):
            stats.errors.append(
                (result.line_number, result.error or "")
            )

    return stats


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m detection.replay <file.jsonl>")
        return 2

    stats = replay_file(argv[1])

    print(f"events parsed : {len(stats.events)}")
    print(f"status counts : {dict(stats.status_counts)}")

    for line_number, error in stats.errors:
        print(f"  line {line_number}: {error[:80]}")

    for event in stats.events:
        print(
            f"  {event.timestamp.isoformat()}  "
            f"{event.event_type:<24} {event.session_id}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
