"""Persistent, restart-safe ingestion of Cowrie JSONL files."""

from collections import Counter
from pathlib import Path

from database.db_manager import connect_database, initialize_database
from database.repository import get_checkpoint
from detection.parser import parse_line
from detection.storage import process_and_store

DEFAULT_STREAM_ID = "cowrie-default-stream"
DEFAULT_FILE_GENERATION_ID = "default-generation"


def _count_lines_before(handle, position: int) -> int:
    """Count newline characters before a byte position."""
    handle.seek(0)
    remaining = position
    count = 0

    while remaining:
        chunk = handle.read(min(65536, remaining))
        if not chunk:
            raise ValueError("Checkpoint exceeds the file size.")
        count += chunk.count(b"\n")
        remaining -= len(chunk)

    return count


def ingest_file(
    path: str | Path,
    db_path: str | Path | None = None,
    *,
    stream_id: str = DEFAULT_STREAM_ID,
    file_generation_id: str = DEFAULT_FILE_GENERATION_ID,
) -> dict:
    """Ingest complete JSONL records and persist the byte checkpoint."""
    path = Path(path)

    if not path.is_file():
        raise FileNotFoundError(f"Cowrie log file not found: {path}")

    if not isinstance(stream_id, str) or not stream_id.strip():
        raise ValueError("stream_id cannot be empty.")

    if (
        not isinstance(file_generation_id, str)
        or not file_generation_id.strip()
    ):
        raise ValueError("file_generation_id cannot be empty.")

    initialize_database(db_path)

    with connect_database(db_path) as connection:
        checkpoint = get_checkpoint(connection, stream_id)

    start_position = checkpoint if checkpoint is not None else 0

    status_counts = Counter()
    errors = []

    with path.open("rb") as handle:
        file_size = path.stat().st_size

        if start_position > file_size:
            raise ValueError(
                "Saved checkpoint exceeds file size. "
                "The log may have been rotated or truncated. "
                "Use a new stream_id for the new file generation."
            )

        if start_position:
            handle.seek(start_position - 1)
            if handle.read(1) != b"\n":
                raise ValueError(
                    "Saved checkpoint is not at a record boundary."
                )

        starting_line = _count_lines_before(
            handle, start_position
        ) + 1

        handle.seek(start_position)
        remaining_data = handle.read()

    last_newline = remaining_data.rfind(b"\n")

    if last_newline < 0:
        return {
            "events_read": 0,
            "status_counts": {},
            "errors": [],
            "checkpoint": start_position,
            "storage": {
                "events_inserted": 0,
                "alerts_inserted": 0,
                "detections": 0,
            },
        }

    complete_data = remaining_data[:last_newline + 1]
    new_position = start_position + len(complete_data)

    events = []
    complete_lines = complete_data.split(b"\n")[:-1]

    for index, raw_line in enumerate(complete_lines):
        line_number = starting_line + index

        result = parse_line(
            raw_line.decode("utf-8", errors="replace"),
            line_number,
            is_last_unterminated=False,
            stream_id=stream_id,
            file_generation_id=file_generation_id,
        )

        status_counts[result.status.value] += 1

        if result.event is not None:
            events.append(result.event)
        elif result.error:
            errors.append((result.line_number, result.error))

    storage_result = process_and_store(
        events,
        db_path,
        checkpoint=(stream_id, new_position),
    )

    return {
        "events_read": len(events),
        "status_counts": dict(status_counts),
        "errors": errors,
        "checkpoint": new_position,
        "storage": storage_result,
    }
