from database.db_manager import connect_database
from database.repository import get_checkpoint
from detection.ingest import ingest_file

STREAM_ID = "test-cowrie-stream"


def make_record(minute):
    return (
        '{"eventid":"cowrie.login.failed",'
        f'"timestamp":"2026-01-01T12:{minute:02d}:00+00:00",'
        '"src_ip":"192.0.2.10",'
        '"protocol":"ssh",'
        '"username":"root"}'
    )


def test_ingestion_saves_checkpoint_and_resumes(tmp_path):
    log = tmp_path / "cowrie.jsonl"
    db = tmp_path / "trapnet.sqlite3"

    first_record = (make_record(0) + "\n").encode("utf-8")
    second_record = (make_record(1) + "\n").encode("utf-8")

    log.write_bytes(first_record)

    first = ingest_file(log, db, stream_id=STREAM_ID)

    assert first["events_read"] == 1
    assert first["storage"]["events_inserted"] == 1

    with connect_database(db) as connection:
        saved = get_checkpoint(connection, STREAM_ID)

    assert saved == len(first_record)

    with log.open("ab") as handle:
        handle.write(second_record)

    second = ingest_file(log, db, stream_id=STREAM_ID)

    assert second["events_read"] == 1
    assert second["storage"]["events_inserted"] == 1

    with connect_database(db) as connection:
        final_position = get_checkpoint(connection, STREAM_ID)

    assert final_position == len(first_record + second_record)


def test_incomplete_final_line_is_not_processed(tmp_path):
    log = tmp_path / "incomplete.jsonl"
    db = tmp_path / "trapnet.sqlite3"

    first_record = (make_record(0) + "\n").encode("utf-8")
    second_record = make_record(1).encode("utf-8")

    log.write_bytes(first_record + second_record[:30])

    first = ingest_file(log, db, stream_id=STREAM_ID)

    assert first["events_read"] == 1
    assert first["checkpoint"] == len(first_record)

    with log.open("ab") as handle:
        handle.write(second_record[30:] + b"\n")

    second = ingest_file(log, db, stream_id=STREAM_ID)

    assert second["events_read"] == 1
    assert second["storage"]["events_inserted"] == 1


def test_restarting_does_not_reingest_committed_records(tmp_path):
    log = tmp_path / "restart.jsonl"
    db = tmp_path / "trapnet.sqlite3"

    records = (
        (make_record(0) + "\n" + make_record(1) + "\n")
        .encode("utf-8")
    )
    log.write_bytes(records)

    first = ingest_file(log, db, stream_id=STREAM_ID)
    second = ingest_file(log, db, stream_id=STREAM_ID)

    assert first["events_read"] == 2
    assert first["storage"]["events_inserted"] == 2

    assert second["events_read"] == 0
    assert second["storage"]["events_inserted"] == 0

    with connect_database(db) as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM events"
        ).fetchone()[0]

    assert count == 2


def test_checkpoint_advances_after_malformed_complete_line(tmp_path):
    log = tmp_path / "malformed.jsonl"
    db = tmp_path / "trapnet.sqlite3"

    valid = (make_record(0) + "\n").encode("utf-8")
    malformed = b'{"eventid": invalid json}\n'

    log.write_bytes(valid + malformed)

    result = ingest_file(log, db, stream_id=STREAM_ID)

    assert result["events_read"] == 1
    assert result["status_counts"]["ok"] == 1
    assert result["status_counts"]["malformed"] == 1

    expected_position = len(valid + malformed)

    with connect_database(db) as connection:
        saved = get_checkpoint(connection, STREAM_ID)

    assert saved == expected_position
