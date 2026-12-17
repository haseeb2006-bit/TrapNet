from detection.parser import ParseStatus, parse_file
from detection.storage import process_and_store


FIXTURE = "tests/fixtures/synthetic_cowrie.jsonl"


def load_events():
    return [
        result.event
        for result in parse_file(FIXTURE)
        if result.status == ParseStatus.OK and result.event is not None
    ]


def test_events_and_alerts_are_saved(tmp_path):
    db_path = tmp_path / "trapnet_test.sqlite3"

    result = process_and_store(load_events(), db_path)

    assert result["events_inserted"] == 6
    assert result["alerts_inserted"] == 1
    assert result["detections"] == 1


def test_replaying_events_does_not_create_duplicates(tmp_path):
    db_path = tmp_path / "trapnet_test.sqlite3"
    events = load_events()

    first = process_and_store(events, db_path)
    second = process_and_store(events, db_path)

    assert first["events_inserted"] == 6
    assert first["alerts_inserted"] == 1
    assert second["events_inserted"] == 0
    assert second["alerts_inserted"] == 0
