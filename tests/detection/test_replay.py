
from pathlib import Path

from detection.replay import replay_file

FIXTURE = (
    Path(__file__).parent.parent
    / "fixtures"
    / "synthetic_cowrie.jsonl"
)


def test_replay_counts():
    stats = replay_file(FIXTURE)

    assert len(stats.events) == 6
    assert stats.status_counts["ok"] == 6
    assert stats.status_counts["malformed"] == 1
    assert stats.status_counts["incomplete"] == 1
    assert stats.duplicates == 0


def test_replay_event_types_in_order():
    types = [
        event.event_type
        for event in replay_file(FIXTURE).events
    ]

    assert types == [
        "cowrie.session.connect",
        "cowrie.login.failed",
        "cowrie.login.failed",
        "cowrie.login.success",
        "cowrie.command.input",
        "cowrie.session.closed",
    ]


def test_replay_is_idempotent():
    seen: set[str] = set()

    first = replay_file(FIXTURE, seen)
    second = replay_file(FIXTURE, seen)

    assert len(first.events) == 6
    assert len(second.events) == 0
    assert second.duplicates == 6


def test_replay_reports_error_line_numbers():
    stats = replay_file(FIXTURE)

    assert [number for number, _ in stats.errors] == [4, 8]


def test_fixture_has_no_plaintext_password_field():
    assert '"password"' not in FIXTURE.read_text(
        encoding="utf-8"
    )


def test_replay_handles_bad_utf8(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_bytes(b'\xff\xfe broken\n')

    stats = replay_file(path)

    assert stats.status_counts["malformed"] == 1


def test_replay_keeps_identical_records_at_different_positions(tmp_path):
    path = tmp_path / "identical.jsonl"

    record = (
        '{"eventid":"cowrie.login.failed",'
        '"timestamp":"2026-01-01T10:00:00+00:00",'
        '"username":"root"}'
    )

    path.write_text(
        f"{record}\n{record}\n",
        encoding="utf-8",
    )

    stats = replay_file(path)

    assert len(stats.events) == 2
    assert stats.duplicates == 0
    assert stats.events[0].event_id != stats.events[1].event_id

def test_replay_continues_after_invalid_record(tmp_path):
    path = tmp_path / "invalid_then_valid.jsonl"

    path.write_text(
        '{"eventid":"cowrie.login.failed",'
        '"timestamp":"2026-01-01T10:00:00+00:00",'
        '"session":[]}\n'
        '{"eventid":"cowrie.login.failed",'
        '"timestamp":"2026-01-01T10:01:00+00:00",'
        '"username":"root"}\n',
        encoding="utf-8",
    )

    stats = replay_file(path)

    assert stats.status_counts["invalid"] == 1
    assert stats.status_counts["ok"] == 1
    assert len(stats.events) == 1
    assert stats.events[0].event_data["username"] == "root"
    assert [number for number, _ in stats.errors] == [1]
