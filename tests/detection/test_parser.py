
import json
from datetime import UTC, datetime

import pytest

from detection.parser import (
    ParseStatus,
    _sanitize_value,
    parse_line,
    parse_lines,
)

BASE = {
    "eventid": "cowrie.login.failed",
    "src_ip": "203.0.113.10",
    "session": "s1",
    "sensor": "sensor-1",
    "timestamp": "2026-01-01T10:00:02.000000Z",
}


def line(**overrides):
    record = {**BASE, **overrides}
    return json.dumps(
        {key: value for key, value in record.items() if value is not None}
    ) + "\n"


def test_parse_valid_event():
    result = parse_line(line())

    assert result.status == ParseStatus.OK
    assert result.event is not None
    assert result.event.event_type == "cowrie.login.failed"


def test_parse_blank_line():
    result = parse_line("\n")

    assert result.status == ParseStatus.BLANK


def test_parse_malformed_json():
    result = parse_line("{invalid json}\n")

    assert result.status == ParseStatus.MALFORMED


def test_parse_non_object_json():
    result = parse_line('["not", "an", "object"]\n')

    assert result.status == ParseStatus.MALFORMED


def test_missing_eventid_is_invalid():
    result = parse_line(line(eventid=None))

    assert result.status == ParseStatus.INVALID


def test_missing_timestamp_is_invalid():
    result = parse_line(line(timestamp=None))

    assert result.status == ParseStatus.INVALID


def test_invalid_timestamp_is_rejected():
    result = parse_line(line(timestamp="not-a-timestamp"))

    assert result.status == ParseStatus.INVALID


def test_naive_timestamp_is_rejected():
    result = parse_line(line(timestamp="2026-01-01T10:00:02"))

    assert result.status == ParseStatus.INVALID


def test_timestamp_is_converted_to_utc():
    result = parse_line(
        line(timestamp="2026-01-01T12:00:02+02:00")
    )

    assert result.event is not None
    assert result.event.timestamp == datetime(
        2026, 1, 1, 10, 0, 2, tzinfo=UTC
    )


def test_timestamp_overflow_is_rejected():
    result = parse_line(
        line(timestamp="9999-12-31T23:59:59-23:59")
    )

    assert result.status == ParseStatus.INVALID


def test_invalid_ip_is_rejected():
    result = parse_line(line(src_ip="not-an-ip"))

    assert result.status == ParseStatus.INVALID


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("session", ["invalid"]),
        ("protocol", 123),
        ("sensor", True),
        ("src_ip", 123),
    ],
)
def test_optional_fields_reject_invalid_types(field, invalid_value):
    result = parse_line(line(**{field: invalid_value}))

    assert result.status == ParseStatus.INVALID
    assert result.event is None


def test_event_specific_fields_reject_invalid_types():
    result = parse_line(
        line(username=123)
    )

    assert result.status == ParseStatus.INVALID
    assert result.event is None


def test_unknown_fields_are_not_preserved():
    result = parse_line(
        line(
            unexpected_field="should not be stored",
            password="secret123",
        )
    )

    assert result.event is not None
    assert "unexpected_field" not in result.event.event_data
    assert "password" not in result.event.event_data


def test_event_data_keeps_allowed_fields():
    result = parse_line(
        line(username="root", realm="ssh")
    )

    assert result.event is not None
    assert result.event.event_data == {
        "username": "root",
        "realm": "ssh",
    }


def test_event_id_is_deterministic():
    first = parse_line(line(), 1)
    second = parse_line(line(), 1)
    different_position = parse_line(line(), 2)

    assert first.event is not None
    assert second.event is not None
    assert different_position.event is not None

    assert first.event.event_id == second.event.event_id
    assert first.event.event_id != different_position.event.event_id


def test_event_id_changes_with_file_generation():
    first = parse_line(
        line(),
        1,
        file_generation_id="generation-1",
    )
    second = parse_line(
        line(),
        1,
        file_generation_id="generation-2",
    )

    assert first.event is not None
    assert second.event is not None
    assert first.event.event_id != second.event.event_id


def test_event_id_changes_with_stream():
    first = parse_line(
        line(),
        1,
        stream_id="stream-1",
    )
    second = parse_line(
        line(),
        1,
        stream_id="stream-2",
    )

    assert first.event is not None
    assert second.event is not None
    assert first.event.event_id != second.event.event_id


def test_parse_lines_preserves_line_numbers():
    results = list(
        parse_lines(
            [
                line(),
                "\n",
                "{invalid}\n",
            ]
        )
    )

    assert [result.line_number for result in results] == [1, 2, 3]
    assert [result.status for result in results] == [
        ParseStatus.OK,
        ParseStatus.BLANK,
        ParseStatus.MALFORMED,
    ]


def test_unterminated_last_line_is_incomplete():
    result = parse_line(
        '{"eventid":',
        1,
        is_last_unterminated=True,
    )

    assert result.status == ParseStatus.INCOMPLETE


@pytest.mark.parametrize(
    "value",
    ["NaN", "Infinity", "-Infinity", "1e999"],
)
def test_non_finite_json_numbers_are_rejected(value):
    raw = (
        '{"eventid":"cowrie.login.failed",'
        '"timestamp":"2026-01-01T10:00:02Z",'
        f'"unexpected_field":{value}'
        "}\n"
    )

    result = parse_line(raw)

    assert result.status == ParseStatus.MALFORMED
    assert result.event is None


def test_invalid_record_does_not_stop_following_records():
    results = list(
        parse_lines(
            [
                line(session=123),
                line(username="root"),
            ]
        )
    )

    assert len(results) == 2
    assert results[0].status == ParseStatus.INVALID
    assert results[1].status == ParseStatus.OK
    assert results[1].event is not None


def test_nested_credentials_are_removed():
    sanitized = _sanitize_value(
        {
            "username": "root",
            "password": "secret123",
            "nested": {
                "token": "abc123",
                "safe": "keep",
            },
        }
    )

    assert sanitized == {
        "username": "root",
        "nested": {
            "safe": "keep",
        },
    }


def test_credentials_inside_allowed_nested_data_are_removed():
    sanitized = _sanitize_value(
        {
            "command": "uname -a",
            "password": "secret123",
            "safe_field": "retained",
            "nested": {
                "token": "abc123",
                "value": "safe",
            },
        }
    )

    assert sanitized == {
        "command": "uname -a",
        "safe_field": "retained",
        "nested": {
            "value": "safe",
        },
    }


def test_invalid_ip_error_does_not_expose_input():
    result = parse_line(line(src_ip="private-sensitive-input"))

    assert result.status == ParseStatus.INVALID
    assert result.error is not None
    assert "private-sensitive-input" not in result.error
