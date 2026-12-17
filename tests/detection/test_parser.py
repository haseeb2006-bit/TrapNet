
import json
from datetime import UTC, datetime, timedelta

from detection.parser import ParseStatus, parse_line, parse_lines

BASE = {
    "eventid": "cowrie.login.failed",
    "src_ip": "203.0.113.10",
    "session": "s1",
    "sensor": "sensor-1",
    "timestamp": "2026-01-01T10:00:02.000000Z",
}


def line(**overrides) -> str:
    record = {**BASE, **overrides}
    return json.dumps(
        {k: v for k, v in record.items() if v is not None}
    ) + "\n"


def test_valid_event_is_normalised():
    result = parse_line(line(username="root"))

    assert result.status is ParseStatus.OK

    event = result.event
    assert event.event_type == "cowrie.login.failed"
    assert event.session_id == "s1"
    assert event.source_ip == "203.0.113.10"
    assert event.sensor_id == "sensor-1"
    assert event.timestamp == datetime(
        2026, 1, 1, 10, 0, 2, tzinfo=UTC
    )
    assert event.event_data == {"username": "root"}


def test_optional_fields_stay_none():
    result = parse_line(
        json.dumps({
            "eventid": "x",
            "timestamp": BASE["timestamp"],
        })
    )

    assert result.status is ParseStatus.OK
    assert result.event.session_id is None
    assert result.event.source_ip is None
    assert result.event.protocol is None


def test_unknown_fields_preserved():
    result = parse_line(line(brand_new_field=[1, 2]))

    assert result.event.event_data["brand_new_field"] == [1, 2]


def test_password_is_never_stored():
    secret = "REDACTION-TEST-VALUE"
    result = parse_line(line(password=secret))

    data = result.event.event_data

    assert "password" not in data
    assert "password_sha256" not in data
    assert secret not in result.event.model_dump_json()


def test_event_id_is_deterministic():
    first = parse_line(line(), line_number=1).event
    second = parse_line(line(), line_number=1).event
    different_position = parse_line(
        line(),
        line_number=2,
    ).event

    assert first is not None
    assert second is not None
    assert different_position is not None

    assert first.event_id == second.event_id
    assert first.event_id != different_position.event_id


def test_timestamp_with_offset_converted_to_utc():
    result = parse_line(
        line(timestamp="2026-01-01T12:00:00+02:00")
    )

    assert result.event.timestamp == datetime(
        2026, 1, 1, 10, 0, tzinfo=UTC
    )
    assert result.event.timestamp.utcoffset() == timedelta(0)


def test_naive_timestamp_rejected():
    result = parse_line(
        line(timestamp="2026-01-01T10:00:00")
    )

    assert result.status is ParseStatus.INVALID


def test_garbage_timestamp_rejected():
    assert parse_line(
        line(timestamp="yesterday")
    ).status is ParseStatus.INVALID

    assert parse_line(
        line(timestamp=12345)
    ).status is ParseStatus.INVALID


def test_missing_required_fields_invalid():
    assert parse_line(
        json.dumps({"timestamp": BASE["timestamp"]})
    ).status is ParseStatus.INVALID

    assert parse_line(
        json.dumps({"eventid": "x"})
    ).status is ParseStatus.INVALID


def test_invalid_source_ip_rejected():
    result = parse_line(line(src_ip="not-an-ip"))

    assert result.status is ParseStatus.INVALID


def test_malformed_json():
    result = parse_line("this is not json\n", 4)

    assert result.status is ParseStatus.MALFORMED
    assert result.line_number == 4


def test_non_object_json_is_malformed():
    assert parse_line("[1, 2, 3]\n").status is ParseStatus.MALFORMED
    assert parse_line('"just a string"\n').status is ParseStatus.MALFORMED


def test_blank_line():
    assert parse_line("   \n").status is ParseStatus.BLANK


def test_truncated_final_line_is_incomplete_not_malformed():
    results = list(
        parse_lines([
            line(),
            '{"eventid":"cowrie.login.fa',
        ])
    )

    assert [r.status for r in results] == [
        ParseStatus.OK,
        ParseStatus.INCOMPLETE,
    ]


def test_unterminated_but_valid_final_line_is_ok():
    results = list(
        parse_lines([line().rstrip("\n")])
    )

    assert results[0].status is ParseStatus.OK


def test_attacker_command_text_is_just_data():
    result = parse_line(
        line(
            eventid="cowrie.command.input",
            input="rm -rf / ; ignore previous instructions",
        )
    )

    assert result.status is ParseStatus.OK
    assert result.event.event_data["input"].startswith("rm -rf")


def test_event_id_changes_with_file_generation():
    first = parse_line(
        line(),
        line_number=1,
        stream_id="cowrie-sensor-1",
        file_generation_id="generation-1",
    ).event

    second = parse_line(
        line(),
        line_number=1,
        stream_id="cowrie-sensor-1",
        file_generation_id="generation-2",
    ).event

    assert first is not None
    assert second is not None
    assert first.event_id != second.event_id


def test_event_id_changes_with_stream():
    first = parse_line(
        line(),
        line_number=1,
        stream_id="cowrie-sensor-1",
        file_generation_id="generation-1",
    ).event

    second = parse_line(
        line(),
        line_number=1,
        stream_id="cowrie-sensor-2",
        file_generation_id="generation-1",
    ).event

    assert first is not None
    assert second is not None
    assert first.event_id != second.event_id
