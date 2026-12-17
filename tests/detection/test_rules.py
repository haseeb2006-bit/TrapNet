from detection.engine import analyse_events
from detection.parser import ParseStatus, parse_file
from detection.rules import RuleConfig


FIXTURE = "tests/fixtures/synthetic_cowrie.jsonl"


def load_events():
    results = parse_file(FIXTURE)
    return [
        result.event
        for result in results
        if result.status == ParseStatus.OK and result.event is not None
    ]


def test_default_threshold_does_not_flag_two_failed_logins():
    result = analyse_events(load_events())

    assert not any(d.rule_id == "AUTH-001" for d in result.detections)


def test_authentication_rule_triggers_at_two_failures():
    result = analyse_events(
        load_events(),
        RuleConfig(auth_failure_threshold=2),
    )

    auth_detections = [
        d for d in result.detections if d.rule_id == "AUTH-001"
    ]

    assert len(auth_detections) == 1
    assert auth_detections[0].risk_points == 30


def test_reconnaissance_rule_detects_uname():
    result = analyse_events(load_events())

    recon_detections = [
        d for d in result.detections if d.rule_id == "RECON-001"
    ]

    assert len(recon_detections) == 1
    assert "uname" in recon_detections[0].evidence["command"]
