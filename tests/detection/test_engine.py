from detection.engine import analyse_events
from detection.rules import Detection
from detection.scoring import calculate_risk


def make_detection(points: int) -> Detection:
    return Detection(
        rule_id="TEST-001",
        attack_type="Test",
        description="Test detection",
        risk_points=points,
        evidence={},
        mitre_techniques=[],
        score_reasons=["Test reason"],
    )


def test_empty_detections_return_zero_risk():
    result = calculate_risk([])

    assert result.risk_score == 0
    assert result.severity == "Low"


def test_risk_score_and_severity():
    result = calculate_risk([make_detection(60)])

    assert result.risk_score == 60
    assert result.severity == "High"


def test_risk_score_never_exceeds_100():
    result = calculate_risk([
        make_detection(70),
        make_detection(60),
    ])

    assert result.risk_score == 100
    assert result.severity == "Critical"


def test_empty_event_analysis():
    result = analyse_events([])

    assert result.detections == []
    assert result.risk.risk_score == 0
    assert result.risk.severity == "Low"
