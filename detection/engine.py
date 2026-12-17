"""Detection engine connecting rules and risk scoring."""

from dataclasses import dataclass

from detection.models import NormalizedEvent
from detection.rules import RuleConfig, run_detection_rules
from detection.scoring import RiskResult, calculate_risk


@dataclass(frozen=True)
class DetectionResult:
    detections: list
    risk: RiskResult


def analyse_events(
    events: list[NormalizedEvent],
    config: RuleConfig | None = None,
) -> DetectionResult:
    """Analyse events and calculate their combined risk."""

    detections = run_detection_rules(events, config or RuleConfig())
    risk = calculate_risk(detections)

    return DetectionResult(
        detections=detections,
        risk=risk,
    )
