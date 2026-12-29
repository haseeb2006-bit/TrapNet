"""Explainable risk scoring for TrapNet alerts."""

from dataclasses import dataclass

from detection.rules import Detection


@dataclass(frozen=True)
class RiskResult:
    risk_score: int
    severity: str
    score_reasons: list[str]


def calculate_risk(detections: list[Detection]) -> RiskResult:
    """Calculate a capped risk score from observed detection evidence."""

    if not detections:
        return RiskResult(
            risk_score=0,
            severity="Low",
            score_reasons=["No detection rules were triggered."],
        )

    # Sum rule contributions and cap the final score at 100.
    raw_score = sum(item.risk_points for item in detections)
    score = min(100, max(0, raw_score))

    if score < 25:
        severity = "Low"
    elif score < 50:
        severity = "Medium"
    elif score < 80:
        severity = "High"
    else:
        severity = "Critical"

    reasons = [
        f"{item.rule_id}: {item.description} (+{item.risk_points})"
        for item in detections
    ]

    if raw_score > 100:
        reasons.append("Risk score capped at 100.")

    return RiskResult(
        risk_score=score,
        severity=severity,
        score_reasons=reasons,
    )
