"""Deterministic detection rules for TrapNet."""

from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from detection.models import NormalizedEvent


@dataclass(frozen=True)
class RuleConfig:
    """Configurable detection thresholds."""

    auth_failure_threshold: int = 3
    auth_window_minutes: int = 5
    activity_event_threshold: int = 10
    activity_window_minutes: int = 10


@dataclass
class Detection:
    """Explainable result produced by a detection rule."""

    rule_id: str
    attack_type: str
    description: str
    risk_points: int
    evidence: dict[str, Any] = field(default_factory=dict)
    mitre_techniques: list[dict[str, str]] = field(default_factory=list)
    score_reasons: list[str] = field(default_factory=list)


RECON_PATTERNS = {
    "uname", "whoami", "id", "hostname", "ifconfig",
    "ip addr", "ip route", "netstat", "ss -tuln",
    "ps", "w", "last", "cat /etc/passwd",
}

SUSPICIOUS_PATTERNS = {
    "wget", "curl", "chmod", "base64", "nc ",
    "netcat", "bash -i", "/dev/tcp/", "python -c",
    "perl -e", "mkfifo",
}


def _command(event: NormalizedEvent) -> str:
    """Return a normalised command string."""

    value = event.event_data.get("input", "")
    return value.strip().lower() if isinstance(value, str) else ""


def detect_auth_failures(
    events: list[NormalizedEvent],
    config: RuleConfig | None = None,
) -> list[Detection]:
    """Detect repeated failed logins from one source IP."""

    config = config or RuleConfig()
    grouped: dict[str, list[NormalizedEvent]] = {}

    for event in events:
        if event.event_type != "cowrie.login.failed":
            continue
        if event.source_ip:
            grouped.setdefault(event.source_ip, []).append(event)

    detections = []

    for source_ip, failures in grouped.items():
        failures.sort(key=lambda event: event.timestamp)

        for index, event in enumerate(failures):
            window_start = event.timestamp - timedelta(
                minutes=config.auth_window_minutes
            )
            window = [
                item for item in failures
                if window_start <= item.timestamp <= event.timestamp
            ]

            if len(window) >= config.auth_failure_threshold:
                detections.append(
                    Detection(
                        rule_id="AUTH-001",
                        attack_type="Repeated authentication failures",
                        description=(
                            f"Observed {len(window)} failed login attempts "
                            f"from {source_ip} within "
                            f"{config.auth_window_minutes} minutes."
                        ),
                        risk_points=30,
                        evidence={
                            "source_ip": source_ip,
                            "failed_attempts": len(window),
                            "window_minutes": config.auth_window_minutes,
                            "usernames": sorted({
                                str(item.event_data.get("username"))
                                for item in window
                                if item.event_data.get("username")
                            }),
                            "event_ids": [item.event_id for item in window],
                        },
                        mitre_techniques=[
                            {
                                "id": "T1110",
                                "name": "Brute Force",
                                "rationale": (
                                    "Repeated failed authentication attempts "
                                    "were observed."
                                ),
                            }
                        ],
                        score_reasons=[
                            f"{len(window)} failed logins within the configured window."
                        ],
                    )
                )
                break

    return detections


def detect_reconnaissance(
    events: list[NormalizedEvent],
) -> list[Detection]:
    """Detect observed commands consistent with reconnaissance."""

    detections = []

    for event in events:
        if event.event_type != "cowrie.command.input":
            continue

        command = _command(event)
        matched = [
            pattern for pattern in RECON_PATTERNS
            if command == pattern or command.startswith(pattern + " ")
        ]

        if not matched:
            continue

        detections.append(
            Detection(
                rule_id="RECON-001",
                attack_type="Reconnaissance-like activity",
                description=(
                    "An observed shell command is consistent with "
                    "system or network discovery."
                ),
                risk_points=15,
                evidence={
                    "command": command,
                    "matched_patterns": matched,
                    "session_id": event.session_id,
                    "event_id": event.event_id,
                },
                mitre_techniques=[
                    {
                        "id": "T1082",
                        "name": "System Information Discovery",
                        "rationale": (
                            "The observed command is consistent with "
                            "system information discovery."
                        ),
                    }
                ],
                score_reasons=[
                    f"Observed reconnaissance-like command: {command}"
                ],
            )
        )

    return detections


def detect_suspicious_commands(
    events: list[NormalizedEvent],
) -> list[Detection]:
    """Detect commands matching documented suspicious patterns."""

    detections = []

    for event in events:
        if event.event_type != "cowrie.command.input":
            continue

        command = _command(event)
        matched = [
            pattern for pattern in SUSPICIOUS_PATTERNS
            if pattern in command
        ]

        if not matched:
            continue

        detections.append(
            Detection(
                rule_id="CMD-001",
                attack_type="Suspicious command activity",
                description=(
                    "An observed command matches a documented "
                    "suspicious command pattern."
                ),
                risk_points=25,
                evidence={
                    "command": command,
                    "matched_patterns": matched,
                    "session_id": event.session_id,
                    "event_id": event.event_id,
                },
                mitre_techniques=[
                    {
                        "id": "T1105",
                        "name": "Ingress Tool Transfer",
                        "rationale": (
                            "A download utility pattern was observed."
                        ),
                    }
                ] if any(
                    pattern in matched for pattern in ("wget", "curl")
                ) else [],
                score_reasons=[
                    f"Command matched suspicious pattern(s): {', '.join(matched)}"
                ],
            )
        )

    return detections


def detect_repeated_activity(
    events: list[NormalizedEvent],
    config: RuleConfig | None = None,
) -> list[Detection]:
    """Detect unusually frequent events from a source IP."""

    config = config or RuleConfig()
    grouped: dict[str, list[NormalizedEvent]] = {}

    for event in events:
        if event.source_ip:
            grouped.setdefault(event.source_ip, []).append(event)

    detections = []

    for source_ip, source_events in grouped.items():
        source_events.sort(key=lambda event: event.timestamp)

        for event in source_events:
            window_start = event.timestamp - timedelta(
                minutes=config.activity_window_minutes
            )
            window = [
                item for item in source_events
                if window_start <= item.timestamp <= event.timestamp
            ]

            if len(window) >= config.activity_event_threshold:
                detections.append(
                    Detection(
                        rule_id="ACT-001",
                        attack_type="Repeated source activity",
                        description=(
                            f"Observed {len(window)} events from {source_ip} "
                            f"within {config.activity_window_minutes} minutes."
                        ),
                        risk_points=15,
                        evidence={
                            "source_ip": source_ip,
                            "event_count": len(window),
                            "window_minutes": config.activity_window_minutes,
                            "event_ids": [item.event_id for item in window],
                        },
                        score_reasons=[
                            f"{len(window)} events from one source in the configured window."
                        ],
                    )
                )
                break

    return detections


def run_detection_rules(
    events: list[NormalizedEvent],
    config: RuleConfig | None = None,
) -> list[Detection]:
    """Run all initial deterministic detection rules."""

    return (
        detect_auth_failures(events, config)
        + detect_reconnaissance(events)
        + detect_suspicious_commands(events)
        + detect_repeated_activity(events, config)
    )
