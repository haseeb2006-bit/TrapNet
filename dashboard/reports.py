"""Allowlisted presentation and CSV fields for investigation records."""

import csv
import io
import re
import unicodedata

REPORT_FIELDS = (
    "record_type", "timestamp", "event_id", "alert_id", "session_id", "source_ip", "protocol",
    "event_type", "attack_type", "rule_id", "risk_score", "severity", "evidence_event_ids",
    "first_seen", "last_seen", "start_time", "end_time", "status", "events", "sessions",
    "successes", "failures",
)
SECRET_VALUE = re.compile(
    r"""(?ix)(\b(?:password|passwd|passphrase|token|secret|api[_-]?key|authorization)
             \s*[:=]\s*)(?:"[^"]*"|'[^']*'|\S+)"""
)
SAFE_COMMAND = re.compile(
    r"(?:pwd|id|whoami|hostname|uname(?: -[asrm]+)?|ls(?: -[alh]+)?|date|uptime|exit)"
)


def safe_text(value):
    text = SECRET_VALUE.sub(r"\1[redacted]", str(value))
    return "".join(char if char.isprintable() else " " for char in text)


def observed_data(event):
    """Show limited observed fields. Withhold arbitrary command arguments."""
    data = event["event_data"]
    if event["event_type"] in ("cowrie.login.success", "cowrie.login.failed"):
        username = data.get("username")
        return safe_text(username)[:64] if isinstance(username, str) else "Unknown"
    if event["event_type"] == "cowrie.command.input":
        command = data.get("input")
        if isinstance(command, str) and SAFE_COMMAND.fullmatch(command.strip()):
            return command.strip()
        return "Command observed · text withheld" if command else "Command text unavailable"
    return ""


def evidence_ids(evidence):
    candidates = evidence.get("event_ids", [])
    ids = [item for item in candidates if isinstance(item, str)] if isinstance(candidates, list) else []
    if isinstance(evidence.get("event_id"), str):
        ids.append(evidence["event_id"])
    return list(dict.fromkeys(ids))


def _safe_cell(value):
    if value is None:
        return ""
    if isinstance(value, (int, float)):
        return value
    text = safe_text(value)
    normalized = unicodedata.normalize("NFKC", text).lstrip()
    if normalized.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def investigation_csv(rows):
    output = io.StringIO(newline="")
    headers = [f"{field}_utc" if field in (
        "timestamp", "first_seen", "last_seen", "start_time", "end_time",
    ) else field for field in REPORT_FIELDS]
    writer = csv.writer(output, quoting=csv.QUOTE_ALL)
    writer.writerow(headers)
    for row in rows:
        projected = {**row, "evidence_event_ids": ", ".join(evidence_ids(row.get("evidence", {})))}
        writer.writerow([_safe_cell(projected.get(field)) for field in REPORT_FIELDS])
    return output.getvalue()
