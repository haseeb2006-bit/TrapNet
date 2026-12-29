import csv
from io import StringIO
from pathlib import Path

from streamlit.testing.v1 import AppTest

from dashboard.reports import investigation_csv, observed_data
from data.samples.seed_dashboard import seed_dashboard

APP = Path(__file__).resolve().parents[2] / "dashboard" / "app.py"


def test_alert_session_source_navigation(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAPNET_DB_PATH", str(seed_dashboard(tmp_path / "demo.sqlite3", expanded=False)))
    app = AppTest.from_file(str(APP), default_timeout=30).run()
    app.radio[0].set_value("Alerts").run()
    app.selectbox(key="alert_selection").set_value("demo-alert").run()
    app.button(key="selected_alert_session").click().run()
    assert not app.exception
    assert app.radio[0].value == "Session Investigation"
    assert dict(zip(app.dataframe[0].value["Kind"], app.dataframe[0].value["Details"])) == {
        "Event": "demo-user", "Alert": "High · 75 · DEMO-001",
    }
    app.button(key="session_investigate_source").click().run()
    assert app.radio[0].value == "Source Investigation"
    assert app.selectbox(key="investigation_source").value == "192.0.2.10"
    assert {metric.label: metric.value for metric in app.metric}["Failed logins"] == "1"
    app.selectbox(key="source_alert").set_value("demo-alert").run()
    app.button(key="source_inspect_alert").click().run()
    assert app.selectbox(key="alert_selection").value == "demo-alert"
    assert not app.exception


def test_report_excludes_payload_and_neutralizes_spreadsheet_formulas():
    report = investigation_csv([{
        "record_type": "alert", "alert_id": " \t=123", "session_id": "＝42",
        "risk_score": 75, "event_data": {"password": "raw-secret"},
        "evidence": {"event_ids": ["event-1"], "command": "raw-command"},
        "description": "raw-description",
    }])
    row = next(csv.DictReader(StringIO(report)))
    assert row["alert_id"] == "'  =123"
    assert row["session_id"] == "'＝42"
    assert row["evidence_event_ids"] == "event-1"
    assert row["risk_score"] == "75"
    assert "raw-" not in report


def test_command_display_withholds_unreviewed_arguments():
    event = {"event_type": "cowrie.command.input", "event_data": {"input": "uname -a"}}
    assert observed_data(event) == "uname -a"
    event["event_data"]["input"] = "echo token=example-secret"
    assert observed_data(event) == "Command observed · text withheld"
