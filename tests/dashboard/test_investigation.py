import csv
from datetime import date
from io import StringIO
from pathlib import Path

from streamlit.testing.v1 import AppTest

from dashboard.reports import investigation_csv, observed_data, safe_text, stored_utc
from data.samples.seed_dashboard import seed_dashboard
from database.db_manager import write_transaction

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


def test_redacts_auth_schemes_and_handles_legacy_timestamps():
    assert safe_text("Authorization: Bearer sole-test-token") == "Authorization: [redacted]"
    assert safe_text("authorization=Basic synthetic-encoded-value") == "authorization=[redacted]"
    assert stored_utc("bad timestamp") is None
    assert stored_utc("2026-12-20T12:00:00") is None
    assert stored_utc("2026-12-20T12:00:00+02:00").hour == 10


def test_legacy_timestamp_and_hostile_text_render_as_inert_values(tmp_path, monkeypatch):
    database = seed_dashboard(tmp_path / "legacy.sqlite3", expanded=False)
    monkeypatch.setenv("TRAPNET_DB_PATH", str(database))
    with write_transaction(database) as connection:
        connection.execute(
            "UPDATE events SET timestamp = ?, event_type = ?",
            ("invalid legacy time", "<b>synthetic marker</b>"),
        )
    app = AppTest.from_file(str(APP), default_timeout=30).run()
    app.radio[0].set_value("Security Events").run()
    assert not app.exception
    table = next(item.value for item in app.markdown if 'class="soc-table"' in item.value)
    assert "&lt;b&gt;synthetic marker&lt;/b&gt;" in table
    assert "<b>synthetic marker</b>" not in table
    assert "Unknown" in table


def test_dashboard_date_event_and_category_filter_scope(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAPNET_DB_PATH", str(seed_dashboard(tmp_path / "demo.sqlite3", expanded=False)))
    app = AppTest.from_file(str(APP), default_timeout=30).run()
    app.text_input(key="filter_event").set_value("cowrie.login.success").run()
    counts = {metric.label: metric.value for metric in app.metric}
    assert (counts["Security events"], counts["Generated alerts"]) == ("0", "1")
    app.text_input(key="filter_category").set_value("missing category").run()
    counts = {metric.label: metric.value for metric in app.metric}
    assert counts["Generated alerts"] == "0"
    next(button for button in app.button if button.label == "Clear").click().run()
    app.date_input(key="filter_end").set_value(date(2026, 12, 14)).run()
    counts = {metric.label: metric.value for metric in app.metric}
    assert (counts["Security events"], counts["Generated alerts"]) == ("0", "0")
