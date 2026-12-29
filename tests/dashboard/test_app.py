from pathlib import Path

from streamlit.testing.v1 import AppTest

from data.samples.seed_dashboard import seed_dashboard
from database.db_manager import initialize_database

APP = Path(__file__).resolve().parents[2] / "dashboard" / "app.py"


def test_dashboard_navigation_filters_and_stored_values(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAPNET_DB_PATH", str(seed_dashboard(tmp_path / "demo.sqlite3", expanded=False)))
    monkeypatch.setenv("TRAPNET_DASHBOARD_SYNTHETIC", "1")
    app = AppTest.from_file(str(APP), default_timeout=20).run()
    assert not app.exception
    assert any("DEMO DATA" in item.value for item in app.markdown)
    assert {metric.label: metric.value for metric in app.metric}["Generated alerts"] == "1"
    assert len(app.get("plotly_chart")) == 6
    app.slider[0].set_value((80, 100)).run()
    assert {metric.label: metric.value for metric in app.metric}["Generated alerts"] == "0"
    assert {metric.label: metric.value for metric in app.metric}["Security events"] == "1"
    app.slider[0].set_value((0, 100)).run()
    app.radio[0].set_value("Security Events").run()
    assert app.dataframe[0].value["Event type"].tolist() == ["cowrie.login.failed"]
    app.text_input[0].set_value("192.0.2.99").run()
    assert app.info[-1].value == "No events match these filters."
    app.text_input[0].set_value("").run()
    app.radio[0].set_value("Alerts").run()
    app.selectbox[0].set_value("High").run()
    row = app.dataframe[0].value.iloc[0]
    assert (row["Severity"][0], row["Risk score"]) == ("High", 75)
    app.selectbox[1].set_value("demo-alert").run()
    assert any("Supporting evidence" == element.value for element in app.subheader)
    assert len(app.dataframe) >= 2
    assert app.dataframe[1].value["Event ID"].tolist() == ["demo-event"]
    app.selectbox[0].set_value("Low").run()
    assert not app.dataframe
    assert not app.exception


def test_dashboard_empty_refresh_and_missing_database(tmp_path, monkeypatch):
    path = tmp_path / "missing.sqlite3"
    monkeypatch.setenv("TRAPNET_DB_PATH", str(path))
    monkeypatch.delenv("TRAPNET_DASHBOARD_SYNTHETIC", raising=False)
    app = AppTest.from_file(str(APP), default_timeout=20).run()
    assert app.error
    assert not path.exists()
    initialize_database(path)
    app.button[0].click().run()
    assert not app.exception
    assert any(item.value == "SQLite connected" for item in app.caption)
    assert app.info[0].value == "The database is connected and has no matching records."
