"""TrapNet's read-only SOC dashboard."""

import os
import sqlite3
from datetime import UTC, datetime, time, timedelta

import streamlit as st

from database.db_manager import connect_database
from database.repository import SEVERITIES, overview, query_alerts, query_events

SEVERITY_COLORS = {"Low": "blue", "Medium": "yellow", "High": "orange", "Critical": "red"}
EVENT_COLUMNS = {
    "timestamp": "Time (UTC)", "event_type": "Event type", "source_ip": "Source IP",
    "session_id": "Session", "protocol": "Protocol", "sensor_id": "Sensor",
}
ALERT_COLUMNS = {
    "timestamp": "Time (UTC)", "attack_type": "Alert", "severity": "Severity",
    "risk_score": "Risk score", "source_ip": "Source IP", "rule_id": "Rule",
    "description": "Description",
}


def render_overview(snapshot):
    metrics = {
        "Security events": "events", "Unique source IPs": "sources", "Observed sessions": "sessions",
        "Failed logins": "failed_logins", "Generated alerts": "alerts",
    }
    for column, (label, key) in zip(st.columns(len(metrics)), metrics.items()):
        column.metric(label, f"{snapshot[key]:,}")
    st.subheader("Alert severity")
    for column, severity in zip(st.columns(len(SEVERITIES)), SEVERITIES):
        with column.container(border=True):
            st.badge(severity, color=SEVERITY_COLORS[severity])
            st.metric(f"{severity} alerts", snapshot[severity], label_visibility="collapsed")
    if not any(snapshot[key] for key in ("events", "alerts", "sessions")):
        st.info("The database is connected and has no records yet.")


def render_records(connection, *, alerts):
    section = "alerts" if alerts else "events"
    with st.expander("Filters", expanded=True):
        first, last, ip, category = st.columns(4)
        start_date = first.date_input("From date (UTC)", value=None, key=f"{section}_start")
        end_date = last.date_input("Through date (UTC)", value=None, key=f"{section}_end")
        source_ip = ip.text_input("Source IP", key=f"{section}_ip").strip() or None
        if alerts:
            selected = category.selectbox("Severity", ("All severities", *SEVERITIES))
            filters = {"severity": None if selected == "All severities" else selected}
        else:
            filters = {"event_type": category.text_input("Event type").strip() or None}
    if start_date and end_date and start_date > end_date:
        st.warning("The start date must be on or before the end date.")
        return
    start = datetime.combine(start_date, time.min, UTC) if start_date else None
    end = datetime.combine(end_date + timedelta(days=1), time.min, UTC) if end_date else None
    query = query_alerts if alerts else query_events
    rows = query(connection, start=start, end=end, source_ip=source_ip, **filters)
    if not rows:
        st.info("No records match these filters.")
        return
    columns = ALERT_COLUMNS if alerts else EVENT_COLUMNS
    st.caption(f"Showing {len(rows):,} records · Latest 100 maximum")
    st.dataframe(
        [{label: row[key] for key, label in columns.items()} for row in rows],
        hide_index=True,
        width="stretch",
    )


def main():
    st.set_page_config(page_title="TrapNet", layout="wide")
    st.sidebar.title("TrapNet")
    section = st.sidebar.radio("Navigation", ("Overview", "Security Events", "Alerts"))
    st.sidebar.button("Refresh data")
    st.title(section)
    if os.environ.get("TRAPNET_DASHBOARD_SYNTHETIC") == "1":
        st.info("Synthetic demo data")
    try:
        with connect_database(read_only=True) as connection:
            snapshot = overview(connection)
            st.sidebar.success("SQLite connected")
            has_data = any(snapshot[key] for key in ("events", "alerts", "sessions"))
            st.sidebar.caption("Data available" if has_data else "Database is empty")
            if section == "Overview":
                render_overview(snapshot)
            else:
                render_records(connection, alerts=section == "Alerts")
    except sqlite3.Error:
        st.sidebar.error("SQLite unavailable")
        st.error("Cannot read the TrapNet database. Check TRAPNET_DB_PATH and initialize SQLite.")


if __name__ == "__main__":
    main()
