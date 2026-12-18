"""TrapNet's read-only SOC dashboard."""

import json
import os
import sqlite3
from datetime import UTC, datetime, time, timedelta
from html import escape

import plotly.graph_objects as go
import streamlit as st

from database.db_manager import connect_database
from database.repository import (
    SEVERITIES,
    alert_context,
    dashboard_analytics,
    data_freshness,
    query_alerts,
    query_events,
)

SEVERITY_COLORS = {"Low": "blue", "Medium": "yellow", "High": "orange", "Critical": "red"}
SEVERITY_HEX = ["#69A8E8", "#E5C65B", "#F89B58", "#F06472"]
EVENT_COLUMNS = {
    "timestamp": "Time (UTC)", "event_type": "Event type", "source_ip": "Source IP",
    "session_id": "Session", "protocol": "Protocol", "sensor_id": "Sensor",
}
ALERT_COLUMNS = {
    "timestamp": "Time (UTC)", "attack_type": "Alert", "severity": "Severity",
    "risk_score": "Risk score", "source_ip": "Source IP", "rule_id": "Rule",
    "session_id": "Session", "description": "Description",
}
SECRET_KEYS = {
    "password", "passwd", "passphrase", "secret", "token", "access_token", "refresh_token",
    "authorization", "api_key", "private_key", "credential", "credentials",
}


def display_payload(value):
    """Render JSON as plain text and mask known structured credential fields."""
    if isinstance(value, dict):
        return {
            key: "[redacted]" if key.lower().replace("-", "_") in SECRET_KEYS else display_payload(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [display_payload(item) for item in value]
    return value


def payload_text(value):
    return json.dumps(display_payload(value), ensure_ascii=True, indent=2)


def read_filters():
    with st.expander("Filters", expanded=True):
        start, stop, ip, session = st.columns(4)
        first_date = start.date_input("From date (UTC)", value=None)
        first_time = start.time_input("From time (UTC)", value=None, disabled=first_date is None)
        end_date = stop.date_input("Through date (UTC)", value=None)
        end_time = stop.time_input("Before time (UTC)", value=None, disabled=end_date is None)
        source_ip = ip.text_input("Source IP").strip() or None
        session_id = session.text_input("Session ID").strip() or None
        event, category, severity, risk = st.columns(4)
        event_type = event.text_input("Event type").strip() or None
        attack_type = category.text_input("Attack category").strip() or None
        selected = severity.selectbox("Severity", ("All severities", *SEVERITIES))
        scores = risk.slider("Risk score", 0, 100, (0, 100))
        st.caption("Date, IP and session apply to all records. Event type applies to events; "
                   "category, severity and risk apply to alerts.")
    begin = datetime.combine(first_date, first_time or time.min, UTC) if first_date else None
    end = None
    if end_date:
        end = datetime.combine(end_date, end_time or time.min, UTC)
        if end_time is None:
            end += timedelta(days=1)
    if begin and end and begin >= end:
        st.warning("The start must be earlier than the end.")
        return None
    return {
        "start": begin, "end": end, "source_ip": source_ip, "session_id": session_id,
        "event_type": event_type, "attack_type": attack_type,
        "severity": None if selected == "All severities" else selected,
        "min_score": scores[0], "max_score": scores[1],
    }


def chart(title, figure, *, empty=False):
    st.subheader(title)
    if empty:
        st.caption("No matching records.")
        return
    figure.update_layout(
        height=245, margin={"l": 8, "r": 8, "t": 12, "b": 12},
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        legend={"orientation": "h", "y": 1.15}, yaxis={"rangemode": "tozero"},
    )
    st.plotly_chart(figure, width="stretch", config={"displayModeBar": False})


def render_table(rows, columns):
    st.dataframe([
        {label: row[key] if row[key] is not None else "Unknown" for key, label in columns.items()}
        for row in rows
    ], hide_index=True, width="stretch")


def render_overview(snapshot, alerts):
    metrics = {
        "Security events": "events", "Unique source IPs": "sources", "Observed sessions": "sessions",
        "Failed logins": "failed_logins", "Generated alerts": "alerts",
    }
    for column, (label, key) in zip(st.columns(len(metrics)), metrics.items()):
        column.metric(label, f"{snapshot[key]:,}")
    if not any(snapshot[key] for key in ("events", "alerts", "sessions")):
        st.info("The database is connected and has no matching records.")
    severity_counts = {row["severity"]: row["count"] for row in snapshot["severities"]}
    for column, severity in zip(st.columns(4), SEVERITIES):
        with column.container(border=True):
            st.badge(severity, color=SEVERITY_COLORS[severity])
            st.metric(f"{severity} alerts", severity_counts.get(severity, 0), label_visibility="collapsed")
    activity = snapshot["activity"]
    logins = snapshot["logins"]
    left, right = st.columns(2)
    with left.container(border=True):
        chart("Event activity · hourly UTC", go.Figure(go.Bar(
            x=[row["hour"] for row in activity], y=[row["count"] for row in activity],
            marker_color="#4BCBC4",
        )), empty=not activity)
    with right.container(border=True):
        figure = go.Figure()
        for field, label, color in (("successful", "Successful", "#4BCBC4"), ("failed", "Failed", "#F06472")):
            figure.add_bar(x=[row["hour"] for row in logins], y=[row[field] for row in logins],
                           name=label, marker_color=color)
        chart("Login outcomes · hourly UTC", figure, empty=not logins)
    left, right = st.columns(2)
    sources = snapshot["sources_rank"]
    categories = snapshot["categories"]
    with left.container(border=True):
        chart("Most active source IPs · top 10", go.Figure(go.Bar(
            x=[row["count"] for row in reversed(sources)],
            y=[escape(row["source_ip"]) for row in reversed(sources)], orientation="h",
            marker_color="#69A8E8",
        )), empty=not sources)
    with right.container(border=True):
        chart("Attack categories", go.Figure(go.Bar(
            x=[row["count"] for row in reversed(categories)],
            y=[escape(row["attack_type"]) for row in reversed(categories)], orientation="h",
            marker_color="#4BCBC4",
        )), empty=not categories)
    left, right = st.columns(2)
    with left.container(border=True):
        chart("Alert severity distribution", go.Figure(go.Bar(
            x=list(SEVERITIES), y=[severity_counts.get(level, 0) for level in SEVERITIES],
            marker_color=SEVERITY_HEX,
        )), empty=not snapshot["alerts"])
    with right.container(border=True):
        scores = snapshot["risk_scores"]
        figure = go.Figure(go.Bar(x=[row["risk_score"] for row in scores],
                                  y=[row["count"] for row in scores], marker_color="#F89B58"))
        figure.update_xaxes(range=[-1, 101], title="Risk score")
        chart("Risk-score distribution", figure, empty=not scores)
    st.subheader("Recent security alerts")
    if alerts:
        render_table(alerts, ALERT_COLUMNS)
    else:
        st.caption("No matching alerts.")


def render_alert_detail(connection, alerts):
    st.subheader("Alert investigation")
    by_id = {alert["alert_id"]: alert for alert in alerts}
    selected = st.selectbox(
        "Select an alert", tuple(by_id), index=None,
        format_func=lambda key: f"{by_id[key]['timestamp']} | {by_id[key]['attack_type']} | {key[:12]}",
    )
    if not selected:
        return
    alert = by_id[selected]
    context = alert_context(connection, alert)
    st.badge(alert["severity"], color=SEVERITY_COLORS[alert["severity"]])
    cols = st.columns(3)
    cols[0].metric("Risk score", alert["risk_score"])
    cols[1].metric("Rule", alert["rule_id"])
    cols[2].metric("Source IP", alert["source_ip"] or "Unknown")
    st.text(f"{alert['timestamp']} | {alert['attack_type']} | {alert['alert_id']}")
    st.subheader("Detection assessment")
    st.text(alert["description"])
    st.caption("Classification and scoring describe the detection engine's assessment.")
    st.text(payload_text(alert["score_reasons"]))
    if alert["mitre_techniques"]:
        st.text(payload_text(alert["mitre_techniques"]))
    st.subheader("Supporting evidence")
    st.text(payload_text(alert["evidence"]))
    st.subheader("Observed events referenced by the alert")
    if context["events"]:
        render_table(context["events"], EVENT_COLUMNS | {"event_id": "Event ID"})
        for event in context["events"]:
            with st.expander(f"Event data · {event['event_id'][:16]}"):
                st.text(payload_text(event["event_data"]))
    else:
        st.info("No explicit event references could be resolved.")
    if context["missing_ids"]:
        st.warning(f"{len(context['missing_ids'])} referenced event(s) are missing from SQLite.")
    st.subheader("Associated session")
    if context["session"]:
        st.text(payload_text(context["session"]))
        st.caption("Latest 100 observed session events, in chronological order. "
                   "This context can extend beyond the selected filters.")
        if context["activity"]:
            activity = [row | {"observed_data": payload_text(row["event_data"])}
                        for row in context["activity"]]
            render_table(activity, EVENT_COLUMNS | {"observed_data": "Observed data"})
    else:
        st.info("No associated session record.")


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
            connection.execute("BEGIN")
            freshness = data_freshness(connection)
            st.sidebar.success("SQLite connected")
            st.sidebar.caption(f"Last refreshed · {datetime.now(UTC):%H:%M:%S} UTC")
            st.sidebar.caption("Latest stored event time (UTC)")
            st.sidebar.text(freshness["event_time"] or "No events")
            st.sidebar.caption("Latest stored alert time (UTC)")
            st.sidebar.text(freshness["alert_time"] or "No alerts")
            filters = read_filters()
            if filters is None:
                return
            common = {key: filters[key] for key in ("start", "end", "source_ip", "session_id")}
            alert_filters = {**common, **{key: filters[key] for key in
                                         ("attack_type", "severity", "min_score", "max_score")}}
            if section == "Overview":
                render_overview(dashboard_analytics(connection, **filters),
                                query_alerts(connection, **alert_filters, limit=10))
            else:
                alerts = section == "Alerts"
                rows = (query_alerts(connection, **alert_filters) if alerts else
                        query_events(connection, **common, event_type=filters["event_type"]))
                if rows:
                    st.caption(f"Showing {len(rows):,} records · Latest 100 maximum")
                    render_table(rows, ALERT_COLUMNS if alerts else EVENT_COLUMNS)
                    if alerts:
                        render_alert_detail(connection, rows)
                else:
                    st.info("No records match these filters.")
    except sqlite3.Error:
        st.sidebar.error("SQLite unavailable")
        st.error("Cannot read the TrapNet database. Check TRAPNET_DB_PATH and initialize SQLite.")


if __name__ == "__main__":
    main()
