"""TrapNet's read-only SOC dashboard."""

import json
import os
import sqlite3
from datetime import UTC, datetime, time, timedelta
from html import escape
from pathlib import Path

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

SEVERITY_HEX = ["#94ADBF", "#CEBA83", "#D79B71", "#D67F86"]
SEVERITY_COLORS = dict(zip(SEVERITIES, SEVERITY_HEX))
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


def clear_filters():
    for field in ("ip", "session", "event", "category"):
        st.session_state[f"filter_{field}"] = ""
    for field in ("from", "end", "start_time", "end_time"):
        st.session_state[f"filter_{field}"] = None
    st.session_state.filter_severity = "All severities"
    st.session_state.filter_scores = (0, 100)


def read_filters():
    dates, ip, session, event, more, reset = st.columns([1.2, 1.2, 1.2, 1.5, 1.1, 0.8], gap="small")
    with dates.popover("Date range", width="stretch"):
        start, stop = st.columns(2)
        first_date = start.date_input("From date (UTC)", value=None, key="filter_from")
        first_time = start.time_input("From time (UTC)", value=None, disabled=first_date is None,
                                      key="filter_start_time")
        end_date = stop.date_input("Through date (UTC)", value=None, key="filter_end")
        end_time = stop.time_input("Before time (UTC)", value=None, disabled=end_date is None,
                                   key="filter_end_time")
    source_ip = ip.text_input("Source IP", placeholder="Source IP", label_visibility="collapsed",
                              key="filter_ip").strip() or None
    session_id = session.text_input("Session ID", placeholder="Session ID", label_visibility="collapsed",
                                    key="filter_session").strip() or None
    event_type = event.text_input("Event type", placeholder="Event type", label_visibility="collapsed",
                                  key="filter_event").strip() or None
    with more.popover("Alert filters", width="stretch"):
        attack_type = st.text_input("Attack category", placeholder="Attack category",
                                    key="filter_category").strip() or None
        selected = st.selectbox("Severity", ("All severities", *SEVERITIES), key="filter_severity")
        scores = st.slider("Risk score", 0, 100, (0, 100), key="filter_scores")
    reset.button("Clear", on_click=clear_filters, width="stretch")
    begin = datetime.combine(first_date, first_time or time.min, UTC) if first_date else None
    end = None
    if end_date:
        end = datetime.combine(end_date, end_time or time.min, UTC)
        if end_time is None:
            end += timedelta(days=1)
    if begin and end and begin >= end:
        st.warning("The start must be earlier than the end.")
        return None
    active = []
    if begin or end:
        active.append(f"UTC [{begin or 'Any'}, {end or 'Any'})")
    if attack_type:
        active.append(attack_type)
    if selected != "All severities":
        active.append(selected)
    if scores != (0, 100):
        active.append(f"Risk {scores[0]}–{scores[1]}")
    if active:
        st.text("  ·  ".join(active))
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
        template="none", height=165, margin={"l": 8, "r": 16, "t": 12, "b": 8},
        font={"family": "IBM Plex Sans", "size": 10, "color": "#8994A2"},
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        legend={"orientation": "h", "y": 1.24}, bargap=0.42,
    )
    figure.update_xaxes(gridcolor="#20252C", zeroline=False, automargin=True)
    figure.update_yaxes(gridcolor="#20252C", zeroline=False, automargin=True, rangemode="tozero")
    horizontal = figure.data[0].orientation == "h"
    counts = [(trace.x if horizontal else trace.y) for trace in figure.data]
    axis = figure.update_xaxes if horizontal else figure.update_yaxes
    if max(max(values) for values in counts) < 5:
        axis(dtick=1)
    if horizontal:
        figure.update_traces(width=0.26 if len(counts[0]) < 3 else 0.6)
        figure.update_yaxes(type="category", showgrid=False)
        if "source IPs" in title:
            figure.update_yaxes(tickfont={"family": "IBM Plex Mono"})
    elif "hourly" in title:
        figure.update_xaxes(type="date", tickformat="%d %b %H:%M", nticks=5, showgrid=False,
                            tickfont={"family": "IBM Plex Mono", "size": 10})
        if len(counts[0]) < 3:
            figure.update_traces(width=12 * 60 * 1000)
    st.plotly_chart(figure, width="stretch", theme=None, config={"displayModeBar": False})


def render_table(rows, columns):
    records = [
        {label: row[key] if row[key] is not None else "Unknown" for key, label in columns.items()}
        for row in rows
    ]
    headers = "".join(f"<th>{escape(label)}</th>" for label in columns.values())
    body = []
    for record in records:
        cells = []
        for label, value in record.items():
            if label == "Severity" and value in SEVERITY_COLORS:
                cells.append(f"<td>{severity_markup(value)}</td>")
                continue
            css_class = "numeric" if label in ("Time (UTC)", "Source IP", "Session", "Rule", "Risk score") else ""
            if label == "Risk score":
                css_class += " align-right"
            shown = str(value)
            if label == "Time (UTC)":
                shown = datetime.fromisoformat(shown).strftime("%d %b %H:%M")
            cells.append(f'<td class="{css_class}" title="{escape(str(value), quote=True)}">{escape(shown)}</td>')
        body.append("<tr>" + "".join(cells) + "</tr>")
    st.markdown(
        f'<div class="soc-table"><table><thead><tr>{headers}</tr></thead>'
        f'<tbody>{"".join(body)}</tbody></table></div>', unsafe_allow_html=True,
    )
    for record in records:
        record["Time (UTC)"] = datetime.fromisoformat(record["Time (UTC)"])
        if "Severity" in record:
            record["Severity"] = [record["Severity"]]
    with st.expander("Sort or export table"):
        st.dataframe(records, hide_index=True, width="stretch", row_height=28, column_config={
            "Time (UTC)": st.column_config.DatetimeColumn("When", format="distance", width=125),
            "Severity": st.column_config.MultiselectColumn(
                options=SEVERITIES, color=["#354858", "#504939", "#5A4030", "#56343B"], width=110,
            ),
            "Risk score": st.column_config.NumberColumn(alignment="right", width=90),
            "Source IP": st.column_config.TextColumn(width=140),
            "Session": st.column_config.TextColumn(width=150),
        })


def severity_markup(level, count=""):
    color = SEVERITY_COLORS[level]
    muted = " severity-zero" if count == 0 else ""
    return f'<span class="severity{muted}" style="color:{color}"><i></i>{level} {count}</span>'


def severity_badge(level, count=""):
    st.markdown(severity_markup(level, count), unsafe_allow_html=True)


def render_overview(snapshot, alerts):
    severity_counts = {row["severity"]: row["count"] for row in snapshot["severities"]}
    with st.container(key="signals"):
        hero, events, sources, sessions, failures = st.columns([1.65, 1.25, 1, 1, 1])
        highest = next((level for level in reversed(SEVERITIES) if severity_counts.get(level)), None)
        hero.metric("Generated alerts", f"{snapshot['alerts']:,}")
        hero.caption(f"Highest severity · {highest}" if highest else "No matching alerts")
        history = [row["count"] for row in snapshot["activity"]]
        events.metric("Security events", f"{snapshot['events']:,}",
                      chart_data=history if len(history) > 1 else None, chart_type="line")
        events.caption("Normalized records")
        sources.metric("Unique source IPs", f"{snapshot['sources']:,}")
        sources.caption("Distinct addresses")
        sessions.metric("Observed sessions", f"{snapshot['sessions']:,}")
        sessions.caption("Distinct sessions")
        failures.metric("Failed logins", f"{snapshot['failed_logins']:,}")
        failures.caption("Login attempts")
    if not any(snapshot[key] for key in ("events", "alerts", "sessions")):
        st.info("The database is connected and has no matching records.")
        st.button("Clear filters", on_click=clear_filters)
        return
    with st.container(horizontal=True, gap="small"):
        for severity in reversed(SEVERITIES):
            severity_badge(severity, severity_counts.get(severity, 0))
    st.subheader("Recent security alerts")
    if alerts:
        render_table(alerts, ALERT_COLUMNS)
    else:
        st.caption("No alerts match these filters.")
        st.button("Clear filters", on_click=clear_filters)
    activity = snapshot["activity"]
    logins = snapshot["logins"]
    left, right = st.columns(2)
    with left.container(border=True):
        chart("Event activity · hourly UTC", go.Figure(go.Bar(
            x=[row["hour"] for row in activity], y=[row["count"] for row in activity],
            marker_color="#949FAC",
        )), empty=not activity)
    with right.container(border=True):
        figure = go.Figure()
        for field, label, color in (("successful", "Successful", "#8493A3"), ("failed", "Failed", "#D67F86")):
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
            marker_color="#949FAC",
        )), empty=not sources)
    with right.container(border=True):
        chart("Attack categories", go.Figure(go.Bar(
            x=[row["count"] for row in reversed(categories)],
            y=[escape(row["attack_type"]) for row in reversed(categories)], orientation="h",
            marker_color="#949FAC",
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
                                  y=[row["count"] for row in scores], marker_color="#949FAC", width=1))
        figure.update_xaxes(range=[-1, 101], title="Risk score", tickfont={"family": "IBM Plex Mono"})
        chart("Risk-score distribution", figure, empty=not scores)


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
    severity_badge(alert["severity"])
    with st.container(key="alert-identifiers"):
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
    css = Path(__file__).with_name("style.css").read_text(encoding="utf-8")
    st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)
    st.sidebar.title("TrapNet")
    section = st.sidebar.radio("Navigation", ("Overview", "Security Events", "Alerts"),
                               label_visibility="collapsed")
    st.sidebar.button("Refresh data", width="stretch")
    with st.container(horizontal=True, horizontal_alignment="distribute", vertical_alignment="center"):
        st.title(section, width="content")
        if os.environ.get("TRAPNET_DASHBOARD_SYNTHETIC") == "1":
            st.markdown('<span class="demo">DEMO DATA</span>', unsafe_allow_html=True)
    try:
        with connect_database(read_only=True) as connection:
            connection.execute("BEGIN")
            freshness = data_freshness(connection)
            st.sidebar.caption("SQLite connected")
            st.sidebar.caption(f"Refresh · {datetime.now(UTC):%H:%M:%S} UTC")
            st.sidebar.caption("Latest event · UTC")
            st.sidebar.text(freshness["event_time"][:19].replace("T", " ") if freshness["event_time"] else "No events")
            st.sidebar.caption("Latest alert · UTC")
            st.sidebar.text(freshness["alert_time"][:19].replace("T", " ") if freshness["alert_time"] else "No alerts")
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
                    st.info("No alerts match these filters." if alerts else "No events match these filters.")
                    st.button("Clear filters", on_click=clear_filters)
    except sqlite3.Error:
        st.sidebar.error("SQLite unavailable")
        st.error("Cannot read the TrapNet database. Check TRAPNET_DB_PATH and initialize SQLite.")


if __name__ == "__main__":
    main()
