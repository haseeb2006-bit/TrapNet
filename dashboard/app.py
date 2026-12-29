"""TrapNet's read-only SOC dashboard."""

import json
import os
import sqlite3
from datetime import UTC, datetime, time, timedelta
from html import escape
from pathlib import Path

import plotly.graph_objects as go
import streamlit as st

from dashboard.reports import (
    evidence_ids,
    investigation_csv,
    observed_data,
    safe_text,
    stored_utc,
)
from database.db_manager import connect_database
from database.repository import (
    SEVERITIES,
    alert_context,
    dashboard_analytics,
    data_freshness,
    get_source_profile,
    investigation_sources,
    query_alerts,
    query_events,
    query_sessions,
    source_observations,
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


def download_report(label, filename, *groups):
    rows = [row | {"record_type": kind} for kind, records in groups for row in records]
    if rows:
        st.download_button(label, investigation_csv(rows), filename, "text/csv", on_click="ignore")


def open_investigation(page, **selection):
    st.session_state.dashboard_page = page
    if page == "Session Investigation":
        for key in ("session_source_filter", "session_protocol", "session_dates"):
            st.session_state.pop(key, None)
    st.session_state.update(selection)


def session_and_source_links(record, key):
    session_id = record.get("session_id")
    source_ip = record.get("source_ip")
    if session_id:
        st.button("Investigate session", key=f"{key}_session", on_click=open_investigation,
                  args=("Session Investigation",), kwargs={"investigation_session": session_id})
    if source_ip:
        st.button("Investigate source", key=f"{key}_source", on_click=open_investigation,
                  args=("Source Investigation",), kwargs={"investigation_source": source_ip})


def alert_link(alerts, key):
    if not alerts:
        return
    by_id = {row["alert_id"]: row for row in alerts}
    selected = st.selectbox("Related alert", tuple(by_id), index=None, key=f"{key}_alert",
                            format_func=lambda item: f"{by_id[item]['attack_type']} | {item[:12]}")
    if selected:
        st.button("Investigate alert", key=f"{key}_inspect_alert", on_click=open_investigation,
                  args=("Alerts",), kwargs={"linked_alert": selected, "pending_alert": selected})


def session_investigation(connection):
    left, right, transport = st.columns(3)
    session_id = left.text_input("Session ID", key="investigation_session").strip() or None
    source_ip = right.text_input("Source IP", key="session_source_filter").strip() or None
    protocol = transport.text_input("Protocol", placeholder="ssh", key="session_protocol").strip() or None
    dates = st.date_input("Session start dates (UTC)", value=(), key="session_dates")
    start = datetime.combine(dates[0], time.min, UTC) if dates else None
    end = datetime.combine(dates[1] + timedelta(days=1), time.min, UTC) if len(dates) == 2 else None
    sessions = query_sessions(connection, session_id=session_id, source_ip=source_ip,
                              protocol=protocol, start=start, end=end)
    if not sessions:
        st.info("No sessions match these filters.")
        return
    by_id = {row["session_id"]: row for row in sessions}
    selected = st.selectbox("Session", tuple(by_id))
    session = by_id[selected]
    events = query_events(connection, session_id=selected, limit=1000)
    alerts = query_alerts(connection, session_id=selected, limit=1000)
    closed = next((row for row in events if row["event_type"] == "cowrie.session.closed"), None)
    end_display = (closed["timestamp"] if closed else
                   session["end_time"] if (session["status"] or "").lower() == "closed" else None)
    start_display = stored_utc(session["start_time"])
    end_display = stored_utc(end_display)
    duration = None
    if start_display and end_display:
        elapsed = end_display - start_display
        if elapsed >= timedelta(0):
            duration = elapsed
    st.text(f"Start UTC: {start_display or 'Unknown'}\nEnd UTC: {end_display or 'Not observed'}\n"
            f"Duration: {duration if duration is not None else 'Unknown'}\n"
            f"Status: {'Closed' if end_display else session['status'] or 'Incomplete / unknown'}")
    if not end_display and session["end_time"]:
        st.caption(f"Latest stored session timestamp · {session['end_time']} UTC")
    if session["source_ip"]:
        st.button("Investigate source", on_click=open_investigation, args=("Source Investigation",),
                  kwargs={"investigation_source": session["source_ip"]}, key="session_investigate_source")
    st.subheader("Chronological session timeline")
    st.caption("Up to 1,000 events and 1,000 alerts. Login outcomes come from the stored event type.")
    timeline = [
        row | {"kind": "Event", "summary": row["event_type"], "detail": observed_data(row)}
        for row in events
    ] + [
        row | {"kind": "Alert", "summary": row["attack_type"],
               "detail": f"{row['severity']} · {row['risk_score']} · {row['rule_id']}"}
        for row in alerts
    ]
    ordered = sorted(timeline, key=lambda row: (row["timestamp"], row["kind"],
                                               row.get("event_id") or row.get("alert_id")))
    if ordered:
        st.dataframe([{"Time (UTC)": row["timestamp"], "Kind": row["kind"],
                       "Activity": safe_text(row["summary"]), "Details": row["detail"]}
                      for row in ordered], hide_index=True)
    else:
        st.info("No activity is stored for this session.")
    alert_link(alerts, "session")
    download_report("Download session CSV", "trapnet-session-activity.csv", ("session", [session]),
                    *((row["kind"].lower(), [row]) for row in ordered))


def source_investigation(connection):
    sources = investigation_sources(connection)
    if not sources:
        st.info("No source IP addresses are stored.")
        return
    if st.session_state.get("investigation_source") not in sources:
        st.session_state.investigation_source = sources[0]
    source = st.selectbox("Source IP", sources, key="investigation_source")
    st.caption("A source IP is an observed network address. It can be shared by multiple users.")
    counts, hours, breakdown = source_observations(connection, source)
    profile = get_source_profile(connection, source)
    stats = profile["activity_stats"] if profile else {}
    metrics = st.columns(4)
    for column, (label, field) in zip(metrics, (
        ("Events", "events"), ("Sessions", "sessions"), ("Successful logins", "successes"),
        ("Failed logins", "failures"),
    )):
        column.metric(label, counts[field])
    st.text(f"First seen UTC: {counts['first_seen'] or 'Unknown'}\n"
            f"Last seen UTC: {counts['last_seen'] or 'Unknown'}")
    for label, field, color in (("Source activity · hourly UTC", "events", "#8493A3"),
                                ("Authentication attempts · hourly UTC", "logins", "#D67F86")):
        chart(label, go.Figure(go.Bar(x=[row["hour"] for row in hours],
                                     y=[row[field] for row in hours], marker_color=color)), empty=not hours)
    if breakdown:
        totals = {level: sum(row["count"] for row in breakdown if row["severity"] == level)
                  for level in SEVERITIES}
        st.subheader("Attack categories by severity")
        st.dataframe(breakdown, hide_index=True)
        with st.container(horizontal=True):
            for severity, total in totals.items():
                severity_badge(severity, total)
    if profile:
        st.subheader("Stored detection profile")
        if isinstance(stats.get("risk_score"), (int, float)):
            st.metric("Source risk score", stats["risk_score"])
        if stats.get("severity") in SEVERITY_COLORS:
            severity_badge(stats["severity"])
        st.text(f"Profile alert count: {stats.get('alert_count', 'Unknown')}")
        if isinstance(stats.get("event_types"), dict):
            st.text(payload_text(stats["event_types"]))
    else:
        st.caption("A detection profile has not been stored for this address.")
    sessions = query_sessions(connection, source_ip=source)
    events = list(reversed(query_events(connection, source_ip=source)))
    alerts = query_alerts(connection, source_ip=source)
    st.caption("Related lists and the CSV include up to 100 recent records of each type.")
    if sessions:
        st.subheader("Related sessions")
        st.dataframe(sessions, hide_index=True)
        session_id = st.selectbox("Related session", [row["session_id"] for row in sessions], index=None)
        if session_id:
            st.button("Investigate session", on_click=open_investigation, args=("Session Investigation",),
                      kwargs={"investigation_session": session_id})
    if events:
        st.subheader("Chronological source activity")
        render_table(events, EVENT_COLUMNS)
    if alerts:
        st.subheader("Related alerts")
        render_table(alerts, ALERT_COLUMNS)
        alert_link(alerts, "source")
    summary = counts | {"source_ip": source, "risk_score": stats.get("risk_score"),
                        "severity": stats.get("severity")}
    download_report("Download source CSV", "trapnet-source-investigation.csv",
                    ("source", [summary]), ("session", sessions),
                    ("event", events), ("alert", alerts))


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
        {label: (safe_text(row[key]) if key == "description" else row[key])
         if row[key] is not None else "Unknown" for key, label in columns.items()}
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
                stamp = stored_utc(value)
                shown = stamp.strftime("%d %b %H:%M") if stamp else "Unknown"
            cells.append(f'<td class="{css_class}" title="{escape(str(value), quote=True)}">{escape(shown)}</td>')
        body.append("<tr>" + "".join(cells) + "</tr>")
    st.markdown(
        f'<div class="soc-table"><table><thead><tr>{headers}</tr></thead>'
        f'<tbody>{"".join(body)}</tbody></table></div>', unsafe_allow_html=True,
    )
    for record in records:
        record["Time (UTC)"] = stored_utc(record["Time (UTC)"])
        if "Severity" in record:
            record["Severity"] = [record["Severity"]]
    with st.expander("Sort table"):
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
    linked = st.session_state.get("linked_alert")
    if linked:
        for row in query_alerts(connection, alert_id=linked):
            by_id[row["alert_id"]] = row
            if st.session_state.get("pending_alert") == linked:
                st.session_state.alert_selection = row["alert_id"]
                st.session_state.pop("pending_alert", None)
    selected = st.selectbox(
        "Select an alert", tuple(by_id), index=None, key="alert_selection",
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
    st.text(safe_text(alert["description"]))
    st.caption("Classification and scoring describe the detection engine's assessment.")
    st.text(payload_text([
        safe_text(reason).split("Observed reconnaissance-like command:", 1)[0].strip()
        + ("Observed reconnaissance-like command · text withheld"
           if "Observed reconnaissance-like command:" in reason else "")
        for reason in alert["score_reasons"] if isinstance(reason, str)
    ]))
    if alert["mitre_techniques"]:
        st.text(payload_text(alert["mitre_techniques"]))
    st.subheader("Supporting evidence")
    evidence = alert["evidence"]
    st.text(payload_text({
        "event_ids": evidence_ids(evidence),
        **{key: evidence[key] for key in ("failed_attempts", "window_minutes", "event_count")
           if isinstance(evidence.get(key), (int, float))},
    }))
    session_and_source_links(alert, "selected_alert")
    download_report("Download alert evidence CSV", "trapnet-alert-evidence.csv",
                    ("alert", [alert]), ("evidence_event", context["events"]))
    st.subheader("Observed events referenced by the alert")
    if context["events"]:
        render_table(context["events"], EVENT_COLUMNS | {"event_id": "Event ID"})
        for event in context["events"]:
            with st.expander(f"Event data · {event['event_id'][:16]}"):
                st.text(observed_data(event) or "No additional displayable details.")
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
            activity = [row | {"observed_data": observed_data(row)}
                        for row in context["activity"]]
            render_table(activity, EVENT_COLUMNS | {"observed_data": "Observed data"})
    else:
        st.info("No associated session record.")


def main():
    st.set_page_config(page_title="TrapNet", layout="wide")
    css = Path(__file__).with_name("style.css").read_text(encoding="utf-8")
    st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)
    st.sidebar.title("TrapNet")
    section = st.sidebar.radio("Navigation", ("Overview", "Security Events", "Alerts",
                                               "Session Investigation", "Source Investigation"),
                               label_visibility="collapsed", key="dashboard_page")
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
            if section == "Session Investigation":
                session_investigation(connection)
                return
            if section == "Source Investigation":
                source_investigation(connection)
                return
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
                    if alerts:
                        rows = [row | {"description": safe_text(row["description"])} for row in rows]
                    render_table(rows, ALERT_COLUMNS if alerts else EVENT_COLUMNS)
                    kind = "alert" if alerts else "event"
                    download_report("Download filtered CSV", f"trapnet-{kind}s.csv", (kind, rows))
                else:
                    st.info("No alerts match these filters." if alerts else "No events match these filters.")
                    st.button("Clear filters", on_click=clear_filters)
                if alerts and (rows or st.session_state.get("linked_alert")):
                    render_alert_detail(connection, rows)
    except sqlite3.Error:
        st.sidebar.error("SQLite unavailable")
        st.error("Cannot read the TrapNet database. Check TRAPNET_DB_PATH and initialize SQLite.")


if __name__ == "__main__":
    main()
