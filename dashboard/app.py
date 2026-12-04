"""SOC Analyst Copilot dashboard. Run with: streamlit run dashboard/app.py"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import altair as alt
import pandas as pd
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dashboard.api_client import ApiClient, ApiError  # noqa: E402
from soc_copilot.config import load_settings  # noqa: E402

SEVERITIES = ["critical", "high", "medium", "low", "informational"]
SEVERITY_COLOURS = {
    "critical": "#c62828", "high": "#ef6c00", "medium": "#f9a825",
    "low": "#2e7d32", "informational": "#546e7a",
}
ALERT_STATUSES = ["new", "acknowledged", "investigating", "resolved", "false_positive"]
INCIDENT_STATUSES = ["open", "investigating", "contained", "closed", "false_positive"]
AI_MODES = ["local", "cloud", "auto"]

st.set_page_config(page_title="SOC Analyst Copilot", page_icon=":shield:", layout="wide")

st.markdown(
    """
    <style>
    .block-container {padding-top: 1.6rem;}
    .sev {display:inline-block; padding:2px 10px; border-radius:10px; color:#fff;
          font-weight:600; font-size:0.78rem; letter-spacing:0.03em;}
    .metric-card {border:1px solid rgba(128,128,128,0.25); border-radius:10px; padding:14px 18px;
                  background:rgba(128,128,128,0.06);}
    .metric-card .label {font-size:0.8rem; opacity:0.75; text-transform:uppercase;}
    .metric-card .value {font-size:1.9rem; font-weight:700;}
    .evidence {border-left:4px solid #2e7d32; padding:4px 10px; margin:4px 0;}
    .hypothesis {border-left:4px solid #f9a825; padding:4px 10px; margin:4px 0;}
    </style>
    """,
    unsafe_allow_html=True,
)


# Helpers

def severity_badge(severity: str | None) -> str:
    severity = (severity or "informational").lower()
    return f'<span class="sev" style="background:{SEVERITY_COLOURS.get(severity, "#546e7a")}">{severity.upper()}</span>'


def metric_card(column: Any, label: str, value: Any, colour: str | None = None) -> None:
    style = f' style="color:{colour}"' if colour else ""
    column.markdown(
        f'<div class="metric-card"><div class="label">{label}</div><div class="value"{style}>{value}</div></div>',
        unsafe_allow_html=True,
    )


def style_severity(frame: pd.DataFrame) -> Any:
    def colour(value: Any) -> str:
        if isinstance(value, str) and value.lower() in SEVERITY_COLOURS:
            return f"background-color:{SEVERITY_COLOURS[value.lower()]}; color:white; font-weight:600"
        return ""
    if "severity" in frame.columns:
        return frame.style.map(colour, subset=["severity"])
    return frame


def get_client(base_url: str) -> ApiClient:
    return ApiClient(base_url)


def api() -> ApiClient:
    return get_client(st.session_state.api_url)


@st.cache_data(ttl=10, show_spinner=False)
def cached_get(base_url: str, path: str, params: tuple = ()) -> Any:
    return get_client(base_url).get(path, **dict(params))


def fetch(path: str, **params: Any) -> Any:
    return cached_get(st.session_state.api_url, path, tuple(sorted(params.items())))


def refresh() -> None:
    cached_get.clear()


def show_error(error: Exception) -> None:
    st.error(str(error))


def render_ai_result(record: dict[str, Any], summary_key: str) -> None:
    result = record["result"]
    routing = result.get("routing", {})
    st.caption(
        f"Analysis #{record['id']} by **{record['provider']} / {record['model']}** · mode {routing.get('mode')} · "
        f"cloud-sanitized: {record['sanitized']} · {routing.get('duration_seconds')}s · {record['created_at'][:19]} UTC"
    )
    for error in routing.get("fallback_errors", []):
        st.warning(f"Fallback used: {error}")
    assessment = result.get("assessment", "needs_investigation").replace("_", " ")
    col1, col2 = st.columns([3, 1])
    col1.markdown(f"**AI assessment:** {assessment} (confidence: {result.get('confidence')})")
    col2.markdown("*AI output is an aid, not a verdict.*")
    st.info(result.get(summary_key) or "(no summary)")

    left, right = st.columns(2)
    with left:
        st.markdown("##### Observed evidence (verified against logs)")
        for item in result.get("observed_evidence", []) or [{"statement": "None", "event_refs": []}]:
            refs = ", ".join(f"E{r}" for r in item["event_refs"])
            st.markdown(f'<div class="evidence">{item["statement"]} <code>{refs}</code></div>', unsafe_allow_html=True)
    with right:
        st.markdown("##### AI hypotheses (not confirmed)")
        for item in result.get("hypotheses", []) or [{"statement": "None", "confidence": "-"}]:
            st.markdown(f'<div class="hypothesis">({item["confidence"]}) {item["statement"]}</div>', unsafe_allow_html=True)

    lists = [
        ("Why it is suspicious", "why_suspicious"), ("Attack stages", "attack_stages"),
        ("Possible benign explanations", "benign_explanations"),
        ("Investigation steps", "investigation_steps"), ("Recommended actions", "recommended_actions"),
        ("Open questions", "open_questions"), ("Playbook steps (MITRE-based)", "playbook_actions"),
    ]
    columns = st.columns(2)
    shown = 0
    for title, key in lists:
        if result.get(key):
            with columns[shown % 2]:
                st.markdown(f"##### {title}")
                st.markdown("\n".join(f"- {item}" for item in result[key]))
            shown += 1

    sources = result.get("knowledge_sources", [])
    if sources:
        st.markdown("##### Knowledge base sources")
        st.dataframe(pd.DataFrame(sources), hide_index=True, width="stretch")
    if result.get("guardrail_notes"):
        with st.expander(f"Guardrail corrections ({len(result['guardrail_notes'])})"):
            for note in result["guardrail_notes"]:
                st.write(f"- {note}")


# Sidebar

settings = load_settings()
if "api_url" not in st.session_state:
    st.session_state.api_url = settings.api_url

with st.sidebar:
    st.title(":shield: SOC Copilot")
    page_names = ["Overview", "Alerts", "Incidents", "Event search", "Knowledge base", "System health"]
    requested = st.query_params.get("page", "Overview").replace("_", " ").capitalize()
    page = st.radio("Navigation", page_names, index=page_names.index(requested) if requested in page_names else 0)

    st.divider()
    st.subheader("AI provider")
    try:
        ai_settings = fetch("/settings/ai")
        current_mode = ai_settings["mode"]
        options = AI_MODES if ai_settings["cloud_configured"] else ["local"]
        chosen = st.radio("Default mode", options, index=options.index(current_mode) if current_mode in options else 0,
                          horizontal=True, help="Cloud and Auto need SOC_CLOUD_ENABLED=true and GEMINI_API_KEY.")
        if chosen != current_mode:
            api().put("/settings/ai", {"mode": chosen})
            refresh()
            st.rerun()
        if not ai_settings["cloud_configured"]:
            st.caption("Cloud AI disabled - all AI runs locally with Ollama.")
    except ApiError as error:
        show_error(error)

    st.divider()
    st.subheader("Ingest logs")
    uploads = st.file_uploader("Log files", accept_multiple_files=True, type=["log", "txt", "json", "jsonl", "ndjson"])
    if st.button("Import, detect & correlate", disabled=not uploads, type="primary"):
        try:
            with st.spinner("Processing..."):
                for upload in uploads:
                    result = api().post("/ingest", files={"file": (upload.name, upload.getvalue())})
                    st.write(f"{upload.name}: {result['status']}, {result['inserted']} new, {result['failed']} errors")
                detection = api().post("/pipeline/detect")
                correlation = api().post("/pipeline/correlate")
            st.success(f"{detection['new_alerts']} new alerts, {correlation['incidents']} incidents")
            refresh()
        except ApiError as error:
            show_error(error)
    if st.button("Re-run detection & correlation"):
        try:
            api().post("/pipeline/detect")
            api().post("/pipeline/correlate")
            refresh()
            st.toast("Pipeline complete")
        except ApiError as error:
            show_error(error)

    with st.expander("Connection"):
        new_url = st.text_input("API URL", st.session_state.api_url)
        if new_url != st.session_state.api_url:
            st.session_state.api_url = new_url
            refresh()
            st.rerun()


# Pages

def page_overview() -> None:
    st.header("Security overview")
    stats = fetch("/stats")
    events = stats["events"]
    severities = stats["alerts_by_severity"]
    open_incidents = stats["incidents_by_status"].get("open", 0) + stats["incidents_by_status"].get("investigating", 0)

    cols = st.columns(5)
    metric_card(cols[0], "Events", f"{events['total_events']:,}")
    metric_card(cols[1], "Alerts", sum(severities.values()))
    metric_card(cols[2], "Critical alerts", severities.get("critical", 0), SEVERITY_COLOURS["critical"])
    metric_card(cols[3], "High alerts", severities.get("high", 0), SEVERITY_COLOURS["high"])
    metric_card(cols[4], "Open incidents", open_incidents)
    st.caption(f"Event time range: {events['first_seen'] or '-'} -> {events['last_seen'] or '-'} (UTC)")

    left, right = st.columns(2)
    with left:
        st.subheader("Alert severity distribution")
        frame = pd.DataFrame({"severity": SEVERITIES, "alerts": [severities.get(s, 0) for s in SEVERITIES]})
        chart = alt.Chart(frame).mark_bar(cornerRadiusEnd=4).encode(
            x=alt.X("alerts:Q", title="Alerts"),
            y=alt.Y("severity:N", sort=SEVERITIES, title=None),
            color=alt.Color("severity:N", scale=alt.Scale(domain=SEVERITIES, range=[SEVERITY_COLOURS[s] for s in SEVERITIES]), legend=None),
            tooltip=["severity", "alerts"],
        ).properties(height=220)
        st.altair_chart(chart, width="stretch")
    with right:
        st.subheader("Events by source and outcome")
        rows = [{"source": s, "count": c} for s, c in events["by_source_type"]]
        rows += [{"source": f"outcome: {o}", "count": c} for o, c in events["by_outcome"]]
        if rows:
            chart = alt.Chart(pd.DataFrame(rows)).mark_bar(cornerRadiusEnd=4, color="#1565c0").encode(
                x=alt.X("count:Q", title="Events"), y=alt.Y("source:N", sort="-x", title=None), tooltip=["source", "count"],
            ).properties(height=220)
            st.altair_chart(chart, width="stretch")

    left, right = st.columns(2)
    with left:
        st.subheader("Top source IPs")
        st.dataframe(pd.DataFrame(events["top_source_ips"], columns=["source_ip", "events"]), hide_index=True, width="stretch")
    with right:
        st.subheader("Top hosts")
        st.dataframe(pd.DataFrame(events["top_hosts"], columns=["host", "events"]), hide_index=True, width="stretch")

    st.subheader("Recent alerts")
    alerts = fetch("/alerts", limit=10)
    if alerts:
        frame = pd.DataFrame(alerts)[["severity", "alert_id", "rule_id", "title", "host", "status", "last_seen"]]
        st.dataframe(style_severity(frame), hide_index=True, width="stretch")
    else:
        st.info("No alerts yet. Upload logs in the sidebar or run the CLI pipeline.")


def page_alerts() -> None:
    st.header("Alerts")
    c1, c2, c3, c4 = st.columns([1, 1, 1, 2])
    min_severity = c1.selectbox("Minimum severity", ["(any)"] + SEVERITIES[::-1])
    status = c2.selectbox("Status", ["(any)"] + ALERT_STATUSES)
    rule = c3.text_input("Rule ID", placeholder="e.g. AUTH-001")
    query = c4.text_input("Search", placeholder="title, user or IP")
    alerts = fetch("/alerts", limit=500, min_severity=None if min_severity == "(any)" else min_severity,
                   status=None if status == "(any)" else status, rule_id=rule or None, q=query or None)
    if not alerts:
        st.info("No matching alerts.")
        return
    frame = pd.DataFrame(alerts)[["severity", "alert_id", "rule_id", "title", "host", "username", "source_ip", "event_count", "status", "last_seen"]]
    st.dataframe(style_severity(frame), hide_index=True, width="stretch", height=300)


    st.markdown("#### Investigate alert")

    search_term = st.text_input(
        "Search alerts",
        placeholder="Search by alert ID, title, hostname, user or severity...",
        key="alert_lookup_search",
    )

    matching_alerts = alerts

    if search_term.strip():
        term = search_term.strip().lower()

        searchable_fields = (
            "alert_id",
            "title",
            "host",
            "username",
            "source_ip",
            "severity",
            "rule_id",
        )

        matching_alerts = [
            alert for alert in alerts
            if any(
                term in str(alert.get(field) or "").lower()
                for field in searchable_fields
            )
        ]

    if search_term.strip():
        if not matching_alerts:
            st.info("No matching alerts found.")
        else:
            st.caption(f"{len(matching_alerts)} matching alert(s)")

            for alert in matching_alerts[:10]:
                label = (
                    f"{alert['severity'].upper()} | "
                    f"{alert['alert_id']} | "
                    f"{alert['title']}"
                )

                if st.button(
                    label,
                    key=f"select-alert-{alert['alert_id']}",
                    use_container_width=True,
                ):
                    st.session_state["selected_alert_id"] = alert["alert_id"]
                    st.rerun()

            if len(matching_alerts) > 10:
                st.caption("Showing first 10 results. Refine your search.")

    selected_alert_id = st.session_state.get("selected_alert_id")

    if selected_alert_id:
        st.divider()

        if any(a["alert_id"] == selected_alert_id for a in alerts):
            alert_detail(selected_alert_id)
        else:
            st.info("The previously selected alert is not in the current filter results.")
            st.session_state.pop("selected_alert_id", None)



def alert_detail(alert_id: str) -> None:
    detail = fetch(f"/alerts/{alert_id}")
    alert = detail["alert"]
    st.markdown(f"### {severity_badge(alert['severity'])} {alert['title']}", unsafe_allow_html=True)
    st.write(alert["description"])
    c1, c2, c3, c4 = st.columns(4)
    c1.markdown(f"**Rule**  \n{alert['rule_id']} - {alert['rule_name']}")
    c2.markdown(f"**Entities**  \nhost `{alert['host'] or '-'}` · user `{alert['username'] or '-'}` · ip `{alert['source_ip'] or '-'}`")
    c3.markdown(f"**MITRE ATT&CK**  \n{', '.join(alert['mitre_techniques']) or '-'}")
    new_status = c4.selectbox("Status", ALERT_STATUSES, index=ALERT_STATUSES.index(alert["status"]), key=f"status-{alert_id}")
    if new_status != alert["status"]:
        api().patch(f"/alerts/{alert_id}", {"status": new_status})
        refresh()
        st.rerun()

    with st.expander("Rule evidence", expanded=False):
        st.json(alert["evidence"])
    st.markdown("##### Evidence events")
    st.dataframe(pd.DataFrame(detail["events"]), hide_index=True, width="stretch")

    st.markdown("#### AI analysis")
    col1, col2 = st.columns([1, 3])
    mode = col1.selectbox("AI mode for this request", ["(default)"] + AI_MODES, key=f"mode-{alert_id}")
    if col2.button("Analyse with AI", type="primary", key=f"analyse-{alert_id}"):
        try:
            with st.spinner("The local model is analysing the alert (can take a minute on CPU)..."):
                api().post(f"/alerts/{alert_id}/analyze", params={} if mode == "(default)" else {"mode": mode})
            refresh()
            st.rerun()
        except ApiError as error:
            show_error(error)
    if detail["analyses"]:
        render_ai_result(detail["analyses"][0], "summary")
    else:
        st.caption("No AI analysis yet.")


def page_incidents() -> None:
    st.header("Incidents")
    c1, c2 = st.columns([1, 3])
    status = c1.selectbox("Status", ["(any)"] + INCIDENT_STATUSES)
    query = c2.text_input("Search", placeholder="title, host, user")
    incidents = fetch("/incidents", status=None if status == "(any)" else status, q=query or None)
    if not incidents:
        st.info("No incidents. Run detection and correlation first.")
        return
    frame = pd.DataFrame(incidents)
    frame["alerts"] = frame["alert_ids"].apply(len)
    st.dataframe(style_severity(frame[["severity", "incident_id", "title", "alerts", "status", "first_seen", "last_seen"]]),
                 hide_index=True, width="stretch")

    labels = {f"{i['incident_id']} [{i['severity'].upper()}] {i['title'][:90]}": i["incident_id"] for i in incidents}
    incident_detail(labels[st.selectbox("Open incident", list(labels))])


def incident_detail(incident_id: str) -> None:
    detail = fetch(f"/incidents/{incident_id}")
    incident = detail["incident"]
    st.markdown(f"### {severity_badge(incident['severity'])} {incident['title']}", unsafe_allow_html=True)
    st.write(incident["summary"])
    c1, c2, c3 = st.columns([2, 2, 1])
    c1.markdown("**Detected patterns**\n" + "\n".join(f"- {p}" for p in incident["patterns"] or ["none"]))
    c2.markdown("**MITRE ATT&CK**\n" + "\n".join(
        f"- [{t}](https://attack.mitre.org/techniques/{t.replace('.', '/')}/)" for t in incident["mitre_techniques"]))
    new_status = c3.selectbox("Status", INCIDENT_STATUSES, index=INCIDENT_STATUSES.index(incident["status"]), key=f"inc-{incident_id}")
    if new_status != incident["status"]:
        api().patch(f"/incidents/{incident_id}", {"status": new_status})
        refresh()
        st.rerun()

    tab_timeline, tab_alerts, tab_ai, tab_report = st.tabs(["Timeline", "Alerts", "AI investigation", "Report"])
    with tab_timeline:
        timeline = pd.DataFrame(detail["timeline"])
        if timeline.empty:
            st.info("No timeline events.")
        else:
            timeline["time"] = pd.to_datetime(timeline["timestamp"], utc=True, errors="coerce")
            timeline["severity"] = timeline["severity"].fillna("context")
            plotted = timeline.dropna(subset=["time"])
            colours = SEVERITIES + ["context"]
            chart = alt.Chart(plotted).mark_circle(size=140, opacity=0.85).encode(
                x=alt.X("time:T", title="Time (UTC)", scale=alt.Scale(type="utc")),
                y=alt.Y("host:N", title=None),
                color=alt.Color("severity:N", scale=alt.Scale(domain=colours, range=[SEVERITY_COLOURS[s] for s in SEVERITIES] + ["#90a4ae"])),
                tooltip=["timestamp", "event_row_id", "host", "username", "source_ip", "summary", "severity"],
            ).properties(height=80 + 40 * plotted["host"].nunique())
            st.altair_chart(chart, width="stretch")
            st.dataframe(style_severity(timeline[["timestamp", "kind", "severity", "event_row_id", "host", "username",
                                                  "source_ip", "summary", "alert_ids"]]), hide_index=True, width="stretch")
            st.caption("'alert_evidence' events triggered alerts; 'context' events involve the same entities.")
    with tab_alerts:
        frame = pd.DataFrame(detail["alerts"])[["severity", "alert_id", "rule_id", "title", "first_seen", "status"]]
        st.dataframe(style_severity(frame), hide_index=True, width="stretch")
    with tab_ai:
        col1, col2 = st.columns([1, 3])
        mode = col1.selectbox("AI mode", ["(default)"] + AI_MODES, key=f"imode-{incident_id}")
        if col2.button("Run AI investigation", type="primary", key=f"inv-{incident_id}"):
            try:
                with st.spinner("Investigating the incident (can take a few minutes on CPU)..."):
                    api().post(f"/incidents/{incident_id}/investigate", params={} if mode == "(default)" else {"mode": mode})
                refresh()
                st.rerun()
            except ApiError as error:
                show_error(error)
        if detail["analyses"]:
            render_ai_result(detail["analyses"][0], "executive_summary")
        else:
            st.caption("No AI investigation yet.")
    with tab_report:
        st.write("Export a full investigation report (overview, alerts, MITRE mapping, timeline, latest AI analysis).")
        col1, col2 = st.columns(2)
        try:
            col1.download_button("Download TXT", api().get_bytes(f"/incidents/{incident_id}/report", format="txt"),
                                 file_name=f"{incident_id}.txt", mime="text/plain")
            col2.download_button("Download PDF", api().get_bytes(f"/incidents/{incident_id}/report", format="pdf"),
                                 file_name=f"{incident_id}.pdf", mime="application/pdf")
        except ApiError as error:
            show_error(error)


def page_events() -> None:
    st.header("Event search")
    c1, c2, c3, c4 = st.columns(4)
    query = c1.text_input("Message contains")
    host = c2.text_input("Host")
    user = c3.text_input("User")
    ip = c4.text_input("Source IP")
    c5, c6, c7, c8 = st.columns(4)
    event_id = c5.text_input("Event ID")
    source_type = c6.selectbox("Source", ["(any)", "windows", "linux", "generic"])
    outcome = c7.selectbox("Outcome", ["(any)", "success", "failure", "unknown"])
    limit = c8.number_input("Limit", 10, 1000, 200, step=50)
    events = fetch("/events", limit=int(limit), q=query or None, host=host or None, user=user or None, ip=ip or None,
                   event_id=event_id or None, source_type=None if source_type == "(any)" else source_type,
                   outcome=None if outcome == "(any)" else outcome)
    st.caption(f"{len(events)} event(s)")
    if events:
        frame = pd.DataFrame(events)[["id", "timestamp", "source_type", "event_id", "host", "username", "source_ip",
                                      "process_name", "outcome", "message"]]
        st.dataframe(frame, hide_index=True, width="stretch", height=520)


def page_knowledge() -> None:
    st.header("Knowledge base (RAG)")
    st.write("Investigation guides indexed in ChromaDB with nomic-embed-text and retrieved during AI analysis.")
    col1, col2 = st.columns([3, 1])
    query = col1.text_input("Search the knowledge base", placeholder="e.g. encoded PowerShell download")
    if col2.button("Re-index documents"):
        try:
            with st.spinner("Embedding documents..."):
                result = api().post("/knowledge/ingest")
            st.success(f"Indexed {result['documents']} documents ({result['chunks']} chunks)")
            refresh()
        except ApiError as error:
            show_error(error)
    if query:
        try:
            for chunk in api().get("/knowledge/search", q=query, k=5):
                with st.expander(f"{chunk['score']:.3f} · {chunk['title']} ({chunk['source']})"):
                    st.write(chunk["text"])
        except ApiError as error:
            show_error(error)
    try:
        st.caption("Indexed sources: " + ", ".join(fetch("/knowledge/sources")))
    except ApiError as error:
        show_error(error)


def page_health() -> None:
    st.header("System health")
    health = fetch("/health")
    cols = st.columns(4)
    metric_card(cols[0], "Database", "OK" if health["database"]["available"] else "DOWN")
    metric_card(cols[1], "AI mode", health["ai_mode"].upper())
    metric_card(cols[2], "Cloud requests today", f"{health['cloud_requests_today']}/{health['cloud_daily_limit']}")
    metric_card(cols[3], "KB chunks", health["knowledge_base"]["chunks"] if health["knowledge_base"]["chunks"] is not None else "-")
    st.subheader("AI providers")
    for provider in health["providers"]:
        icon = ":white_check_mark:" if provider["available"] else ":x:"
        kind = "cloud" if provider["is_cloud"] else "local"
        st.markdown(f"{icon} **{provider['provider']}** ({kind}) - `{provider['model']}` - {provider['detail']}")
    embedding = health["embedding"]
    icon = ":white_check_mark:" if embedding["available"] else ":x:"
    st.markdown(f"{icon} **embeddings** - `{embedding['model']}` - {embedding['detail']}")
    st.caption(f"Database: {health['database']['path']} · API version {health['version']}")
    if st.button("Refresh"):
        refresh()
        st.rerun()


PAGES = {
    "Overview": page_overview, "Alerts": page_alerts, "Incidents": page_incidents,
    "Event search": page_events, "Knowledge base": page_knowledge, "System health": page_health,
}

try:
    PAGES[page]()
except ApiError as error:
    show_error(error)
    st.stop()
