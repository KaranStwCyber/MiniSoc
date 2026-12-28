"""Streamlit SOC Analyst Dashboard for MiniSOC."""

from __future__ import annotations

from collections import Counter

import pandas as pd
import streamlit as st
from sqlalchemy.orm import Session, sessionmaker

from minisoc.ai.llm_client import create_llm_client
from minisoc.ai.report import export_markdown_report
from minisoc.ai.validate import generate_alert_summary
from minisoc.alerts.workflow import AlertWorkflowError, add_alert_note, transition_alert_status
from minisoc.config import Settings, get_settings
from minisoc.db.repository import Repository
from minisoc.db.session import create_db_engine, get_session_factory, init_db, session_scope
from minisoc.detection.loader import load_rules
from minisoc.models import AlertResolution, AlertStatus

st.set_page_config(page_title="MiniSOC Dashboard", page_icon="🛡️", layout="wide")


@st.cache_resource
def _get_factory() -> sessionmaker[Session]:
    cfg = get_settings()
    engine = create_db_engine(cfg.database.url)
    init_db(engine)
    return get_session_factory(engine)


def main() -> None:
    """Render the MiniSOC multi-page Streamlit analyst workspace."""
    cfg = get_settings()
    factory = _get_factory()

    st.title("MiniSOC — Autonomous Security Operations Platform")
    st.caption(
        "Deterministic detection, threat intel enrichment, alert triage & advisory local AI."
    )

    page = st.sidebar.radio(
        "Navigation",
        ["Overview", "Alerts", "Alert Detail", "Events", "Rules", "Network"],
    )

    if page == "Overview":
        _render_overview(factory)
    elif page == "Alerts":
        _render_alerts(factory)
    elif page == "Alert Detail":
        _render_alert_detail(factory, cfg)
    elif page == "Events":
        _render_events(factory)
    elif page == "Rules":
        _render_rules(factory, cfg.paths.rules_dir)
    elif page == "Network":
        _render_network(factory)


def _render_overview(factory: sessionmaker[Session]) -> None:
    with session_scope(factory) as session:
        repo = Repository(session)
        alerts = repo.list_alerts(limit=1000)
        total_events = repo.count_events()
        parse_failures = repo.count_parse_failures()
        ioc_count = repo.count_iocs()

    open_alerts = [a for a in alerts if a.status in {"new", "investigating"}]
    crit_count = sum(1 for a in open_alerts if a.severity == "critical")
    high_count = sum(1 for a in open_alerts if a.severity == "high")

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Open Alerts", len(open_alerts))
    c2.metric("Critical (Open)", crit_count)
    c3.metric("High (Open)", high_count)
    c4.metric("Total Events", total_events)
    c5.metric("Loaded IOCs", ioc_count)

    if parse_failures:
        st.info(f"Dead-letter parse failures recorded: {parse_failures}")

    if not alerts:
        st.info(
            "No alerts yet. Run `minisoc replay tests/fixtures/auth_attack.log` or seed demo data."
        )
        return

    col_left, col_right = st.columns(2)
    with col_left:
        st.subheader("Alerts Over Time")
        df_time = pd.DataFrame(
            [
                {"hour": a.last_seen.replace(minute=0, second=0, microsecond=0), "count": 1}
                for a in alerts
            ]
        )
        timeline = df_time.groupby("hour")["count"].sum()
        st.line_chart(timeline)

    with col_right:
        st.subheader("Severity Breakdown")
        sev_counts = Counter(a.severity for a in alerts)
        sev_df = pd.DataFrame(
            {
                "severity": ["critical", "high", "medium", "low"],
                "alerts": [sev_counts.get(s, 0) for s in ["critical", "high", "medium", "low"]],
            }
        ).set_index("severity")
        st.bar_chart(sev_df)

    col_ips, col_rules = st.columns(2)
    with col_ips:
        st.subheader("Top Source IPs")
        ip_counts = Counter(
            a.entity_key.split(":", 1)[1]
            for a in alerts
            if a.entity_key.startswith(("source_ip:", "ip:")) and ":" in a.entity_key
        )
        ip_rows = [{"Source IP": ip, "Alerts": cnt} for ip, cnt in ip_counts.most_common(10)]
        st.dataframe(pd.DataFrame(ip_rows), use_container_width=True, hide_index=True)

    with col_rules:
        st.subheader("Top Triggered Rules")
        rule_counts = Counter(f"{a.rule_id} — {a.title.split(' (')[0]}" for a in alerts)
        rule_rows = [{"Rule": name, "Alerts": cnt} for name, cnt in rule_counts.most_common(10)]
        st.dataframe(pd.DataFrame(rule_rows), use_container_width=True, hide_index=True)


def _render_alerts(factory: sessionmaker[Session]) -> None:
    st.subheader("Alert Queue")
    f1, f2, f3 = st.columns(3)
    status_opt = f1.selectbox("Status", ["all", "new", "investigating", "resolved"])
    sev_opt = f2.selectbox("Severity", ["all", "critical", "high", "medium", "low"])
    rule_opt = f3.text_input("Rule ID filter (e.g. R1)", "")

    with session_scope(factory) as session:
        repo = Repository(session)
        alerts = repo.list_alerts(
            status=None if status_opt == "all" else status_opt,
            severity=None if sev_opt == "all" else sev_opt,
            rule_id=rule_opt.strip() or None,
            limit=200,
        )

    if not alerts:
        st.info("No alerts match the selected filters.")
        return

    rows = [
        {
            "ID": a.id,
            "Severity": a.severity.upper(),
            "Rule": a.rule_id,
            "Title": a.title,
            "Status": a.status,
            "Resolution": a.resolution or "-",
            "Occurrences": a.occurrence_count,
            "Risk": a.risk_score,
            "MITRE": a.mitre,
            "Last Seen (UTC)": a.last_seen.isoformat(),
        }
        for a in alerts
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


def _render_alert_detail(factory: sessionmaker[Session], cfg: Settings) -> None:
    with session_scope(factory) as session:
        repo = Repository(session)
        alerts = repo.list_alerts(limit=200)

    if not alerts:
        st.info("No alerts available to inspect.")
        return

    options = {f"#{a.id} [{a.severity.upper()}] {a.title}": a.id for a in alerts}
    chosen_label = st.selectbox("Select Alert", list(options.keys()))
    alert_id = options[chosen_label]

    with session_scope(factory) as session:
        repo = Repository(session)
        alert = repo.get_alert(alert_id)
        if alert is None:
            st.error("Alert not found.")
            return
        evidence = repo.get_alert_evidence_events(alert.id, limit=50)
        history = repo.get_alert_history(alert.id)
        ai_summary = repo.get_latest_ai_summary(alert.id)
        report_md = export_markdown_report(repo, alert.id)

    st.markdown(f"### [{alert.severity.upper()}] {alert.title}")
    st.text(
        f"Rule: {alert.rule_id}  |  MITRE: {alert.mitre}  |  "
        f"Status: {alert.status}  |  Risk Score: {alert.risk_score}/100  |  "
        f"Occurrences: {alert.occurrence_count}"
    )

    if alert.ioc_context:
        st.warning(f"Threat Intel: {alert.ioc_context}")

    st.subheader("Evidence Timeline")
    if evidence:
        ev_df = pd.DataFrame(
            [
                {
                    "Event ID": e.id,
                    "Timestamp (UTC)": e.timestamp_utc.isoformat(),
                    "Action": e.event_action,
                    "Outcome": e.event_outcome,
                    "User": e.user_name or "-",
                    "Source IP": e.source_ip or "-",
                    "Dest": f"{e.dest_ip or '-'}:{e.dest_port or '-'}",
                    "Message": e.message,
                }
                for e in evidence
            ]
        )
        st.dataframe(ev_df, use_container_width=True, hide_index=True)
    else:
        st.info("No linked evidence events.")

    st.subheader("AI Investigation Assistant (Advisory Only)")
    if st.button("Generate AI Summary", key=f"ai_btn_{alert_id}"):
        with session_scope(factory) as session:
            repo = Repository(session)
            llm = create_llm_client(cfg)
            saved, val = generate_alert_summary(
                repo,
                alert_id=alert_id,
                llm_client=llm,
                ai_enabled=cfg.ai.enabled,
                max_events=cfg.ai.max_evidence_events,
                max_message_chars=cfg.ai.max_message_chars,
            )
            ai_summary = saved
            if val.used_fallback:
                st.info(f"Used deterministic template fallback ({val.reason}).")

    if ai_summary is not None:
        st.caption(f"Model: `{ai_summary.model_name}` | Prompt: `{ai_summary.prompt_version}`")
        st.markdown(ai_summary.output_text)
    else:
        st.info("Click 'Generate AI Summary' to produce an evidence-grounded summary.")

    st.download_button(
        label="Download Markdown Incident Report",
        data=report_md,
        file_name=f"minisoc_alert_{alert_id}_report.md",
        mime="text/markdown",
    )

    st.subheader("Triage Actions & Investigation Notes")
    c_status, c_note = st.columns(2)
    with c_status:
        with st.form(f"status_form_{alert_id}"):
            new_status = st.selectbox("New Status", ["new", "investigating", "resolved"])
            resolution = st.selectbox(
                "Resolution (if resolved)", ["true_positive", "false_positive", "benign"]
            )
            status_note = st.text_input("Reason / Note (optional)")
            if st.form_submit_button("Update Status"):
                with session_scope(factory) as session:
                    repo = Repository(session)
                    try:
                        res_enum = AlertResolution(resolution) if new_status == "resolved" else None
                        transition_alert_status(
                            repo,
                            alert_id=alert_id,
                            new_status=AlertStatus(new_status),
                            resolution=res_enum,
                            note=status_note or None,
                        )
                        st.success("Status updated.")
                        st.rerun()
                    except AlertWorkflowError as exc:
                        st.error(str(exc))

    with c_note:
        with st.form(f"note_form_{alert_id}"):
            note_text = st.text_area("Add Investigation Note")
            if st.form_submit_button("Save Note"):
                with session_scope(factory) as session:
                    repo = Repository(session)
                    try:
                        add_alert_note(repo, alert_id=alert_id, note_text=note_text)
                        st.success("Note recorded.")
                        st.rerun()
                    except AlertWorkflowError as exc:
                        st.error(str(exc))

    if history:
        st.subheader("Audit History (Append-Only)")
        hist_df = pd.DataFrame(
            [
                {
                    "Timestamp (UTC)": h.created_at.isoformat(),
                    "Actor": h.actor,
                    "Action": h.action,
                    "Old": h.old_value or "-",
                    "New": h.new_value or "-",
                    "Note": h.note_text or "-",
                }
                for h in history
            ]
        )
        st.dataframe(hist_df, use_container_width=True, hide_index=True)


def _render_events(factory: sessionmaker[Session]) -> None:
    st.subheader("Normalized Events Search")
    c1, c2, c3 = st.columns(3)
    src_ip = c1.text_input("Source IP")
    action = c2.text_input("Event Action (e.g. ssh_login)")
    user = c3.text_input("User Name")

    with session_scope(factory) as session:
        repo = Repository(session)
        events = repo.list_events(
            limit=200,
            source_ip=src_ip.strip() or None,
            event_action=action.strip() or None,
            user_name=user.strip() or None,
        )
        failures = repo.list_parse_failures(limit=50)

    if events:
        df = pd.DataFrame(
            [
                {
                    "ID": e.id,
                    "Timestamp (UTC)": e.timestamp_utc.isoformat(),
                    "Host": e.host,
                    "Source": e.source_type,
                    "Action": e.event_action,
                    "Outcome": e.event_outcome,
                    "User": e.user_name or "-",
                    "Source IP": e.source_ip or "-",
                    "Dest": f"{e.dest_ip or '-'}:{e.dest_port or '-'}",
                    "Message": e.message,
                }
                for e in events
            ]
        )
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info("No matching events found.")

    with st.expander(f"Dead-Letter Parse Failures ({len(failures)})"):
        if failures:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "ID": f.id,
                            "Source": f.source_type,
                            "Reason": f.reason,
                            "Raw": f.raw,
                            "Created": f.created_at.isoformat(),
                        }
                        for f in failures
                    ]
                ),
                use_container_width=True,
                hide_index=True,
            )


def _render_rules(factory: sessionmaker[Session], rules_dir: str) -> None:
    st.subheader("Detection Rules & Firing Statistics")
    rules = load_rules(rules_dir)
    with session_scope(factory) as session:
        repo = Repository(session)
        alerts = repo.list_alerts(limit=1000)
    counts = Counter(a.rule_id for a in alerts)

    df = pd.DataFrame(
        [
            {
                "Rule ID": r.id,
                "Name": r.name,
                "Type": r.type,
                "Severity": r.severity.value.upper(),
                "MITRE ATT&CK": ", ".join(r.mitre),
                "Alerts Fired": counts.get(r.id, 0),
                "False Positive Notes": r.false_positive_notes,
            }
            for r in rules
        ]
    )
    st.dataframe(df, use_container_width=True, hide_index=True)


def _render_network(factory: sessionmaker[Session]) -> None:
    st.subheader("Network Flows & Connection Telemetry")
    with session_scope(factory) as session:
        repo = Repository(session)
        flows = repo.list_network_flows(limit=200)
        net_events = repo.list_events(limit=100, event_action="network_connection")

    if flows:
        st.markdown("**Parsed PCAP Network Flows**")
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Start (UTC)": f.start_time.isoformat(),
                        "Protocol": f.protocol,
                        "Source": f"{f.src_ip}:{f.src_port}",
                        "Destination": f"{f.dst_ip}:{f.dst_port}",
                        "Packets": f.packets,
                        "Bytes": f.bytes_out,
                    }
                    for f in flows
                ]
            ),
            use_container_width=True,
            hide_index=True,
        )

    if net_events:
        st.markdown("**Live Host Connection Events**")
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Timestamp (UTC)": e.timestamp_utc.isoformat(),
                        "Process": e.process_name or "-",
                        "Dest IP": e.dest_ip or "-",
                        "Dest Port": e.dest_port or "-",
                        "Message": e.message,
                    }
                    for e in net_events
                ]
            ),
            use_container_width=True,
            hide_index=True,
        )

    if not flows and not net_events:
        st.info("No network flows or live connection events recorded yet.")


if __name__ == "__main__":
    main()
