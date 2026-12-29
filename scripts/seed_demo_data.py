"""Seed realistic demo data (IOCs, attack scenario, benign baseline, AI summaries)."""

from __future__ import annotations

from pathlib import Path

from minisoc.ai.llm_client import FakeLLMClient
from minisoc.ai.validate import generate_alert_summary
from minisoc.alerts.workflow import add_alert_note, transition_alert_status
from minisoc.collectors.auth_collector import read_auth_log_file
from minisoc.config import get_settings
from minisoc.db.repository import Repository
from minisoc.db.session import create_db_engine, get_session_factory, init_db, session_scope
from minisoc.detection.loader import load_rules
from minisoc.intel.feeds import sync_ip_feed_from_file
from minisoc.models import AlertResolution, AlertStatus, RawRecord
from minisoc.network.flows import parse_pcap_to_flows
from minisoc.pipeline import ingest_and_detect


def seed_demo() -> None:
    """Populate the configured SQLite database with a complete interview demo scenario."""
    cfg = get_settings()
    engine = create_db_engine(cfg.database.url)
    init_db(engine)
    factory = get_session_factory(engine)
    rules = load_rules(cfg.paths.rules_dir)

    fixtures = Path("tests/fixtures")
    with session_scope(factory) as session:
        repo = Repository(session)

        # 1. Load sample threat intel blocklist
        ioc_file = fixtures / "test_ioc_feed.txt"
        if ioc_file.exists():
            sync_ip_feed_from_file(repo, feed_name="feodo_tracker", file_path=ioc_file)

        # 2. Replay attack auth.log (brute force -> compromise -> persistence)
        attack_records = read_auth_log_file(fixtures / "auth_attack.log", host="lab-vm-01")
        res = ingest_and_detect(repo, attack_records, rules, reference_year=2026)

        # 3. Replay port scan pcap if present
        pcap_file = fixtures / "portscan.pcap"
        if pcap_file.exists():
            flows = parse_pcap_to_flows(pcap_file, host="lab-vm-01")
            flow_recs = []
            for f in flows:
                repo.add_network_flow(
                    start_time=f.start_time,
                    end_time=f.end_time,
                    host=f.host,
                    src_ip=f.src_ip,
                    src_port=f.src_port,
                    dst_ip=f.dst_ip,
                    dst_port=f.dst_port,
                    protocol=f.protocol,
                    bytes_out=f.bytes_out,
                    packets=f.packets,
                )
                flow_recs.append(
                    RawRecord(
                        source_type="network_flow",
                        host="lab-vm-01",
                        timestamp_ingested=f.start_time,
                        raw_text=f"flow {f.protocol} {f.src_ip}:{f.src_port} -> {f.dst_ip}:{f.dst_port}",
                        metadata={
                            "timestamp_utc": f.start_time,
                            "event_category": "network",
                            "event_action": "network_flow",
                            "event_outcome": "success",
                            "source_ip": f.src_ip,
                            "source_port": f.src_port,
                            "dest_ip": f.dst_ip,
                            "dest_port": f.dst_port,
                            "message": f"{f.protocol} {f.src_ip}:{f.src_port} -> {f.dst_ip}:{f.dst_port}",
                        },
                    )
                )
            ingest_and_detect(repo, flow_recs, rules)

        # 4. Generate fallback/demo AI summaries and triage notes on alerts
        alerts = repo.list_alerts(limit=50)
        for alert in alerts:
            generate_alert_summary(repo, alert.id, llm_client=FakeLLMClient(), ai_enabled=False)

        if alerts:
            add_alert_note(
                repo,
                alerts[0].id,
                "Confirmed malicious activity from Feodo-listed IP 203.0.113.9; escalating.",
                actor="tier1_analyst",
            )
            if len(alerts) > 1:
                transition_alert_status(
                    repo,
                    alerts[-1].id,
                    AlertStatus.RESOLVED,
                    actor="tier1_analyst",
                    resolution=AlertResolution.FALSE_POSITIVE,
                    note="Demo false positive triage example.",
                )

    print(
        f"Demo seeded: inserted={res.events_inserted} auth events, "
        f"alerts={len(alerts)} total."
    )


if __name__ == "__main__":
    seed_demo()
