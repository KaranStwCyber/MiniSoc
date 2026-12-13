"""Network port-scan helper and pcap ingestion workflow."""

from __future__ import annotations

from collections import defaultdict, deque
from pathlib import Path

from minisoc.models import NormalizedEvent
from minisoc.network.flows import FlowRecord, flow_to_normalized_event, parse_pcap_to_flows


def detect_port_scan_from_flows(
    flows: list[FlowRecord],
    port_threshold: int = 20,
    window_seconds: int = 60,
) -> dict[str, set[int]]:
    """Return mapping of scanner source_ip -> scanned destination ports exceeding threshold."""
    by_src: dict[str, list[FlowRecord]] = defaultdict(list)
    for flow in sorted(flows, key=lambda f: f.start_time):
        by_src[flow.src_ip].append(flow)

    scanners: dict[str, set[int]] = {}
    for src_ip, src_flows in by_src.items():
        window: deque[FlowRecord] = deque()
        for flow in src_flows:
            window.append(flow)
            while (
                window and (flow.start_time - window[0].start_time).total_seconds() > window_seconds
            ):
                window.popleft()
            distinct_ports = {item.dst_port for item in window}
            if len(distinct_ports) >= port_threshold:
                scanners.setdefault(src_ip, set()).update(distinct_ports)
    return scanners


def flows_to_events(
    pcap_path: Path | str, host: str = "local-host"
) -> tuple[list[FlowRecord], list[NormalizedEvent]]:
    """Parse a pcap into FlowRecords and NormalizedEvents."""
    flows = parse_pcap_to_flows(pcap_path, host=host)
    events = [flow_to_normalized_event(f) for f in flows]
    return flows, events
