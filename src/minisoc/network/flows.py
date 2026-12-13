"""PCAP parsing and network flow normalization using Scapy."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel
from scapy.layers.inet import IP, TCP, UDP
from scapy.utils import rdpcap

from minisoc.models import NormalizedEvent


class FlowRecord(BaseModel):
    """Aggregated network flow derived from packets."""

    start_time: datetime
    end_time: datetime
    host: str = "local-host"
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    bytes_out: int = 0
    packets: int = 1


def parse_pcap_to_flows(pcap_path: Path | str, host: str = "local-host") -> list[FlowRecord]:
    """Parse packets from a pcap file into aggregated TCP/UDP FlowRecord objects."""
    packets = rdpcap(str(pcap_path))
    buckets: dict[tuple[str, int, str, int, str], FlowRecord] = {}

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue
        ip_layer = pkt[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        ts = datetime.fromtimestamp(float(pkt.time), tz=UTC)
        pkt_len = len(pkt)

        if pkt.haslayer(TCP):
            proto = "TCP"
            src_port = int(pkt[TCP].sport)
            dst_port = int(pkt[TCP].dport)
        elif pkt.haslayer(UDP):
            proto = "UDP"
            src_port = int(pkt[UDP].sport)
            dst_port = int(pkt[UDP].dport)
        else:
            continue

        key = (src_ip, src_port, dst_ip, dst_port, proto)
        existing = buckets.get(key)
        if existing is None:
            buckets[key] = FlowRecord(
                start_time=ts,
                end_time=ts,
                host=host,
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=proto,
                bytes_out=pkt_len,
                packets=1,
            )
        else:
            if ts < existing.start_time:
                existing.start_time = ts
            if ts > existing.end_time:
                existing.end_time = ts
            existing.bytes_out += pkt_len
            existing.packets += 1

    return sorted(buckets.values(), key=lambda f: f.start_time)


def flow_to_normalized_event(flow: FlowRecord) -> NormalizedEvent:
    """Convert a FlowRecord into a NormalizedEvent for detection rules."""
    raw = (
        f"flow {flow.protocol} {flow.src_ip}:{flow.src_port} -> "
        f"{flow.dst_ip}:{flow.dst_port} packets={flow.packets} bytes={flow.bytes_out}"
    )
    ev = NormalizedEvent(
        timestamp_utc=flow.start_time,
        host=flow.host,
        source_type="network_flow",
        event_category="network",
        event_action="network_flow",
        event_outcome="success",
        source_ip=flow.src_ip,
        source_port=flow.src_port,
        dest_ip=flow.dst_ip,
        dest_port=flow.dst_port,
        message=raw,
        raw=raw,
    )
    ev.ensure_fingerprint()
    return ev
