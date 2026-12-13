"""Tests for Scapy PCAP flow parsing and port-scan detection (R7)."""

from __future__ import annotations

from pathlib import Path

from scapy.all import IP, TCP, wrpcap

from minisoc.detection.engine import DetectionEngine
from minisoc.detection.loader import DetectionRule
from minisoc.network.portscan import detect_port_scan_from_flows, flows_to_events


def test_pcap_port_scan_detection(tmp_path: Path, rules: list[DetectionRule]) -> None:
    pcap_path = tmp_path / "scan.pcap"
    pkts = []
    base_time = 1763980000.0
    for idx, dport in enumerate(range(20, 45)):
        pkt = IP(src="203.0.113.50", dst="10.0.0.10") / TCP(
            sport=40000 + idx, dport=dport, flags="S"
        )
        pkt.time = base_time + idx * 0.5
        pkts.append(pkt)
    wrpcap(str(pcap_path), pkts)

    flows, events = flows_to_events(pcap_path, host="lab-vm-01")
    assert len(flows) == 25

    scanners = detect_port_scan_from_flows(flows, port_threshold=20, window_seconds=60)
    assert "203.0.113.50" in scanners
    assert len(scanners["203.0.113.50"]) == 25

    r7 = [r for r in rules if r.id == "R7"]
    engine = DetectionEngine(r7)
    matches = engine.evaluate(events)
    assert len(matches) == 1
    assert matches[0].rule_id == "R7"
