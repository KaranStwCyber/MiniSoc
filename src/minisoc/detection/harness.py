"""Rule test harness validating positive and negative detection expectations."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from minisoc.detection.engine import DetectionEngine
from minisoc.detection.loader import DetectionRule
from minisoc.models import IOCMatch, NormalizedEvent


def _base_event(
    event_id: int,
    ts: datetime,
    *,
    action: str = "ssh_login",
    outcome: str = "failure",
    user: str = "alice",
    source_ip: str | None = "203.0.113.9",
    dest_ip: str | None = None,
    dest_port: int | None = 22,
    message: str = "test event",
    file_path: str | None = None,
) -> NormalizedEvent:
    ev = NormalizedEvent(
        id=event_id,
        timestamp_utc=ts,
        host="lab-vm-01",
        source_type="auth_log",
        event_action=action,
        event_outcome=outcome,
        user_name=user,
        source_ip=source_ip,
        dest_ip=dest_ip,
        dest_port=dest_port,
        file_path=file_path,
        message=message,
        raw=f"raw-{event_id}-{message}",
    )
    ev.ensure_fingerprint()
    return ev


def run_builtin_rule_tests(rules: list[DetectionRule]) -> list[tuple[str, bool, str]]:
    """Run built-in positive and negative sanity checks for each rule."""
    results: list[tuple[str, bool, str]] = []
    now = datetime(2026, 11, 24, 10, 0, 0, tzinfo=UTC)

    def mock_ioc(ip: str) -> list[IOCMatch]:
        if ip == "198.51.100.66":
            return [
                IOCMatch(
                    type="ip",
                    value=ip,
                    source_feed="feodo_tracker",
                    confidence="high",
                    first_seen=now,
                    last_seen=now,
                )
            ]
        return []

    engine = DetectionEngine(rules, ioc_lookup=mock_ioc)

    for rule in rules:
        if rule.id == "R1":
            pos = [_base_event(i, now + timedelta(seconds=i * 5)) for i in range(1, 11)]
            neg = [_base_event(i, now + timedelta(seconds=i * 5)) for i in range(1, 10)]
        elif rule.id == "R2":
            pos = [_base_event(i, now + timedelta(seconds=i * 5)) for i in range(1, 11)] + [
                _base_event(99, now + timedelta(seconds=90), outcome="success")
            ]
            neg = [_base_event(1, now, outcome="success", source_ip="10.0.0.5")]
        elif rule.id == "R3":
            pos = [_base_event(1, now, outcome="success", user="root")]
            neg = [_base_event(1, now, outcome="success", user="alice")]
        elif rule.id == "R4":
            pos = [_base_event(1, now, action="user_created", outcome="success", user="backdoor")]
            neg = [_base_event(1, now, action="ssh_login", outcome="success", user="alice")]
        elif rule.id == "R5":
            pos = [
                _base_event(
                    1,
                    now,
                    action="sudo_command",
                    outcome="success",
                    message="target=root command=/bin/bash",
                )
            ]
            neg = [
                _base_event(
                    1,
                    now,
                    action="sudo_command",
                    outcome="success",
                    message="target=root command=/usr/bin/apt update",
                )
            ]
        elif rule.id == "R6":
            pos = [
                _base_event(
                    1,
                    now,
                    action="user_added_to_group",
                    outcome="success",
                    message="group=sudo user=backdoor",
                )
            ]
            neg = [
                _base_event(
                    1,
                    now,
                    action="user_added_to_group",
                    outcome="success",
                    message="group=docker-readonly user=alice",
                )
            ]
        elif rule.id == "R7":
            pos = [
                _base_event(
                    i,
                    now + timedelta(seconds=i),
                    action="network_flow",
                    outcome="success",
                    dest_port=1000 + i,
                )
                for i in range(1, 22)
            ]
            neg = [
                _base_event(
                    i,
                    now + timedelta(seconds=i),
                    action="network_flow",
                    outcome="success",
                    dest_port=1000 + i,
                )
                for i in range(1, 5)
            ]
        elif rule.id == "R8":
            pos = [
                _base_event(
                    1,
                    now,
                    action="network_connection",
                    outcome="success",
                    source_ip="10.0.0.2",
                    dest_ip="198.51.100.66",
                    dest_port=443,
                )
            ]
            neg = [
                _base_event(
                    1,
                    now,
                    action="network_connection",
                    outcome="success",
                    source_ip="10.0.0.2",
                    dest_ip="8.8.8.8",
                    dest_port=53,
                )
            ]
        elif rule.id == "R9":
            pos = [
                _base_event(
                    1,
                    now,
                    action="persistence_file_modified",
                    outcome="success",
                    file_path="/etc/crontab",
                    message="Watched persistence file modified: /etc/crontab",
                )
            ]
            neg = [
                _base_event(
                    1,
                    now,
                    action="persistence_file_modified",
                    outcome="success",
                    file_path="/home/alice/notes.txt",
                    message="Regular file updated: /home/alice/notes.txt",
                )
            ]
        elif rule.id == "R10":
            pos = [
                _base_event(
                    i,
                    now + timedelta(seconds=i * 5),
                    action="web_login",
                    outcome="failure",
                    dest_port=443,
                    message="POST /login -> HTTP 401",
                )
                for i in range(1, 11)
            ]
            neg = [
                _base_event(
                    1,
                    now,
                    action="web_request",
                    outcome="success",
                    dest_port=443,
                    message="GET /index.html -> HTTP 200",
                )
            ]
        else:
            results.append((rule.id, True, "no built-in vector; schema valid"))
            continue

        pos_hits = [d for d in engine.evaluate(pos) if d.rule_id == rule.id]
        neg_hits = [d for d in engine.evaluate(neg) if d.rule_id == rule.id]
        ok = len(pos_hits) >= 1 and len(neg_hits) == 0
        detail = f"pos={len(pos_hits)} neg={len(neg_hits)}"
        results.append((rule.id, ok, detail))

    return results
