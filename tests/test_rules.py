"""Positive, negative, and boundary tests for all 9 YAML detection rules."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from minisoc.collectors.auth_collector import read_auth_log_file
from minisoc.db.repository import Repository
from minisoc.detection.engine import DetectionEngine
from minisoc.detection.harness import run_builtin_rule_tests
from minisoc.detection.loader import DetectionRule
from minisoc.models import IOCMatch, NormalizedEvent
from minisoc.pipeline import ingest_and_detect


def _make_ev(
    idx: int,
    ts: datetime,
    *,
    action: str = "ssh_login",
    outcome: str = "failure",
    user: str = "admin",
    src_ip: str | None = "203.0.113.9",
    dst_ip: str | None = None,
    dst_port: int | None = 22,
    msg: str = "login event",
    file_path: str | None = None,
) -> NormalizedEvent:
    ev = NormalizedEvent(
        id=idx,
        timestamp_utc=ts,
        host="lab-vm-01",
        source_type="auth_log",
        event_action=action,
        event_outcome=outcome,
        user_name=user,
        source_ip=src_ip,
        dest_ip=dst_ip,
        dest_port=dst_port,
        file_path=file_path,
        message=msg,
        raw=f"raw-{idx}-{msg}",
    )
    ev.ensure_fingerprint()
    return ev


def test_builtin_harness_passes_for_all_rules(rules: list[DetectionRule]) -> None:
    assert len(rules) == 10
    results = run_builtin_rule_tests(rules)
    for rule_id, ok, detail in results:
        assert ok, f"Rule {rule_id} failed built-in harness: {detail}"


def test_r1_threshold_boundary_9_vs_10_and_119s_vs_121s(rules: list[DetectionRule]) -> None:
    r1 = [r for r in rules if r.id == "R1"]
    engine = DetectionEngine(r1)
    t0 = datetime(2026, 11, 24, 10, 0, 0, tzinfo=UTC)

    # Exactly 9 failures -> must NOT alert
    nine = [_make_ev(i, t0 + timedelta(seconds=i * 5)) for i in range(9)]
    assert engine.evaluate(nine) == []

    # 10 failures within 119s -> MUST alert
    ten_within = [_make_ev(i, t0 + timedelta(seconds=i * 13)) for i in range(9)] + [
        _make_ev(99, t0 + timedelta(seconds=119))
    ]
    assert len(engine.evaluate(ten_within)) == 1

    # 1st failure at 0s, remaining 9 spread from 10s..121s -> max 9 in any 120s window -> NO alert
    spread = (
        [_make_ev(0, t0)]
        + [_make_ev(i, t0 + timedelta(seconds=10 + (i - 1) * 13)) for i in range(1, 9)]
        + [_make_ev(99, t0 + timedelta(seconds=121))]
    )
    assert engine.evaluate(spread) == []


def test_r2_sequence_window_negative_and_positive(rules: list[DetectionRule]) -> None:
    r2 = [r for r in rules if r.id == "R2"]
    engine = DetectionEngine(r2)
    t0 = datetime(2026, 11, 24, 10, 0, 0, tzinfo=UTC)

    # Normal success without prior failures -> NO alert
    assert engine.evaluate([_make_ev(1, t0, outcome="success", user="alice")]) == []

    # 10 failures then success 650s later (> 600s window) -> NO alert
    too_late = [_make_ev(i, t0 + timedelta(seconds=i)) for i in range(10)] + [
        _make_ev(99, t0 + timedelta(seconds=650), outcome="success")
    ]
    assert engine.evaluate(too_late) == []

    # 10 failures then success 300s later -> MUST alert
    in_window = [_make_ev(i, t0 + timedelta(seconds=i)) for i in range(10)] + [
        _make_ev(99, t0 + timedelta(seconds=300), outcome="success")
    ]
    hits = engine.evaluate(in_window)
    assert len(hits) == 1
    assert hits[0].rule_id == "R2"


def test_r8_enrichment_rule_matches_active_ioc_only(rules: list[DetectionRule]) -> None:
    r8 = [r for r in rules if r.id == "R8"]
    t0 = datetime(2026, 11, 24, 10, 0, 0, tzinfo=UTC)

    def lookup(ip: str) -> list[IOCMatch]:
        if ip == "198.51.100.66":
            return [
                IOCMatch(
                    type="ip",
                    value=ip,
                    source_feed="feodo_tracker",
                    confidence="high",
                    first_seen=t0,
                    last_seen=t0,
                    is_stale=False,
                )
            ]
        return []

    engine = DetectionEngine(r8, ioc_lookup=lookup)
    bad = _make_ev(1, t0, action="network_connection", outcome="success", dst_ip="198.51.100.66")
    good = _make_ev(2, t0, action="network_connection", outcome="success", dst_ip="8.8.8.8")
    hits = engine.evaluate([bad, good])
    assert len(hits) == 1
    assert "198.51.100.66" in hits[0].title


def test_benign_auth_log_produces_zero_alerts(repo: Repository, rules: list[DetectionRule]) -> None:
    records = read_auth_log_file("tests/fixtures/auth_benign.log", host="lab-vm-01")
    res = ingest_and_detect(repo, records, rules, reference_year=2026)
    assert res.events_inserted == 5
    assert res.parse_failures == 0
    assert res.alerts_affected == 0
    assert repo.list_alerts() == []
