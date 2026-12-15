"""Integration tests for log pipeline, SQLite idempotency, dead-letter table, and tailer."""

from __future__ import annotations

from pathlib import Path

from minisoc.collectors.auth_collector import AuthLogTailer, read_auth_log_file
from minisoc.db.repository import Repository
from minisoc.detection.loader import DetectionRule
from minisoc.pipeline import ingest_and_detect


def test_replay_is_idempotent_and_records_dead_letter(
    repo: Repository, rules: list[DetectionRule]
) -> None:
    records = read_auth_log_file("tests/fixtures/auth_attack.log", host="lab-vm-01")

    res1 = ingest_and_detect(repo, records, rules, reference_year=2026)
    assert res1.events_inserted == 16
    assert res1.parse_failures == 1
    assert res1.alerts_affected >= 5
    assert repo.count_events() == 16
    assert repo.count_parse_failures() == 1

    alerts_after_first = len(repo.list_alerts())

    # Replay exact same file again: zero duplicate events, zero new alerts
    res2 = ingest_and_detect(repo, records, rules, reference_year=2026)
    assert res2.events_inserted == 0
    assert res2.events_deduplicated == 16
    assert res2.alerts_affected == 0
    assert repo.count_events() == 16
    assert len(repo.list_alerts()) == alerts_after_first


def test_live_tailer_checkpoints_and_handles_truncation(tmp_path: Path) -> None:
    log_file = tmp_path / "auth.log"
    ckpt = tmp_path / "ckpt.json"
    line1 = "Nov 24 10:00:00 vm sshd[1]: Accepted password for alice from 10.0.0.1 port 2222 ssh2\n"
    line2 = "Nov 24 10:00:05 vm sshd[2]: Failed password for bob from 10.0.0.2 port 2223 ssh2\n"

    log_file.write_text(line1, encoding="utf-8")
    tailer = AuthLogTailer(log_file, ckpt, host="vm")
    batch1 = tailer.poll()
    assert len(batch1) == 1
    assert tailer.poll() == []

    # Append new line
    with log_file.open("a", encoding="utf-8") as handle:
        handle.write(line2)
    tailer_restarted = AuthLogTailer(log_file, ckpt, host="vm")
    batch2 = tailer_restarted.poll()
    assert len(batch2) == 1
    assert "bob" in batch2[0].raw_text

    # Simulate log rotation truncation
    log_file.write_text(line1, encoding="utf-8")
    batch3 = tailer_restarted.poll()
    assert len(batch3) == 1
