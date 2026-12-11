"""Tests for threat intelligence feed sync, enrichment, and offline fallback."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from minisoc.db.repository import Repository
from minisoc.intel.enrich import enrich_ip, format_ioc_context
from minisoc.intel.feeds import sync_ip_feed_from_file, sync_remote_feeds


def test_sync_from_file_and_enrichment(repo: Repository) -> None:
    count = sync_ip_feed_from_file(
        repo, feed_name="feodo_tracker", file_path="tests/fixtures/test_ioc_feed.txt"
    )
    assert count == 3

    hits = enrich_ip(repo, "203.0.113.9", stale_after_days=30)
    assert len(hits) == 1
    assert hits[0].source_feed == "feodo_tracker"
    assert hits[0].is_stale is False
    assert "feodo_tracker" in format_ioc_context(hits)

    # Stale IOC detection
    future = datetime.now(UTC) + timedelta(days=45)
    stale_hits = enrich_ip(repo, "203.0.113.9", stale_after_days=30, now_utc=future)
    assert stale_hits[0].is_stale is True


def test_offline_feed_failure_is_graceful(repo: Repository) -> None:
    sync_ip_feed_from_file(
        repo, feed_name="feodo_tracker", file_path="tests/fixtures/test_ioc_feed.txt"
    )
    # Unreachable local port fails gracefully while preserving cached IOCs
    summary = sync_remote_feeds(
        repo, feeds={"unreachable": "http://127.0.0.1:9/nonexistent.txt"}, timeout_seconds=1
    )
    assert summary["unreachable"] == 0
    assert repo.count_iocs() == 3
