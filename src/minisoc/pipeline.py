"""End-to-end telemetry ingestion, detection, and alerting pipeline."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, tzinfo

from pydantic import BaseModel

from minisoc.alerts.service import create_or_update_alerts
from minisoc.db.repository import Repository, orm_to_event
from minisoc.detection.engine import DetectionEngine
from minisoc.detection.loader import DetectionRule
from minisoc.intel.enrich import enrich_ip
from minisoc.models import NormalizedEvent, RawRecord
from minisoc.parsers.base import ParseError
from minisoc.parsers.dispatcher import parse_raw_record


class PipelineResult(BaseModel):
    """Summary counts from running an ingestion + detection pass."""

    records_received: int = 0
    events_inserted: int = 0
    events_deduplicated: int = 0
    parse_failures: int = 0
    detections_fired: int = 0
    alerts_affected: int = 0


def ingest_and_detect(
    repo: Repository,
    records: list[RawRecord],
    rules: list[DetectionRule],
    *,
    reference_year: int | None = None,
    source_tz: tzinfo = UTC,
    dedup_window_seconds: int = 300,
    stale_after_days: int = 30,
    lookback_seconds: int = 900,
) -> PipelineResult:
    """Parse raw records, store events idempotently, run rules, and create alerts."""
    result = PipelineResult(records_received=len(records))
    new_event_ids: set[int] = set()
    max_ts: datetime | None = None

    for rec in records:
        try:
            ev = parse_raw_record(rec, reference_year=reference_year, source_tz=source_tz)
        except ParseError as exc:
            repo.add_parse_failure(source_type=rec.source_type, raw=rec.raw_text, reason=str(exc))
            result.parse_failures += 1
            continue

        row, created = repo.insert_event_idempotent(ev)
        if created:
            result.events_inserted += 1
            new_event_ids.add(row.id)
        else:
            result.events_deduplicated += 1

        if max_ts is None or ev.timestamp_utc > max_ts:
            max_ts = ev.timestamp_utc

    if not new_event_ids:
        return result

    since_ts = (max_ts - timedelta(seconds=lookback_seconds)) if max_ts else None
    window_rows = repo.get_all_events_ascending(since=since_ts)
    events: list[NormalizedEvent] = [orm_to_event(r) for r in window_rows]

    # Ensure any older newly-inserted event outside lookback_seconds is still evaluated
    present_ids = {e.id for e in events if e.id is not None}
    if not new_event_ids.issubset(present_ids):
        events = [orm_to_event(r) for r in repo.get_all_events_ascending()]

    engine = DetectionEngine(
        rules=rules,
        ioc_lookup=lambda ip: enrich_ip(repo, ip, stale_after_days=stale_after_days),
    )
    all_detections = engine.evaluate(events)
    fresh_detections = [
        d for d in all_detections if any(eid in new_event_ids for eid in d.evidence_event_ids)
    ]
    result.detections_fired = len(fresh_detections)

    alerts = create_or_update_alerts(
        repo,
        fresh_detections,
        dedup_window_seconds=dedup_window_seconds,
        stale_after_days=stale_after_days,
    )
    result.alerts_affected = len(alerts)
    return result
