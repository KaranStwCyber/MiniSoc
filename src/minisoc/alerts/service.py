"""Alert creation, deduplication, and IOC enrichment service."""

from __future__ import annotations

from datetime import UTC

from minisoc.db.models import AlertHistoryORM, AlertORM
from minisoc.db.repository import Repository
from minisoc.detection.severity import compute_severity_and_risk
from minisoc.intel.enrich import enrich_ip, format_ioc_context
from minisoc.models import DetectionMatch, IOCMatch, Severity

_SEVERITY_ORDER = {
    Severity.LOW.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.HIGH.value: 3,
    Severity.CRITICAL.value: 4,
}


def _extract_ip_from_entity(entity_key: str) -> str | None:
    if ":" not in entity_key:
        return None
    field, val = entity_key.split(":", 1)
    if field in {"source_ip", "dest_ip", "ip"} and val.strip():
        return val.strip()
    return None


def create_or_update_alerts(
    repo: Repository,
    detections: list[DetectionMatch],
    dedup_window_seconds: int = 300,
    stale_after_days: int = 30,
) -> list[AlertORM]:
    """Persist detections as deduplicated alerts with evidence links and IOC enrichment."""
    affected: list[AlertORM] = []

    for det in detections:
        ip_val = _extract_ip_from_entity(det.entity_key)
        ioc_matches: list[IOCMatch] = (
            enrich_ip(repo, ip_val, stale_after_days=stale_after_days) if ip_val else []
        )
        ioc_summary = format_ioc_context(ioc_matches)

        severity, risk_score = compute_severity_and_risk(
            base_severity=det.severity,
            rule_id=det.rule_id,
            ioc_matches=ioc_matches,
            occurrence_count=det.occurrence_count,
        )

        existing = repo.find_dedup_alert(
            rule_id=det.rule_id,
            entity_key=det.entity_key,
            window_seconds=dedup_window_seconds,
            reference_time=det.last_seen,
        )

        last_seen_naive = det.last_seen.astimezone(UTC).replace(tzinfo=None)
        first_seen_naive = det.first_seen.astimezone(UTC).replace(tzinfo=None)

        if existing is not None:
            newly_linked = repo.link_alert_events(existing.id, det.evidence_event_ids)
            if det.evidence_event_ids and newly_linked == 0:
                affected.append(existing)
                continue

            delta = newly_linked if det.evidence_event_ids else det.occurrence_count
            prev_count = existing.occurrence_count
            existing.last_seen = max(existing.last_seen, last_seen_naive)
            existing.occurrence_count = prev_count + delta
            if _SEVERITY_ORDER.get(severity.value, 0) > _SEVERITY_ORDER.get(existing.severity, 0):
                existing.severity = severity.value
            existing.risk_score = max(existing.risk_score, risk_score)
            if ioc_summary and not existing.ioc_context:
                existing.ioc_context = ioc_summary
            repo.session.add(
                AlertHistoryORM(
                    alert_id=existing.id,
                    actor="system",
                    action="dedup_updated",
                    old_value=str(prev_count),
                    new_value=str(existing.occurrence_count),
                    note_text=f"Deduplicated match for {det.entity_key}",
                )
            )
            repo.session.flush()
            affected.append(existing)
            continue

        alert = AlertORM(
            rule_id=det.rule_id,
            severity=severity.value,
            title=det.title,
            description=det.description,
            status="new",
            resolution=None,
            first_seen=first_seen_naive,
            last_seen=last_seen_naive,
            occurrence_count=det.occurrence_count,
            entity_key=det.entity_key,
            mitre=", ".join(det.mitre),
            risk_score=risk_score,
            ioc_context=ioc_summary,
        )
        repo.session.add(alert)
        repo.session.flush()
        repo.link_alert_events(alert.id, det.evidence_event_ids)
        repo.session.add(
            AlertHistoryORM(
                alert_id=alert.id,
                actor="system",
                action="created",
                new_value=alert.status,
                note_text=f"Rule {det.rule_id} triggered for {det.entity_key}",
            )
        )
        repo.session.flush()
        affected.append(alert)

    return affected
