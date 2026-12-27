"""FastAPI routes for MiniSOC alerts, events, rules, AI summaries, and replay."""

from __future__ import annotations

import os
from collections import Counter
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, PlainTextResponse
from sqlalchemy import delete
from sqlalchemy.orm import Session

from minisoc.ai.report import export_markdown_report
from minisoc.ai.validate import generate_alert_summary
from minisoc.alerts.workflow import AlertWorkflowError, add_alert_note, transition_alert_status
from minisoc.api.auth import get_db_session, require_api_key
from minisoc.api.schemas import (
    AISummaryOut,
    AlertDetailOut,
    AlertHistoryOut,
    AlertNoteCreate,
    AlertStatusUpdate,
    AlertSummaryOut,
    EventOut,
    NetworkFlowOut,
    OverviewStatsOut,
    ParseFailureOut,
    ReplayRequest,
    ReplayResponse,
    RuleOut,
    TimelinePointOut,
)
from minisoc.collectors.auth_collector import AuthLogTailer
from minisoc.collectors.connections_collector import ConnectionsCollector
from minisoc.collectors.file_watcher import PersistenceFileWatcher
from minisoc.db.models import (
    IOCORM,
    AISummaryORM,
    AlertEventORM,
    AlertHistoryORM,
    AlertORM,
    EventORM,
    NetworkFlowORM,
    ParseFailureORM,
)
from minisoc.db.repository import Repository
from minisoc.detection.loader import load_rules
from minisoc.intel.feeds import sync_remote_feeds
from minisoc.models import RawRecord
from minisoc.pipeline import ingest_and_detect

router = APIRouter()
_WEB_INDEX_PATH = Path(__file__).resolve().parent.parent / "web" / "index.html"


def _to_event_out(row: EventORM) -> EventOut:
    return EventOut(
        id=row.id,
        timestamp_utc=row.timestamp_utc,
        host=row.host,
        source_type=row.source_type,
        event_category=row.event_category,
        event_action=row.event_action,
        event_outcome=row.event_outcome,
        user_name=row.user_name,
        source_ip=row.source_ip,
        source_port=row.source_port,
        dest_ip=row.dest_ip,
        dest_port=row.dest_port,
        process_name=row.process_name,
        file_path=row.file_path,
        message=row.message,
    )


def _to_alert_summary(row: AlertORM) -> AlertSummaryOut:
    return AlertSummaryOut(
        id=row.id,
        rule_id=row.rule_id,
        severity=row.severity,
        title=row.title,
        status=row.status,
        resolution=row.resolution,
        first_seen=row.first_seen,
        last_seen=row.last_seen,
        occurrence_count=row.occurrence_count,
        entity_key=row.entity_key,
        mitre=row.mitre,
        risk_score=row.risk_score,
        ioc_context=row.ioc_context,
    )


@router.get("/", response_class=HTMLResponse, include_in_schema=False)
def serve_web_console() -> HTMLResponse:
    """Serve the MiniSOC Dark SOC Web Console."""
    html = _WEB_INDEX_PATH.read_text(encoding="utf-8")
    return HTMLResponse(content=html)


@router.get("/health")
def health_check() -> dict[str, str]:
    """Unauthenticated liveness endpoint."""
    return {"status": "ok", "service": "minisoc"}


@router.get("/api/auth/verify", dependencies=[Depends(require_api_key)])
def verify_auth() -> dict[str, str]:
    """Verify the supplied X-API-Key is valid."""
    return {"status": "authenticated"}


@router.get(
    "/api/overview",
    response_model=OverviewStatsOut,
    dependencies=[Depends(require_api_key)],
)
def get_overview(
    request: Request,
    session: Session = Depends(get_db_session),
) -> OverviewStatsOut:
    """Return high-level SOC queue and telemetry metrics."""
    repo = Repository(session)
    cfg = request.app.state.settings
    alerts = repo.list_alerts(limit=1000)
    open_alerts = [a for a in alerts if a.status in {"new", "investigating"}]
    sev_counts = Counter(a.severity for a in alerts)
    ip_counts = Counter(
        a.entity_key.split(":", 1)[1]
        for a in alerts
        if a.entity_key.startswith(("source_ip:", "ip:")) and ":" in a.entity_key
    )
    rule_counts = Counter(a.rule_id for a in alerts)
    hour_counts = Counter(
        a.last_seen.replace(minute=0, second=0, microsecond=0).strftime("%Y-%m-%d %H:00")
        for a in alerts
    )
    timeline = [
        TimelinePointOut(bucket=k, count=hour_counts[k]) for k in sorted(hour_counts.keys())
    ]

    recent_events = repo.list_events(limit=500)
    has_demo_data = any(e.host == "lab-vm-01" for e in recent_events[:50])
    event_breakdown = dict(Counter(e.event_action for e in recent_events))
    proc_counts = Counter(e.process_name for e in recent_events if e.process_name)
    top_processes = [{"process": proc, "events": cnt} for proc, cnt in proc_counts.most_common(8)]

    ioc_rows = list(session.query(IOCORM.source_feed).all())
    ioc_feeds = dict(Counter(row[0] for row in ioc_rows))

    return OverviewStatsOut(
        open_alerts=len(open_alerts),
        critical_alerts=sum(1 for a in open_alerts if a.severity == "critical"),
        high_alerts=sum(1 for a in open_alerts if a.severity == "high"),
        total_events=repo.count_events(),
        parse_failures=repo.count_parse_failures(),
        ioc_count=repo.count_iocs(),
        severity_breakdown=dict(sev_counts),
        top_source_ips=[{"ip": ip, "alerts": cnt} for ip, cnt in ip_counts.most_common(10)],
        top_rules=[{"rule_id": rid, "alerts": cnt} for rid, cnt in rule_counts.most_common(10)],
        timeline=timeline,
        auth_log_exists=Path(cfg.paths.auth_log_path).exists(),
        auth_log_path=cfg.paths.auth_log_path,
        platform_os="windows" if os.name == "nt" else "linux",
        has_demo_data=has_demo_data,
        event_breakdown=event_breakdown,
        top_processes=top_processes,
        ioc_feeds=ioc_feeds,
        recent_events=[_to_event_out(e) for e in recent_events[:8]],
    )


@router.get(
    "/api/alerts",
    response_model=list[AlertSummaryOut],
    dependencies=[Depends(require_api_key)],
)
def list_alerts(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    session: Session = Depends(get_db_session),
) -> list[AlertSummaryOut]:
    """List alerts with optional status, severity, and rule filters."""
    repo = Repository(session)
    rows = repo.list_alerts(status=status_filter, severity=severity, rule_id=rule_id, limit=limit)
    return [_to_alert_summary(row) for row in rows]


@router.get(
    "/api/alerts/{alert_id}",
    response_model=AlertDetailOut,
    dependencies=[Depends(require_api_key)],
)
def get_alert_detail(
    alert_id: int,
    request: Request,
    session: Session = Depends(get_db_session),
) -> AlertDetailOut:
    """Return full alert detail, linked evidence events, audit history, and AI summary."""
    repo = Repository(session)
    alert = repo.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    rules = load_rules(request.app.state.settings.paths.rules_dir)
    rule_obj = next((r for r in rules if r.id == alert.rule_id), None)

    ev_rows = repo.get_alert_evidence_events(alert.id, limit=50)
    hist_rows = repo.get_alert_history(alert.id)
    ai_row = repo.get_latest_ai_summary(alert.id)

    return AlertDetailOut(
        **_to_alert_summary(alert).model_dump(),
        description=alert.description,
        recommended_response=rule_obj.recommended_response if rule_obj else [],
        evidence_events=[_to_event_out(e) for e in ev_rows],
        history=[
            AlertHistoryOut(
                id=h.id,
                actor=h.actor,
                action=h.action,
                old_value=h.old_value,
                new_value=h.new_value,
                note_text=h.note_text,
                created_at=h.created_at,
            )
            for h in hist_rows
        ],
        ai_summary=(
            AISummaryOut(
                id=ai_row.id,
                alert_id=ai_row.alert_id,
                model_name=ai_row.model_name,
                prompt_version=ai_row.prompt_version,
                output_text=ai_row.output_text,
                created_at=ai_row.created_at,
                used_fallback=ai_row.model_name == "template-fallback",
            )
            if ai_row
            else None
        ),
    )


@router.patch(
    "/api/alerts/{alert_id}/status",
    response_model=AlertSummaryOut,
    dependencies=[Depends(require_api_key)],
)
def update_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    session: Session = Depends(get_db_session),
) -> AlertSummaryOut:
    """Transition alert status and record an immutable audit trail entry."""
    repo = Repository(session)
    try:
        alert = transition_alert_status(
            repo,
            alert_id=alert_id,
            new_status=payload.status,
            actor=payload.actor,
            resolution=payload.resolution,
            note=payload.note,
        )
    except AlertWorkflowError as exc:
        code = status.HTTP_404_NOT_FOUND if "not found" in str(exc) else status.HTTP_400_BAD_REQUEST
        raise HTTPException(status_code=code, detail=str(exc)) from exc
    return _to_alert_summary(alert)


@router.post(
    "/api/alerts/{alert_id}/notes",
    response_model=AlertHistoryOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_api_key)],
)
def post_alert_note(
    alert_id: int,
    payload: AlertNoteCreate,
    session: Session = Depends(get_db_session),
) -> AlertHistoryOut:
    """Append an analyst note to an alert's history."""
    repo = Repository(session)
    try:
        entry = add_alert_note(
            repo, alert_id=alert_id, note_text=payload.note_text, actor=payload.actor
        )
    except AlertWorkflowError as exc:
        code = status.HTTP_404_NOT_FOUND if "not found" in str(exc) else status.HTTP_400_BAD_REQUEST
        raise HTTPException(status_code=code, detail=str(exc)) from exc
    return AlertHistoryOut(
        id=entry.id,
        actor=entry.actor,
        action=entry.action,
        old_value=entry.old_value,
        new_value=entry.new_value,
        note_text=entry.note_text,
        created_at=entry.created_at,
    )


@router.post(
    "/api/alerts/{alert_id}/ai-summary",
    response_model=AISummaryOut,
    dependencies=[Depends(require_api_key)],
)
def create_ai_summary(
    alert_id: int,
    request: Request,
    session: Session = Depends(get_db_session),
) -> AISummaryOut:
    """Generate and validate an AI (or fallback) summary for an alert."""
    repo = Repository(session)
    settings = request.app.state.settings
    llm_client = getattr(request.app.state, "llm_client", None)
    alert = repo.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    rules = load_rules(settings.paths.rules_dir)
    rule_obj = next((r for r in rules if r.id == alert.rule_id), None)
    try:
        saved, val = generate_alert_summary(
            repo,
            alert_id=alert_id,
            llm_client=llm_client,
            ai_enabled=settings.ai.enabled,
            max_events=settings.ai.max_evidence_events,
            max_message_chars=settings.ai.max_message_chars,
            recommended_response=rule_obj.recommended_response if rule_obj else None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    return AISummaryOut(
        id=saved.id,
        alert_id=saved.alert_id,
        model_name=saved.model_name,
        prompt_version=saved.prompt_version,
        output_text=saved.output_text,
        created_at=saved.created_at,
        used_fallback=val.used_fallback,
    )


@router.get(
    "/api/alerts/{alert_id}/report",
    response_class=PlainTextResponse,
    dependencies=[Depends(require_api_key)],
)
def get_alert_markdown_report(
    alert_id: int,
    session: Session = Depends(get_db_session),
) -> str:
    """Export an alert investigation as a Markdown report."""
    repo = Repository(session)
    try:
        return export_markdown_report(repo, alert_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get(
    "/api/events",
    response_model=list[EventOut],
    dependencies=[Depends(require_api_key)],
)
def list_events(
    source_ip: str | None = Query(default=None),
    event_action: str | None = Query(default=None),
    user_name: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    session: Session = Depends(get_db_session),
) -> list[EventOut]:
    """Search normalized telemetry events."""
    repo = Repository(session)
    rows = repo.list_events(
        limit=limit, source_ip=source_ip, event_action=event_action, user_name=user_name
    )
    return [_to_event_out(r) for r in rows]


@router.get(
    "/api/rules",
    response_model=list[RuleOut],
    dependencies=[Depends(require_api_key)],
)
def list_rules(
    request: Request,
    session: Session = Depends(get_db_session),
) -> list[RuleOut]:
    """List loaded detection rules with trigger counts."""
    repo = Repository(session)
    alerts = repo.list_alerts(limit=1000)
    counts = Counter(a.rule_id for a in alerts)
    rules = load_rules(request.app.state.settings.paths.rules_dir)
    return [
        RuleOut(
            id=r.id,
            name=r.name,
            type=r.type,
            severity=r.severity.value,
            mitre=r.mitre,
            description=r.description,
            false_positive_notes=r.false_positive_notes,
            alert_count=counts.get(r.id, 0),
        )
        for r in rules
    ]


@router.post(
    "/api/replay",
    response_model=ReplayResponse,
    dependencies=[Depends(require_api_key)],
)
def replay_log_lines(
    payload: ReplayRequest,
    request: Request,
    session: Session = Depends(get_db_session),
) -> ReplayResponse:
    """Ingest raw auth.log lines through the pipeline and run detections."""
    repo = Repository(session)
    settings = request.app.state.settings
    rules = load_rules(settings.paths.rules_dir)
    records = [
        RawRecord(source_type=payload.source_type, host=payload.host, raw_text=line)
        for line in payload.lines
        if line.strip()
    ]
    res = ingest_and_detect(
        repo,
        records,
        rules,
        reference_year=payload.reference_year,
        dedup_window_seconds=settings.detection.dedup_window_seconds,
        stale_after_days=settings.intel.stale_after_days,
    )
    return ReplayResponse(**res.model_dump())


@router.get(
    "/api/flows",
    response_model=list[NetworkFlowOut],
    dependencies=[Depends(require_api_key)],
)
def list_flows(
    limit: int = Query(default=200, ge=1, le=500),
    session: Session = Depends(get_db_session),
) -> list[NetworkFlowOut]:
    """List parsed PCAP network flows."""
    repo = Repository(session)
    rows = repo.list_network_flows(limit=limit)
    return [
        NetworkFlowOut(
            id=r.id,
            start_time=r.start_time,
            end_time=r.end_time,
            host=r.host,
            src_ip=r.src_ip,
            src_port=r.src_port,
            dst_ip=r.dst_ip,
            dst_port=r.dst_port,
            protocol=r.protocol,
            bytes_out=r.bytes_out,
            packets=r.packets,
        )
        for r in rows
    ]


@router.get(
    "/api/parse-failures",
    response_model=list[ParseFailureOut],
    dependencies=[Depends(require_api_key)],
)
def list_parse_failures(
    limit: int = Query(default=100, ge=1, le=500),
    session: Session = Depends(get_db_session),
) -> list[ParseFailureOut]:
    """List dead-letter parse failures."""
    repo = Repository(session)
    rows = repo.list_parse_failures(limit=limit)
    return [
        ParseFailureOut(
            id=r.id,
            source_type=r.source_type,
            raw=r.raw,
            reason=r.reason,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.post(
    "/api/collect/live",
    response_model=ReplayResponse,
    dependencies=[Depends(require_api_key)],
)
def collect_live_once(
    request: Request,
    session: Session = Depends(get_db_session),
) -> ReplayResponse:
    """Run one live collection cycle (local connections, auth.log if present, file watcher)."""
    cfg = request.app.state.settings
    repo = Repository(session)
    rules = load_rules(cfg.paths.rules_dir)

    tailer = AuthLogTailer(
        log_path=cfg.paths.auth_log_path,
        checkpoint_path=cfg.paths.checkpoint_file,
        host=cfg.app.host_name,
    )
    conns = ConnectionsCollector(host=cfg.app.host_name)
    watcher = PersistenceFileWatcher(
        paths=cfg.resolved_watched_files(),
        host=cfg.app.host_name,
    )
    records = tailer.poll() + conns.poll() + watcher.poll()

    res = ingest_and_detect(
        repo,
        records,
        rules,
        dedup_window_seconds=cfg.detection.dedup_window_seconds,
        stale_after_days=cfg.intel.stale_after_days,
    )
    return ReplayResponse(**res.model_dump())


@router.post(
    "/api/intel/sync",
    dependencies=[Depends(require_api_key)],
)
def sync_intel_feeds(
    request: Request,
    session: Session = Depends(get_db_session),
) -> dict[str, int]:
    """Sync configured threat intelligence feeds into the local IOC table."""
    cfg = request.app.state.settings
    repo = Repository(session)
    return sync_remote_feeds(
        repo,
        feeds=cfg.intel.feeds,
        timeout_seconds=cfg.intel.timeout_seconds,
    )


@router.post(
    "/api/db/clear",
    dependencies=[Depends(require_api_key)],
)
def clear_telemetry_data(session: Session = Depends(get_db_session)) -> dict[str, str]:
    """Clear events, alerts, flows, and dead-letter records while retaining API keys."""
    session.execute(delete(AISummaryORM))
    session.execute(delete(AlertHistoryORM))
    session.execute(delete(AlertEventORM))
    session.execute(delete(AlertORM))
    session.execute(delete(EventORM))
    session.execute(delete(NetworkFlowORM))
    session.execute(delete(ParseFailureORM))
    session.flush()
    return {"status": "cleared"}
