"""Pydantic request and response schemas for the MiniSOC REST API."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from minisoc.models import AlertResolution, AlertStatus


class EventOut(BaseModel):
    """Normalized event API representation."""

    id: int
    timestamp_utc: datetime
    host: str
    source_type: str
    event_category: str
    event_action: str
    event_outcome: str
    user_name: str | None = None
    source_ip: str | None = None
    source_port: int | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    process_name: str | None = None
    file_path: str | None = None
    message: str


class AlertHistoryOut(BaseModel):
    """Alert audit history entry."""

    id: int
    actor: str
    action: str
    old_value: str | None = None
    new_value: str | None = None
    note_text: str | None = None
    created_at: datetime


class AISummaryOut(BaseModel):
    """Persisted AI investigation summary."""

    id: int
    alert_id: int
    model_name: str
    prompt_version: str
    output_text: str
    created_at: datetime
    used_fallback: bool = False


class AlertSummaryOut(BaseModel):
    """Compact alert item for list endpoints."""

    id: int
    rule_id: str
    severity: str
    title: str
    status: str
    resolution: str | None = None
    first_seen: datetime
    last_seen: datetime
    occurrence_count: int
    entity_key: str
    mitre: str
    risk_score: int
    ioc_context: str = ""


class AlertDetailOut(AlertSummaryOut):
    """Full alert detail including evidence, audit trail, and AI summary."""

    description: str
    recommended_response: list[str] = Field(default_factory=list)
    evidence_events: list[EventOut] = Field(default_factory=list)
    history: list[AlertHistoryOut] = Field(default_factory=list)
    ai_summary: AISummaryOut | None = None


class AlertStatusUpdate(BaseModel):
    """Payload to update an alert's triage status."""

    status: AlertStatus
    resolution: AlertResolution | None = None
    actor: str = Field(default="analyst", min_length=1, max_length=64)
    note: str | None = Field(default=None, max_length=2000)


class AlertNoteCreate(BaseModel):
    """Payload to append an investigation note to an alert."""

    note_text: str = Field(min_length=1, max_length=2000)
    actor: str = Field(default="analyst", min_length=1, max_length=64)


class RuleOut(BaseModel):
    """Detection rule summary with trigger count."""

    id: str
    name: str
    type: str
    severity: str
    mitre: list[str]
    description: str
    false_positive_notes: str
    alert_count: int = 0


class ReplayRequest(BaseModel):
    """Raw log lines submitted for ingestion via API."""

    lines: list[str] = Field(min_length=1, max_length=2000)
    host: str = Field(default="api-replay", min_length=1, max_length=128)
    source_type: Literal["auth_log", "web_log"] = "auth_log"
    reference_year: int | None = None


class ReplayResponse(BaseModel):
    """Ingestion summary response."""

    records_received: int
    events_inserted: int
    events_deduplicated: int
    parse_failures: int
    detections_fired: int
    alerts_affected: int


class NetworkFlowOut(BaseModel):
    """Network flow record API representation."""

    id: int
    start_time: datetime
    end_time: datetime
    host: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    bytes_out: int
    packets: int


class ParseFailureOut(BaseModel):
    """Dead-letter parse failure record."""

    id: int
    source_type: str
    raw: str
    reason: str
    created_at: datetime


class TimelinePointOut(BaseModel):
    """Hourly alert count bucket for dashboard charts."""

    bucket: str
    count: int


class OverviewStatsOut(BaseModel):
    """Dashboard overview metrics."""

    open_alerts: int
    critical_alerts: int
    high_alerts: int
    total_events: int
    parse_failures: int
    ioc_count: int
    severity_breakdown: dict[str, int]
    top_source_ips: list[dict[str, object]]
    top_rules: list[dict[str, object]]
    timeline: list[TimelinePointOut] = Field(default_factory=list)
    auth_log_exists: bool = False
    auth_log_path: str = ""
    platform_os: str = "linux"
    has_demo_data: bool = False
    event_breakdown: dict[str, int] = Field(default_factory=dict)
    top_processes: list[dict[str, object]] = Field(default_factory=list)
    ioc_feeds: dict[str, int] = Field(default_factory=dict)
    recent_events: list[EventOut] = Field(default_factory=list)
