"""Evidence packet builder with sanitization and prompt-injection delimiters."""

from __future__ import annotations

import re
from pathlib import Path

from pydantic import BaseModel, Field

from minisoc.db.models import AlertORM, EventORM
from minisoc.db.repository import Repository

PROMPT_VERSION = "incident_v1"
_PROMPT_PATH = Path(__file__).parent / "prompts" / "incident_v1.txt"
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def sanitize_log_text(text: str | None, max_chars: int = 300) -> str:
    """Strip control characters and bound length to mitigate prompt injection."""
    if not text:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub(" ", text).strip()
    cleaned = cleaned.replace("<UNTRUSTED_LOG_EVIDENCE>", "[tag]").replace(
        "</UNTRUSTED_LOG_EVIDENCE>", "[/tag]"
    )
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 3] + "..."
    return cleaned


class EvidenceEventItem(BaseModel):
    """Compact, sanitized event record included in an AI evidence packet."""

    event_id: int
    timestamp_utc: str
    action: str
    outcome: str
    user_name: str | None = None
    source_ip: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    message: str


class EvidencePacket(BaseModel):
    """Structured factual context handed to the AI prompt or template fallback."""

    alert_id: int
    rule_id: str
    title: str
    severity: str
    mitre: str
    entity_key: str
    occurrence_count: int
    first_seen: str
    last_seen: str
    ioc_context: str = ""
    prior_alerts_count: int = 0
    events: list[EvidenceEventItem] = Field(default_factory=list)

    @property
    def valid_event_ids(self) -> set[int]:
        return {item.event_id for item in self.events}


def build_evidence_packet(
    repo: Repository,
    alert: AlertORM,
    max_events: int = 30,
    max_message_chars: int = 300,
) -> EvidencePacket:
    """Assemble a bounded, sanitized EvidencePacket for an alert."""
    ev_rows: list[EventORM] = repo.get_alert_evidence_events(alert.id, limit=max_events)
    prior = [
        a
        for a in repo.list_alerts(limit=100)
        if a.id != alert.id and a.entity_key == alert.entity_key
    ]

    items = [
        EvidenceEventItem(
            event_id=row.id,
            timestamp_utc=row.timestamp_utc.isoformat(),
            action=row.event_action,
            outcome=row.event_outcome,
            user_name=sanitize_log_text(row.user_name, 64) if row.user_name else None,
            source_ip=row.source_ip,
            dest_ip=row.dest_ip,
            dest_port=row.dest_port,
            message=sanitize_log_text(row.message, max_message_chars),
        )
        for row in ev_rows
    ]

    return EvidencePacket(
        alert_id=alert.id,
        rule_id=alert.rule_id,
        title=alert.title,
        severity=alert.severity,
        mitre=alert.mitre,
        entity_key=alert.entity_key,
        occurrence_count=alert.occurrence_count,
        first_seen=alert.first_seen.isoformat(),
        last_seen=alert.last_seen.isoformat(),
        ioc_context=alert.ioc_context,
        prior_alerts_count=len(prior),
        events=items,
    )


def render_prompt(packet: EvidencePacket) -> str:
    """Format the versioned prompt template with packet metadata and delimited evidence."""
    template = _PROMPT_PATH.read_text(encoding="utf-8")
    meta_lines = [
        f"alert_id: {packet.alert_id}",
        f"rule_id: {packet.rule_id}",
        f"title: {packet.title}",
        f"severity: {packet.severity}",
        f"mitre: {packet.mitre}",
        f"entity: {packet.entity_key}",
        f"occurrence_count: {packet.occurrence_count}",
        f"time_window: {packet.first_seen} to {packet.last_seen}",
        f"ioc_context: {packet.ioc_context or 'None'}",
        f"prior_alerts_same_entity: {packet.prior_alerts_count}",
    ]
    ev_lines = [
        (
            f"event_id={e.event_id} ts={e.timestamp_utc} action={e.action} "
            f"outcome={e.outcome} user={e.user_name or '-'} "
            f"src={e.source_ip or '-'} dst={e.dest_ip or '-'}:{e.dest_port or '-'} "
            f"msg={e.message}"
        )
        for e in packet.events
    ]
    return template.format(
        metadata_block="\n".join(meta_lines),
        evidence_block="\n".join(ev_lines) if ev_lines else "No linked events.",
    )
