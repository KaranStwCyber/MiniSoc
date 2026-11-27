"""Core domain models for telemetry, alerts, intel, and AI output."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    """Alert and rule severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(StrEnum):
    """Alert investigation lifecycle states."""

    NEW = "new"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"


class AlertResolution(StrEnum):
    """Final disposition for resolved alerts."""

    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    BENIGN = "benign"


class RawRecord(BaseModel):
    """Unparsed log or telemetry record produced by collectors."""

    source_type: str
    host: str = "local-host"
    timestamp_ingested: datetime = Field(default_factory=lambda: datetime.now(UTC))
    raw_text: str
    metadata: dict[str, Any] = Field(default_factory=dict)


def compute_event_fingerprint(
    host: str,
    source_type: str,
    timestamp_utc: datetime,
    raw: str,
) -> str:
    """Compute a deterministic SHA-256 fingerprint for idempotent event ingestion."""
    ts = timestamp_utc.astimezone(UTC).isoformat()
    payload = f"{host}|{source_type}|{ts}|{raw.strip()}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()


class NormalizedEvent(BaseModel):
    """Normalized ECS-inspired security telemetry event."""

    id: int | None = None
    timestamp_utc: datetime
    host: str
    source_type: str
    event_category: str = "authentication"
    event_action: str
    event_outcome: str = "unknown"
    user_name: str | None = None
    source_ip: str | None = None
    source_port: int | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    process_name: str | None = None
    file_path: str | None = None
    message: str
    raw: str
    fingerprint: str = ""

    def ensure_fingerprint(self) -> str:
        """Populate and return the deterministic event fingerprint."""
        if not self.fingerprint:
            self.fingerprint = compute_event_fingerprint(
                host=self.host,
                source_type=self.source_type,
                timestamp_utc=self.timestamp_utc,
                raw=self.raw,
            )
        return self.fingerprint


class DetectionMatch(BaseModel):
    """Output emitted by a detection rule evaluator."""

    rule_id: str
    rule_name: str
    severity: Severity
    mitre: list[str] = Field(default_factory=list)
    title: str
    description: str = ""
    entity_key: str
    evidence_event_ids: list[int] = Field(default_factory=list)
    first_seen: datetime
    last_seen: datetime
    occurrence_count: int = 1
    recommended_response: list[str] = Field(default_factory=list)


class IOCMatch(BaseModel):
    """Threat intelligence match attached to an indicator."""

    type: str
    value: str
    source_feed: str
    confidence: str = "high"
    first_seen: datetime
    last_seen: datetime
    is_stale: bool = False
