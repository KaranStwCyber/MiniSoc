"""Data access repository using parameterized SQLAlchemy queries."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from minisoc.db.models import (
    IOCORM,
    AISummaryORM,
    AlertEventORM,
    AlertHistoryORM,
    AlertORM,
    APIKeyORM,
    EventORM,
    NetworkFlowORM,
    ParseFailureORM,
)
from minisoc.models import NormalizedEvent


def _to_naive_utc(dt: datetime) -> datetime:
    if dt.tzinfo is not None:
        return dt.astimezone(UTC).replace(tzinfo=None)
    return dt


def orm_to_event(row: EventORM) -> NormalizedEvent:
    """Convert an EventORM row into a Pydantic NormalizedEvent."""
    return NormalizedEvent(
        id=row.id,
        timestamp_utc=row.timestamp_utc.replace(tzinfo=UTC),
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
        raw=row.raw,
        fingerprint=row.fingerprint,
    )


class Repository:
    """Encapsulates all database queries with parameterized SQLAlchemy statements."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def insert_event_idempotent(self, ev: NormalizedEvent) -> tuple[EventORM, bool]:
        """Insert an event if its fingerprint is unseen; return (row, created)."""
        fp = ev.ensure_fingerprint()
        existing = self.session.scalar(select(EventORM).where(EventORM.fingerprint == fp))
        if existing is not None:
            return existing, False

        row = EventORM(
            timestamp_utc=_to_naive_utc(ev.timestamp_utc),
            host=ev.host,
            source_type=ev.source_type,
            event_category=ev.event_category,
            event_action=ev.event_action,
            event_outcome=ev.event_outcome,
            user_name=ev.user_name,
            source_ip=ev.source_ip,
            source_port=ev.source_port,
            dest_ip=ev.dest_ip,
            dest_port=ev.dest_port,
            process_name=ev.process_name,
            file_path=ev.file_path,
            message=ev.message,
            raw=ev.raw,
            fingerprint=fp,
        )
        try:
            with self.session.begin_nested():
                self.session.add(row)
                self.session.flush()
            return row, True
        except IntegrityError:
            fetched = self.session.scalar(select(EventORM).where(EventORM.fingerprint == fp))
            if fetched is None:
                raise
            return fetched, False

    def add_parse_failure(self, source_type: str, raw: str, reason: str) -> ParseFailureORM:
        """Record an unparseable log line in the dead-letter table."""
        row = ParseFailureORM(source_type=source_type, raw=raw[:4096], reason=reason[:256])
        self.session.add(row)
        self.session.flush()
        return row

    def list_events(
        self,
        limit: int = 200,
        source_ip: str | None = None,
        event_action: str | None = None,
        user_name: str | None = None,
        since: datetime | None = None,
    ) -> list[EventORM]:
        """Query events ordered by timestamp descending."""
        stmt = select(EventORM)
        if source_ip:
            stmt = stmt.where(EventORM.source_ip == source_ip)
        if event_action:
            stmt = stmt.where(EventORM.event_action == event_action)
        if user_name:
            stmt = stmt.where(EventORM.user_name == user_name)
        if since:
            stmt = stmt.where(EventORM.timestamp_utc >= _to_naive_utc(since))
        stmt = stmt.order_by(EventORM.timestamp_utc.desc(), EventORM.id.desc()).limit(limit)
        return list(self.session.scalars(stmt).all())

    def get_all_events_ascending(self, since: datetime | None = None) -> list[EventORM]:
        """Return events in chronological order for detection evaluation."""
        stmt = select(EventORM)
        if since:
            stmt = stmt.where(EventORM.timestamp_utc >= _to_naive_utc(since))
        stmt = stmt.order_by(EventORM.timestamp_utc.asc(), EventORM.id.asc())
        return list(self.session.scalars(stmt).all())

    def count_events(self, since: datetime | None = None) -> int:
        """Count total stored events, optionally since a timestamp."""
        stmt = select(func.count(EventORM.id))
        if since:
            stmt = stmt.where(EventORM.timestamp_utc >= _to_naive_utc(since))
        return int(self.session.scalar(stmt) or 0)

    def count_parse_failures(self) -> int:
        """Count dead-letter rows."""
        return int(self.session.scalar(select(func.count(ParseFailureORM.id))) or 0)

    def list_parse_failures(self, limit: int = 100) -> list[ParseFailureORM]:
        """List recent parse failures."""
        stmt = select(ParseFailureORM).order_by(ParseFailureORM.id.desc()).limit(limit)
        return list(self.session.scalars(stmt).all())

    def find_dedup_alert(
        self,
        rule_id: str,
        entity_key: str,
        window_seconds: int,
        reference_time: datetime,
    ) -> AlertORM | None:
        """Find an open/investigating alert matching rule+entity within dedup window."""
        cutoff = _to_naive_utc(reference_time) - timedelta(seconds=window_seconds)
        stmt = (
            select(AlertORM)
            .where(
                AlertORM.rule_id == rule_id,
                AlertORM.entity_key == entity_key,
                AlertORM.status.in_(["new", "investigating"]),
                AlertORM.last_seen >= cutoff,
            )
            .order_by(AlertORM.id.desc())
            .limit(1)
        )
        return self.session.scalar(stmt)

    def link_alert_events(self, alert_id: int, event_ids: list[int]) -> int:
        """Attach evidence event IDs to an alert; return count of newly linked IDs."""
        if not event_ids:
            return 0
        existing = set(
            self.session.scalars(
                select(AlertEventORM.event_id).where(AlertEventORM.alert_id == alert_id)
            ).all()
        )
        added = 0
        for eid in event_ids:
            if eid not in existing:
                self.session.add(AlertEventORM(alert_id=alert_id, event_id=eid))
                existing.add(eid)
                added += 1
        self.session.flush()
        return added

    def get_alert(self, alert_id: int) -> AlertORM | None:
        """Fetch an alert by ID."""
        return self.session.get(AlertORM, alert_id)

    def list_alerts(
        self,
        status: str | None = None,
        severity: str | None = None,
        rule_id: str | None = None,
        limit: int = 200,
    ) -> list[AlertORM]:
        """List alerts with optional filters."""
        stmt = select(AlertORM)
        if status:
            stmt = stmt.where(AlertORM.status == status)
        if severity:
            stmt = stmt.where(AlertORM.severity == severity)
        if rule_id:
            stmt = stmt.where(AlertORM.rule_id == rule_id)
        stmt = stmt.order_by(AlertORM.last_seen.desc(), AlertORM.id.desc()).limit(limit)
        return list(self.session.scalars(stmt).all())

    def get_alert_evidence_events(self, alert_id: int, limit: int = 50) -> list[EventORM]:
        """Return ordered evidence events linked to an alert."""
        stmt = (
            select(EventORM)
            .join(AlertEventORM, AlertEventORM.event_id == EventORM.id)
            .where(AlertEventORM.alert_id == alert_id)
            .order_by(EventORM.timestamp_utc.asc(), EventORM.id.asc())
            .limit(limit)
        )
        return list(self.session.scalars(stmt).all())

    def get_alert_history(self, alert_id: int) -> list[AlertHistoryORM]:
        """Return append-only history entries for an alert."""
        stmt = (
            select(AlertHistoryORM)
            .where(AlertHistoryORM.alert_id == alert_id)
            .order_by(AlertHistoryORM.created_at.asc(), AlertHistoryORM.id.asc())
        )
        return list(self.session.scalars(stmt).all())

    def upsert_ioc(
        self,
        ioc_type: str,
        value: str,
        source_feed: str,
        confidence: str = "high",
        seen_at: datetime | None = None,
    ) -> IOCORM:
        """Insert or refresh an IOC record."""
        now = _to_naive_utc(seen_at) if seen_at else datetime.now(UTC).replace(tzinfo=None)
        existing = self.session.scalar(
            select(IOCORM).where(
                IOCORM.type == ioc_type,
                IOCORM.value == value,
                IOCORM.source_feed == source_feed,
            )
        )
        if existing is not None:
            existing.last_seen = now
            existing.confidence = confidence
            self.session.flush()
            return existing

        row = IOCORM(
            type=ioc_type,
            value=value,
            source_feed=source_feed,
            confidence=confidence,
            first_seen=now,
            last_seen=now,
        )
        self.session.add(row)
        self.session.flush()
        return row

    def find_iocs(self, value: str, ioc_type: str = "ip") -> list[IOCORM]:
        """Look up matching IOCs for an indicator value."""
        stmt = select(IOCORM).where(IOCORM.type == ioc_type, IOCORM.value == value)
        return list(self.session.scalars(stmt).all())

    def count_iocs(self) -> int:
        """Count stored IOC indicators."""
        return int(self.session.scalar(select(func.count(IOCORM.id))) or 0)

    def save_ai_summary(
        self,
        alert_id: int,
        model_name: str,
        prompt_version: str,
        output_text: str,
    ) -> AISummaryORM:
        """Persist generated AI summary for an alert."""
        row = AISummaryORM(
            alert_id=alert_id,
            model_name=model_name,
            prompt_version=prompt_version,
            output_text=output_text,
        )
        self.session.add(row)
        self.session.flush()
        return row

    def get_latest_ai_summary(self, alert_id: int) -> AISummaryORM | None:
        """Fetch most recent AI summary for an alert."""
        stmt = (
            select(AISummaryORM)
            .where(AISummaryORM.alert_id == alert_id)
            .order_by(AISummaryORM.id.desc())
            .limit(1)
        )
        return self.session.scalar(stmt)

    def add_network_flow(
        self,
        start_time: datetime,
        end_time: datetime,
        host: str,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        protocol: str,
        bytes_out: int = 0,
        packets: int = 1,
    ) -> NetworkFlowORM:
        """Persist a network flow summary."""
        row = NetworkFlowORM(
            start_time=_to_naive_utc(start_time),
            end_time=_to_naive_utc(end_time),
            host=host,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=protocol,
            bytes_out=bytes_out,
            packets=packets,
        )
        self.session.add(row)
        self.session.flush()
        return row

    def list_network_flows(self, limit: int = 200) -> list[NetworkFlowORM]:
        """List recent network flows."""
        stmt = select(NetworkFlowORM).order_by(NetworkFlowORM.start_time.desc()).limit(limit)
        return list(self.session.scalars(stmt).all())

    def ensure_api_key(self, name: str, key_hash: str) -> APIKeyORM:
        """Ensure a named API key hash exists in api_keys table."""
        existing = self.session.scalar(select(APIKeyORM).where(APIKeyORM.name == name))
        if existing is not None:
            if existing.key_hash != key_hash:
                existing.key_hash = key_hash
                self.session.flush()
            return existing
        row = APIKeyORM(name=name, key_hash=key_hash)
        self.session.add(row)
        self.session.flush()
        return row

    def is_valid_api_key_hash(self, key_hash: str) -> bool:
        """Check whether a hashed API key exists in api_keys."""
        row = self.session.scalar(select(APIKeyORM).where(APIKeyORM.key_hash == key_hash))
        return row is not None
