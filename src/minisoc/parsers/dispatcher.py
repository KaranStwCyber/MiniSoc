"""Dispatcher routing RawRecord items to the appropriate parser."""

from __future__ import annotations

from datetime import UTC, tzinfo

from minisoc.models import NormalizedEvent, RawRecord
from minisoc.parsers.base import ParseError, split_syslog_line
from minisoc.parsers.ssh import parse_ssh_message
from minisoc.parsers.sudo import parse_sudo_message
from minisoc.parsers.useradd import parse_useradd_message
from minisoc.parsers.web_auth import parse_web_log_line


def parse_raw_record(
    record: RawRecord,
    reference_year: int | None = None,
    source_tz: tzinfo = UTC,
) -> NormalizedEvent:
    """Parse a RawRecord into a NormalizedEvent or raise ParseError."""
    if record.source_type == "auth_log":
        ts, host, proc, body = split_syslog_line(
            record.raw_text,
            reference_year=reference_year,
            source_tz=source_tz,
        )
        effective_host = host or record.host
        proc_lower = proc.lower()
        if proc_lower.startswith("sshd"):
            ev = parse_ssh_message(
                ts, effective_host, proc, body, record.raw_text, record.source_type
            )
        elif proc_lower == "sudo":
            ev = parse_sudo_message(
                ts, effective_host, proc, body, record.raw_text, record.source_type
            )
        elif proc_lower in {"useradd", "usermod"}:
            ev = parse_useradd_message(
                ts, effective_host, proc, body, record.raw_text, record.source_type
            )
        else:
            raise ParseError(f"Unsupported auth_log process: {proc}")
        ev.ensure_fingerprint()
        return ev

    if record.source_type == "web_log":
        return parse_web_log_line(record.raw_text, host=record.host)

    if record.source_type in {"network_conn", "network_flow", "file_watch"}:
        meta = record.metadata
        if "event_action" not in meta:
            raise ParseError(f"Missing event_action metadata for {record.source_type}")
        ev = NormalizedEvent(
            timestamp_utc=meta.get("timestamp_utc", record.timestamp_ingested),
            host=record.host,
            source_type=record.source_type,
            event_category=str(meta.get("event_category", "network")),
            event_action=str(meta["event_action"]),
            event_outcome=str(meta.get("event_outcome", "success")),
            user_name=meta.get("user_name"),
            source_ip=meta.get("source_ip"),
            source_port=meta.get("source_port"),
            dest_ip=meta.get("dest_ip"),
            dest_port=meta.get("dest_port"),
            process_name=meta.get("process_name"),
            file_path=meta.get("file_path"),
            message=str(meta.get("message", record.raw_text)),
            raw=record.raw_text,
        )
        ev.ensure_fingerprint()
        return ev

    raise ParseError(f"Unknown source_type: {record.source_type}")
