"""Parser for OpenSSH (sshd) authentication log messages."""

from __future__ import annotations

import re
from datetime import datetime

from minisoc.models import NormalizedEvent
from minisoc.parsers.base import ParseError

_FAILED_RE = re.compile(
    r"^Failed\s+(?P<method>password|publickey|keyboard-interactive/pam)\s+for\s+"
    r"(?:(?P<invalid>invalid user)\s+)?(?P<user>[A-Za-z0-9_.@-]{1,128})\s+"
    r"from\s+(?P<ip>[0-9a-fA-F.:]{3,64})\s+port\s+(?P<port>\d{1,5})"
)

_INVALID_USER_RE = re.compile(
    r"^Invalid user\s+(?P<user>[A-Za-z0-9_.@-]{1,128})\s+"
    r"from\s+(?P<ip>[0-9a-fA-F.:]{3,64})(?:\s+port\s+(?P<port>\d{1,5}))?"
)

_ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?P<method>password|publickey|keyboard-interactive/pam)\s+for\s+"
    r"(?P<user>[A-Za-z0-9_.@-]{1,128})\s+"
    r"from\s+(?P<ip>[0-9a-fA-F.:]{3,64})\s+port\s+(?P<port>\d{1,5})"
)


def parse_ssh_message(
    timestamp_utc: datetime,
    host: str,
    process_name: str,
    body: str,
    raw_line: str,
    source_type: str = "auth_log",
) -> NormalizedEvent:
    """Parse an sshd message body into a NormalizedEvent."""
    if m := _FAILED_RE.match(body):
        return NormalizedEvent(
            timestamp_utc=timestamp_utc,
            host=host,
            source_type=source_type,
            event_category="authentication",
            event_action="ssh_login",
            event_outcome="failure",
            user_name=m.group("user"),
            source_ip=m.group("ip"),
            source_port=int(m.group("port")),
            dest_port=22,
            process_name=process_name,
            message=body,
            raw=raw_line,
        )

    if m := _INVALID_USER_RE.match(body):
        port_raw = m.group("port")
        return NormalizedEvent(
            timestamp_utc=timestamp_utc,
            host=host,
            source_type=source_type,
            event_category="authentication",
            event_action="ssh_login",
            event_outcome="failure",
            user_name=m.group("user"),
            source_ip=m.group("ip"),
            source_port=int(port_raw) if port_raw else None,
            dest_port=22,
            process_name=process_name,
            message=body,
            raw=raw_line,
        )

    if m := _ACCEPTED_RE.match(body):
        return NormalizedEvent(
            timestamp_utc=timestamp_utc,
            host=host,
            source_type=source_type,
            event_category="authentication",
            event_action="ssh_login",
            event_outcome="success",
            user_name=m.group("user"),
            source_ip=m.group("ip"),
            source_port=int(m.group("port")),
            dest_port=22,
            process_name=process_name,
            message=body,
            raw=raw_line,
        )

    raise ParseError(f"Unsupported sshd message: {body[:120]}")
