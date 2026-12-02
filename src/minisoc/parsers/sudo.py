"""Parser for sudo command and authentication log lines."""

from __future__ import annotations

import re
from datetime import datetime

from minisoc.models import NormalizedEvent
from minisoc.parsers.base import ParseError

_SUDO_CMD_RE = re.compile(
    r"^(?P<user>[A-Za-z0-9_.@-]{1,128})\s*:\s*.*?USER=(?P<target_user>[A-Za-z0-9_.@-]{1,128})"
    r"\s*;\s*COMMAND=(?P<command>.{1,1024})$"
)

_SUDO_FAIL_RE = re.compile(
    r"^pam_unix\(sudo:auth\):\s*authentication failure;.*?user=(?P<user>[A-Za-z0-9_.@-]{1,128})"
)


def parse_sudo_message(
    timestamp_utc: datetime,
    host: str,
    process_name: str,
    body: str,
    raw_line: str,
    source_type: str = "auth_log",
) -> NormalizedEvent:
    """Parse a sudo syslog body into a NormalizedEvent."""
    if m := _SUDO_CMD_RE.match(body):
        cmd = m.group("command").strip()
        return NormalizedEvent(
            timestamp_utc=timestamp_utc,
            host=host,
            source_type=source_type,
            event_category="privilege",
            event_action="sudo_command",
            event_outcome="success",
            user_name=m.group("user"),
            process_name=process_name,
            message=f"target={m.group('target_user')} command={cmd}",
            raw=raw_line,
        )

    if m := _SUDO_FAIL_RE.match(body):
        return NormalizedEvent(
            timestamp_utc=timestamp_utc,
            host=host,
            source_type=source_type,
            event_category="privilege",
            event_action="sudo_command",
            event_outcome="failure",
            user_name=m.group("user"),
            process_name=process_name,
            message=body,
            raw=raw_line,
        )

    raise ParseError(f"Unsupported sudo message: {body[:120]}")
