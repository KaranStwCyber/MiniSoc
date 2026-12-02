"""Parser for useradd and usermod account manipulation log lines."""

from __future__ import annotations

import re
from datetime import datetime

from minisoc.models import NormalizedEvent
from minisoc.parsers.base import ParseError

_USERADD_RE = re.compile(r"^new user:\s*name=(?P<user>[A-Za-z0-9_.@-]{1,128}),\s*UID=(?P<uid>\d+)")

_USERMOD_GROUP_RE = re.compile(
    r"^add\s+'(?P<user>[A-Za-z0-9_.@-]{1,128})'\s+to\s+(?:shadow\s+)?group\s+"
    r"'(?P<group>[A-Za-z0-9_.@-]{1,64})'"
)


def parse_useradd_message(
    timestamp_utc: datetime,
    host: str,
    process_name: str,
    body: str,
    raw_line: str,
    source_type: str = "auth_log",
) -> NormalizedEvent:
    """Parse useradd/usermod syslog messages into NormalizedEvent."""
    if m := _USERADD_RE.match(body):
        return NormalizedEvent(
            timestamp_utc=timestamp_utc,
            host=host,
            source_type=source_type,
            event_category="iam",
            event_action="user_created",
            event_outcome="success",
            user_name=m.group("user"),
            process_name=process_name,
            message=body,
            raw=raw_line,
        )

    if m := _USERMOD_GROUP_RE.match(body):
        group = m.group("group")
        user = m.group("user")
        return NormalizedEvent(
            timestamp_utc=timestamp_utc,
            host=host,
            source_type=source_type,
            event_category="iam",
            event_action="user_added_to_group",
            event_outcome="success",
            user_name=user,
            process_name=process_name,
            message=f"group={group} user={user}",
            raw=raw_line,
        )

    raise ParseError(f"Unsupported user management message: {body[:120]}")
