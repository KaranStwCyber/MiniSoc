"""Parser for Nginx/Apache and FastAPI/Uvicorn web authentication logs."""

from __future__ import annotations

import re
from datetime import UTC, datetime

from minisoc.models import NormalizedEvent
from minisoc.parsers.base import MAX_LINE_LENGTH, ParseError

# Nginx / Apache combined log:
# 203.0.113.9 - alice [24/Nov/2026:10:01:02 +0000] "POST /login HTTP/1.1" 401 128 "-" "curl/8.5"
_COMBINED_RE = re.compile(
    r"^(?P<ip>[0-9a-fA-F.:]{3,64})\s+\S+\s+(?P<user>\S+)\s+"
    r"\[(?P<ts>[^\]]+)\]\s+\"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[^\"]+\"\s+"
    r"(?P<status>\d{3})\s+\S+(?:\s+\"[^\"]*\"\s+\"(?P<ua>[^\"]*)\")?"
)

# Uvicorn / FastAPI log:
# 2026-11-24T10:01:02Z INFO: 203.0.113.9:51234 - "POST /api/auth/verify HTTP/1.1" 403
_UVICORN_RE = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+"
    r"[A-Z]+:\s+(?P<host_port>\S{1,80})\s+-\s+"
    r"\"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[^\"]+\"\s+(?P<status>\d{3})"
)


def _split_host_port(token: str) -> tuple[str, int | None]:
    if token.startswith("[") and "]:" in token:
        host_part, port_part = token[1:].split("]:", 1)
        return host_part, int(port_part) if port_part.isdigit() else None
    if token.count(":") == 1:
        host_part, port_part = token.split(":", 1)
        if port_part.isdigit():
            return host_part, int(port_part)
    return token, None


_AUTH_PATH_FRAGMENTS = ("/login", "/signin", "/auth", "/token", "/session")


def _is_auth_path(path: str) -> bool:
    lowered = path.lower().split("?", 1)[0]
    return any(frag in lowered for frag in _AUTH_PATH_FRAGMENTS)


def parse_web_log_line(raw_line: str, host: str = "web-server") -> NormalizedEvent:
    """Parse Nginx/Apache or Uvicorn web access logs into NormalizedEvent."""
    if not raw_line or not raw_line.strip():
        raise ParseError("Empty web log line")
    if len(raw_line) > MAX_LINE_LENGTH:
        raise ParseError(f"Web log line exceeds max length ({MAX_LINE_LENGTH})")

    stripped = raw_line.strip()

    if m := _COMBINED_RE.match(stripped):
        ts_raw = m.group("ts")
        try:
            ts = datetime.strptime(ts_raw, "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC)
        except ValueError as exc:
            raise ParseError(f"Invalid web log timestamp: {ts_raw!r}") from exc
        src_ip = m.group("ip")
        src_port = None
        user_raw = m.group("user")
        user_name = None if user_raw == "-" else user_raw
        method = m.group("method")
        path = m.group("path")
        status_code = int(m.group("status"))
        proc = "nginx"
    elif m := _UVICORN_RE.match(stripped):
        iso_raw = m.group("iso")
        try:
            ts = datetime.fromisoformat(iso_raw.replace("Z", "+00:00")).astimezone(UTC)
        except ValueError as exc:
            raise ParseError(f"Invalid ISO timestamp: {iso_raw!r}") from exc
        src_ip, src_port = _split_host_port(m.group("host_port"))
        user_name = None
        method = m.group("method")
        path = m.group("path")
        status_code = int(m.group("status"))
        proc = "uvicorn"
    else:
        raise ParseError("Unrecognized web access log format")

    is_auth_failure = status_code in {401, 403}
    is_auth_success = _is_auth_path(path) and 200 <= status_code < 400

    if is_auth_failure:
        action = "web_login"
        outcome = "failure"
        category = "authentication"
    elif is_auth_success:
        action = "web_login"
        outcome = "success"
        category = "authentication"
    else:
        action = "web_request"
        outcome = "success" if status_code < 400 else "failure"
        category = "network"

    ev = NormalizedEvent(
        timestamp_utc=ts,
        host=host,
        source_type="web_log",
        event_category=category,
        event_action=action,
        event_outcome=outcome,
        user_name=user_name,
        source_ip=src_ip,
        source_port=src_port,
        dest_port=443,
        process_name=proc,
        message=f"{method} {path} -> HTTP {status_code}",
        raw=stripped,
    )
    ev.ensure_fingerprint()
    return ev
