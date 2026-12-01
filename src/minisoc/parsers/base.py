"""Shared parser utilities: UTC timestamp normalization and bounded regex helpers."""

from __future__ import annotations

import re
from datetime import UTC, datetime, tzinfo

MAX_LINE_LENGTH = 4096

# Anchored syslog header: "Nov 24 10:01:02 lab-vm-01 sshd[1234]: message"
# or ISO-8601 header: "2026-11-24T10:01:02Z lab-vm-01 sshd[1234]: message"
_SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>[A-Za-z0-9_.-]{1,128})\s+(?P<proc>[A-Za-z0-9_./-]{1,64})(?:\[\d+\])?:\s*"
    r"(?P<msg>.{1,3500})$"
)

_ISO_PREFIX_RE = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+"
    r"(?P<host>[A-Za-z0-9_.-]{1,128})\s+(?P<proc>[A-Za-z0-9_./-]{1,64})(?:\[\d+\])?:\s*"
    r"(?P<msg>.{1,3500})$"
)

_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}


class ParseError(Exception):
    """Raised when a raw log line cannot be parsed cleanly."""


def normalize_syslog_timestamp(
    month_str: str,
    day_str: str,
    time_str: str,
    reference_year: int | None = None,
    source_tz: tzinfo = UTC,
    now_utc: datetime | None = None,
) -> datetime:
    """Convert a yearless syslog timestamp into a timezone-aware UTC datetime."""
    month = _MONTHS.get(month_str)
    if month is None:
        raise ParseError(f"Unknown syslog month: {month_str!r}")

    day = int(day_str)
    parts = time_str.split(":")
    if len(parts) != 3:
        raise ParseError(f"Invalid syslog time: {time_str!r}")
    hour, minute, second = int(parts[0]), int(parts[1]), int(parts[2])

    ref_now = now_utc or datetime.now(UTC)
    year = reference_year if reference_year is not None else ref_now.year

    try:
        local_dt = datetime(year, month, day, hour, minute, second, tzinfo=source_tz)
    except ValueError as exc:
        raise ParseError(f"Invalid calendar date in syslog line: {exc}") from exc

    utc_dt = local_dt.astimezone(UTC)
    # Handle Dec->Jan year rollover when no explicit reference_year is pinned
    if reference_year is None and (utc_dt - ref_now).days > 1:
        utc_dt = datetime(year - 1, month, day, hour, minute, second, tzinfo=source_tz).astimezone(
            UTC
        )
    return utc_dt


def split_syslog_line(
    raw_line: str,
    reference_year: int | None = None,
    source_tz: tzinfo = UTC,
) -> tuple[datetime, str, str, str]:
    """Parse syslog or ISO header into (timestamp_utc, host, process_name, body)."""
    if not raw_line or not raw_line.strip():
        raise ParseError("Empty log line")
    if len(raw_line) > MAX_LINE_LENGTH:
        raise ParseError(f"Line exceeds max length ({MAX_LINE_LENGTH})")

    stripped = raw_line.strip()
    iso_match = _ISO_PREFIX_RE.match(stripped)
    if iso_match:
        iso_raw = iso_match.group("iso")
        try:
            dt = datetime.fromisoformat(iso_raw.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ParseError(f"Invalid ISO timestamp: {iso_raw!r}") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=source_tz)
        return (
            dt.astimezone(UTC),
            iso_match.group("host"),
            iso_match.group("proc"),
            iso_match.group("msg"),
        )

    sys_match = _SYSLOG_PREFIX_RE.match(stripped)
    if sys_match:
        ts = normalize_syslog_timestamp(
            sys_match.group("month"),
            sys_match.group("day"),
            sys_match.group("time"),
            reference_year=reference_year,
            source_tz=source_tz,
        )
        return (
            ts,
            sys_match.group("host"),
            sys_match.group("proc"),
            sys_match.group("msg"),
        )

    raise ParseError("Unrecognized syslog header format")
