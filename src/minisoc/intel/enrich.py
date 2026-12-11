"""Threat intelligence lookup and alert enrichment helpers."""

from __future__ import annotations

from datetime import UTC, datetime

from minisoc.db.repository import Repository
from minisoc.models import IOCMatch


def enrich_ip(
    repo: Repository,
    ip: str,
    stale_after_days: int = 30,
    now_utc: datetime | None = None,
) -> list[IOCMatch]:
    """Look up an IP indicator in the local IOC store and flag stale records."""
    if not ip:
        return []
    rows = repo.find_iocs(ip.strip(), ioc_type="ip")
    ref_now = (now_utc or datetime.now(UTC)).replace(tzinfo=None)
    matches: list[IOCMatch] = []
    for row in rows:
        age_days = (ref_now - row.last_seen).days
        matches.append(
            IOCMatch(
                type=row.type,
                value=row.value,
                source_feed=row.source_feed,
                confidence=row.confidence,
                first_seen=row.first_seen.replace(tzinfo=UTC),
                last_seen=row.last_seen.replace(tzinfo=UTC),
                is_stale=age_days > stale_after_days,
            )
        )
    return matches


def format_ioc_context(matches: list[IOCMatch]) -> str:
    """Format IOC matches into a concise human-readable string for alerts."""
    if not matches:
        return ""
    parts: list[str] = []
    for m in matches:
        stale_note = " [STALE]" if m.is_stale else ""
        parts.append(
            f"IP {m.value} found in feed '{m.source_feed}' "
            f"(confidence: {m.confidence}, last_seen: {m.last_seen.date().isoformat()}){stale_note}"
        )
    return "; ".join(parts)
