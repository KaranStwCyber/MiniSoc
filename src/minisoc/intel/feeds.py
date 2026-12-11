"""Threat intelligence feed synchronization with graceful offline fallback."""

from __future__ import annotations

import ipaddress
import logging
from pathlib import Path

import httpx

from minisoc.db.repository import Repository

logger = logging.getLogger(__name__)


def parse_ip_blocklist_text(content: str) -> list[str]:
    """Extract valid IPv4/IPv6 addresses (and network base IPs) from a blocklist text."""
    ips: list[str] = []
    seen: set[str] = set()
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        # Handle inline comments like "1.2.3.0/24 ; SBL12345"
        token = line.split(";")[0].split("#")[0].strip().split()[0]
        if "/" in token:
            try:
                net = ipaddress.ip_network(token, strict=False)
                ip_str = str(net.network_address)
            except ValueError:
                continue
        else:
            try:
                ip_obj = ipaddress.ip_address(token)
                ip_str = str(ip_obj)
            except ValueError:
                continue
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return ips


def sync_ip_feed_from_text(
    repo: Repository,
    feed_name: str,
    content: str,
    confidence: str = "high",
) -> int:
    """Parse and upsert IP indicators from blocklist text into the iocs table."""
    ips = parse_ip_blocklist_text(content)
    for ip_val in ips:
        repo.upsert_ioc(
            ioc_type="ip",
            value=ip_val,
            source_feed=feed_name,
            confidence=confidence,
        )
    return len(ips)


def sync_ip_feed_from_file(
    repo: Repository,
    feed_name: str,
    file_path: Path | str,
    confidence: str = "high",
) -> int:
    """Load IP indicators from a local file into the iocs table."""
    text = Path(file_path).read_text(encoding="utf-8", errors="replace")
    return sync_ip_feed_from_text(repo, feed_name=feed_name, content=text, confidence=confidence)


def sync_remote_feeds(
    repo: Repository,
    feeds: dict[str, str],
    timeout_seconds: int = 10,
) -> dict[str, int]:
    """Download configured IP blocklists; log warnings and continue on offline failure."""
    summary: dict[str, int] = {}
    with httpx.Client(timeout=timeout_seconds, follow_redirects=True) as client:
        for feed_name, url in feeds.items():
            try:
                resp = client.get(url)
                resp.raise_for_status()
                count = sync_ip_feed_from_text(repo, feed_name=feed_name, content=resp.text)
                summary[feed_name] = count
                logger.info("Synced %d IOCs from feed %s", count, feed_name)
            except (httpx.HTTPError, OSError) as exc:
                logger.warning(
                    "Failed to sync feed %s (%s); continuing with cached IOCs: %s",
                    feed_name,
                    url,
                    exc,
                )
                summary[feed_name] = 0
    return summary
