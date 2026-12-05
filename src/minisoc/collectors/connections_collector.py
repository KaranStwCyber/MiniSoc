"""Live connection and listening port collector using psutil."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

import psutil

from minisoc.models import RawRecord

logger = logging.getLogger(__name__)


class ConnectionsCollector:
    """Snapshots active network sockets to detect new listening ports and outbound connections."""

    def __init__(self, host: str = "local-host") -> None:
        self.host = host
        self._known_listening_ports: set[tuple[str, int]] = set()
        self._active_established: set[tuple[str | None, int | None, str, int, str | None]] = set()
        self._initialized = False

    def poll(self) -> list[RawRecord]:
        """Collect new listening ports and active outbound connections."""
        records: list[RawRecord] = []
        now = datetime.now(UTC)

        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError, RuntimeError) as exc:
            logger.warning("Unable to inspect network connections: %s", exc)
            return records

        current_listening: set[tuple[str, int]] = set()
        current_established: set[tuple[str | None, int | None, str, int, str | None]] = set()

        for conn in conns:
            laddr_ip = conn.laddr.ip if conn.laddr else None
            laddr_port = conn.laddr.port if conn.laddr else None
            raddr_ip = conn.raddr.ip if conn.raddr else None
            raddr_port = conn.raddr.port if conn.raddr else None

            proc_name: str | None = None
            if conn.pid:
                try:
                    proc_name = psutil.Process(conn.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = None

            if conn.status == psutil.CONN_LISTEN and laddr_ip and laddr_port:
                key = (laddr_ip, laddr_port)
                current_listening.add(key)
                if (not self._initialized) or (key not in self._known_listening_ports):
                    action = (
                        "listening_port_snapshot" if not self._initialized else "new_listening_port"
                    )
                    records.append(
                        RawRecord(
                            source_type="network_conn",
                            host=self.host,
                            timestamp_ingested=now,
                            raw_text=f"{action} {laddr_ip}:{laddr_port} proc={proc_name}",
                            metadata={
                                "timestamp_utc": now,
                                "event_category": "network",
                                "event_action": action,
                                "event_outcome": "success",
                                "dest_ip": laddr_ip,
                                "dest_port": laddr_port,
                                "process_name": proc_name,
                                "message": (
                                    f"Listening port {laddr_port} on {laddr_ip} "
                                    f"({proc_name or 'unknown'})"
                                ),
                            },
                        )
                    )
            elif conn.status == psutil.CONN_ESTABLISHED and raddr_ip and raddr_port:
                if raddr_ip.startswith("127.") or raddr_ip == "::1":
                    continue
                conn_key = (laddr_ip, laddr_port, raddr_ip, raddr_port, proc_name)
                current_established.add(conn_key)
                if conn_key in self._active_established:
                    continue
                records.append(
                    RawRecord(
                        source_type="network_conn",
                        host=self.host,
                        timestamp_ingested=now,
                        raw_text=(
                            f"outbound_connection {laddr_ip}:{laddr_port} -> "
                            f"{raddr_ip}:{raddr_port} proc={proc_name}"
                        ),
                        metadata={
                            "timestamp_utc": now,
                            "event_category": "network",
                            "event_action": "network_connection",
                            "event_outcome": "success",
                            "source_ip": laddr_ip,
                            "source_port": laddr_port,
                            "dest_ip": raddr_ip,
                            "dest_port": raddr_port,
                            "process_name": proc_name,
                            "message": f"Outbound connection to {raddr_ip}:{raddr_port}",
                        },
                    )
                )

        self._known_listening_ports = current_listening
        self._active_established = current_established
        self._initialized = True
        return records
