"""Unit tests for the psutil-based ConnectionsCollector."""

from __future__ import annotations

from types import SimpleNamespace

import psutil
import pytest

from minisoc.collectors.connections_collector import ConnectionsCollector


def _fake_conn(
    status: str,
    laddr: tuple[str, int] | None,
    raddr: tuple[str, int] | None,
    pid: int | None = 1234,
) -> SimpleNamespace:
    return SimpleNamespace(
        status=status,
        laddr=SimpleNamespace(ip=laddr[0], port=laddr[1]) if laddr else None,
        raddr=SimpleNamespace(ip=raddr[0], port=raddr[1]) if raddr else None,
        pid=pid,
    )


def test_connections_collector_snapshots_dedups_and_detects_new_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    initial_conns = [
        _fake_conn(psutil.CONN_LISTEN, ("0.0.0.0", 8000), None, pid=100),
        _fake_conn(psutil.CONN_ESTABLISHED, ("10.0.0.5", 50000), ("203.0.113.5", 443), pid=100),
        _fake_conn(psutil.CONN_ESTABLISHED, ("127.0.0.1", 50001), ("127.0.0.1", 5432), pid=100),
    ]
    current = {"conns": initial_conns}

    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": current["conns"])
    monkeypatch.setattr(psutil, "Process", lambda _pid: SimpleNamespace(name=lambda: "python3"))

    collector = ConnectionsCollector(host="lab-vm-01")

    # First poll snapshots listening port + non-loopback outbound connection
    first = collector.poll()
    assert len(first) == 2
    assert {r.metadata["event_action"] for r in first} == {
        "listening_port_snapshot",
        "network_connection",
    }

    # Identical second poll produces no duplicate events
    assert collector.poll() == []

    # New listening port triggers new_listening_port event
    current["conns"] = [
        *initial_conns,
        _fake_conn(psutil.CONN_LISTEN, ("0.0.0.0", 4444), None, pid=200),
    ]
    third = collector.poll()
    assert len(third) == 1
    assert third[0].metadata["event_action"] == "new_listening_port"
    assert third[0].metadata["dest_port"] == 4444


def test_connections_collector_handles_vanished_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conns = [_fake_conn(psutil.CONN_LISTEN, ("0.0.0.0", 9000), None, pid=999)]

    def _no_proc(pid: int) -> object:
        raise psutil.NoSuchProcess(pid=pid)

    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": conns)
    monkeypatch.setattr(psutil, "Process", _no_proc)

    collector = ConnectionsCollector(host="lab-vm-01")
    records = collector.poll()

    assert len(records) == 1
    assert records[0].metadata["process_name"] is None
    assert "unknown" in records[0].metadata["message"]


def test_connections_collector_handles_access_denied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _denied(kind: str = "inet") -> list[object]:
        raise psutil.AccessDenied(pid=0)

    monkeypatch.setattr(psutil, "net_connections", _denied)

    collector = ConnectionsCollector(host="lab-vm-01")
    assert collector.poll() == []
