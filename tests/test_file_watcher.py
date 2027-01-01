"""Unit tests for hash-based persistence file integrity monitoring."""

from __future__ import annotations

from pathlib import Path

import pytest

from minisoc.collectors import file_watcher
from minisoc.collectors.file_watcher import PersistenceFileWatcher


def test_file_watcher_emits_record_only_when_modified(tmp_path: Path) -> None:
    target = tmp_path / "authorized_keys"
    target.write_text("ssh-ed25519 AAAAC3Nza initial\n", encoding="utf-8")

    watcher = PersistenceFileWatcher([target], host="lab-vm-01")
    assert watcher.poll() == []

    target.write_text("ssh-ed25519 AAAAC3Nza attacker-key\n", encoding="utf-8")
    records = watcher.poll()

    assert len(records) == 1
    assert records[0].source_type == "file_watch"
    assert records[0].host == "lab-vm-01"
    assert records[0].metadata["event_action"] == "persistence_file_modified"
    assert records[0].metadata["file_path"] == str(target)

    # Baseline is updated after emitting, so unchanged polls stay quiet
    assert watcher.poll() == []


def test_file_watcher_handles_missing_file_then_tracks_changes(tmp_path: Path) -> None:
    target = tmp_path / "crontab"
    watcher = PersistenceFileWatcher([target], host="lab-vm-01")
    assert watcher.poll() == []

    target.write_text("* * * * * echo hi\n", encoding="utf-8")
    assert watcher.poll() == []  # First observation records baseline

    target.write_text("* * * * * curl http://example.invalid\n", encoding="utf-8")
    records = watcher.poll()
    assert len(records) == 1


def test_file_watcher_ignores_os_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "sudoers"
    target.write_text("root ALL=(ALL) ALL\n", encoding="utf-8")

    def _boom(_path: Path) -> str:
        raise OSError("permission denied")

    monkeypatch.setattr(file_watcher, "_sha256_file", _boom)

    watcher = PersistenceFileWatcher([target], host="lab-vm-01")
    assert watcher.poll() == []
