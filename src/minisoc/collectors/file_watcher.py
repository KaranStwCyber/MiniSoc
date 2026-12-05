"""Hash-based persistence file integrity watcher (cron, authorized_keys, sudoers)."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from minisoc.models import RawRecord


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


class PersistenceFileWatcher:
    """Detects modifications to sensitive Linux persistence files."""

    def __init__(self, paths: Sequence[str | Path], host: str = "local-host") -> None:
        self.paths = [Path(p) for p in paths]
        self.host = host
        self._baseline: dict[str, str] = {}
        self.initialize()

    def initialize(self) -> None:
        """Record initial SHA-256 hashes of existing watched files."""
        for path in self.paths:
            if path.exists() and path.is_file():
                try:
                    self._baseline[str(path)] = _sha256_file(path)
                except OSError:
                    continue

    def poll(self) -> list[RawRecord]:
        """Check watched files for changes and emit RawRecords on modification."""
        records: list[RawRecord] = []
        now = datetime.now(UTC)

        for path in self.paths:
            key = str(path)
            if not path.exists() or not path.is_file():
                continue
            try:
                current_hash = _sha256_file(path)
            except OSError:
                continue

            previous_hash = self._baseline.get(key)
            if previous_hash is not None and current_hash != previous_hash:
                records.append(
                    RawRecord(
                        source_type="file_watch",
                        host=self.host,
                        timestamp_ingested=now,
                        raw_text=f"file_modified path={key} sha256={current_hash}",
                        metadata={
                            "timestamp_utc": now,
                            "event_category": "file",
                            "event_action": "persistence_file_modified",
                            "event_outcome": "success",
                            "file_path": key,
                            "message": f"Watched persistence file modified: {key}",
                        },
                    )
                )
            self._baseline[key] = current_hash
        return records
