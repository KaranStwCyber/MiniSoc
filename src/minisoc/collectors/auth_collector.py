"""Auth log collectors: batch replay and checkpointed live tailing."""

from __future__ import annotations

import json
import os
from pathlib import Path

from minisoc.models import RawRecord


def read_auth_log_file(path: Path | str, host: str = "local-host") -> list[RawRecord]:
    """Read all non-empty lines from an auth.log file into RawRecord objects."""
    file_path = Path(path)
    records: list[RawRecord] = []
    with file_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            stripped = line.rstrip("\r\n")
            if stripped.strip():
                records.append(RawRecord(source_type="auth_log", host=host, raw_text=stripped))
    return records


class AuthLogTailer:
    """Checkpointed live log tailer resilient to restarts and log rotation."""

    def __init__(
        self,
        log_path: Path | str,
        checkpoint_path: Path | str,
        host: str = "local-host",
    ) -> None:
        self.log_path = Path(log_path)
        self.checkpoint_path = Path(checkpoint_path)
        self.host = host
        self._inode, self._offset = self._load_checkpoint()

    def _load_checkpoint(self) -> tuple[int | None, int]:
        if not self.checkpoint_path.exists():
            return None, 0
        try:
            data = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
            inode = data.get("inode")
            offset = int(data.get("offset", 0))
            return (int(inode) if inode is not None else None), max(0, offset)
        except (OSError, ValueError, TypeError):
            return None, 0

    def _save_checkpoint(self, inode: int | None, offset: int) -> None:
        self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"path": str(self.log_path), "inode": inode, "offset": offset}
        self.checkpoint_path.write_text(json.dumps(payload), encoding="utf-8")

    def poll(self) -> list[RawRecord]:
        """Read newly appended lines since the last checkpoint."""
        if not self.log_path.exists():
            return []

        stat = os.stat(self.log_path)
        current_inode = stat.st_ino
        file_size = stat.st_size

        # Reset offset on log rotation (inode change) or truncation
        if (self._inode is not None and current_inode != self._inode) or file_size < self._offset:
            self._offset = 0

        records: list[RawRecord] = []
        with self.log_path.open("rb") as handle:
            handle.seek(self._offset)
            chunk = handle.read()
            new_offset = handle.tell()

        if chunk:
            text = chunk.decode("utf-8", errors="replace")
            for line in text.splitlines():
                if line.strip():
                    records.append(
                        RawRecord(source_type="auth_log", host=self.host, raw_text=line.rstrip())
                    )

        self._inode = current_inode
        self._offset = new_offset
        self._save_checkpoint(self._inode, self._offset)
        return records
