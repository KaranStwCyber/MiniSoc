"""Unit tests for configuration overrides and DB session rollback."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import text

from minisoc.config import Settings
from minisoc.db.models import EventORM
from minisoc.db.session import create_db_engine, get_session_factory, init_db, session_scope


def test_settings_env_overrides_nested_config() -> None:
    cfg = Settings(
        _env_file=None,
        db_url="sqlite:///:memory:",
        api_host="0.0.0.0",
        api_port=9000,
        ollama_url="http://127.0.0.1:11435",
        ollama_model="test-model",
        ai_enabled=False,
    )
    assert cfg.database.url == "sqlite:///:memory:"
    assert cfg.api.host == "0.0.0.0"
    assert cfg.api.port == 9000
    assert cfg.ai.ollama_url == "http://127.0.0.1:11435"
    assert cfg.ai.model == "test-model"
    assert cfg.ai.enabled is False


def test_resolved_watched_files_includes_windows_defaults(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr("minisoc.config.os.name", "nt")
    monkeypatch.setattr("minisoc.config.Path.home", lambda: tmp_path)
    cfg = Settings(_env_file=None)
    watched = cfg.resolved_watched_files()
    assert any(path.endswith("hosts") for path in watched)
    assert any("authorized_keys" in path for path in watched)


def test_session_scope_rolls_back_on_error() -> None:
    engine = create_db_engine("sqlite:///:memory:")
    init_db(engine)
    factory = get_session_factory(engine)

    with pytest.raises(RuntimeError, match="boom"):
        with session_scope(factory) as session:
            session.add(
                EventORM(
                    timestamp_utc=datetime(2026, 1, 1, 0, 0, 0),
                    host="lab-vm-01",
                    source_type="auth_log",
                    event_action="ssh_login",
                    message="should roll back",
                    raw="raw-line",
                    fingerprint="a" * 64,
                )
            )
            raise RuntimeError("boom")

    with session_scope(factory) as verify_session:
        count = verify_session.execute(text("SELECT COUNT(*) FROM events")).scalar()
        assert count == 0
