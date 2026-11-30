"""Shared pytest fixtures for MiniSOC tests."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from minisoc.db.repository import Repository
from minisoc.db.session import create_db_engine, get_session_factory, init_db
from minisoc.detection.loader import DetectionRule, load_rules


@pytest.fixture()
def session_factory(tmp_path: Path) -> sessionmaker[Session]:
    """Provide an isolated per-test SQLite database session factory."""
    db_path = tmp_path / "test_minisoc.db"
    engine = create_db_engine(f"sqlite:///{db_path}")
    init_db(engine)
    return get_session_factory(engine)


@pytest.fixture()
def db_session(session_factory: sessionmaker[Session]) -> Generator[Session, None, None]:
    """Provide a transactional SQLAlchemy session."""
    session = session_factory()
    try:
        yield session
        session.commit()
    finally:
        session.close()


@pytest.fixture()
def repo(db_session: Session) -> Repository:
    """Provide a Repository backed by the isolated test DB."""
    return Repository(db_session)


@pytest.fixture()
def rules() -> list[DetectionRule]:
    """Load all production YAML detection rules."""
    return load_rules("rules")
