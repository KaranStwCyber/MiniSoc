"""API key hashing and FastAPI authentication dependency."""

from __future__ import annotations

import hashlib
import hmac
import logging
from collections.abc import Generator
from datetime import UTC, datetime

from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader
from sqlalchemy.orm import Session

from minisoc.db.repository import Repository
from minisoc.db.session import session_scope
from minisoc.detection.loader import load_rules
from minisoc.models import RawRecord
from minisoc.pipeline import ingest_and_detect

logger = logging.getLogger(__name__)
_API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)


def hash_api_key(raw_key: str) -> str:
    """Return hex SHA-256 hash of a raw API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def get_db_session(request: Request) -> Generator[Session, None, None]:
    """Yield a transactional SQLAlchemy session from app state."""
    factory = request.app.state.session_factory
    session: Session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def require_api_key(
    request: Request,
    api_key: str | None = Security(_API_KEY_HEADER),
    session: Session = Depends(get_db_session),
) -> str:
    """Validate X-API-Key against hashed keys stored in the database."""
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header",
        )

    presented_hash = hash_api_key(api_key)
    repo = Repository(session)
    if repo.is_valid_api_key_hash(presented_hash):
        return api_key

    configured = getattr(request.app.state, "default_api_key", None)
    if configured and hmac.compare_digest(presented_hash, hash_api_key(configured)):
        return api_key

    _record_failed_api_auth(request)
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Invalid API key",
    )


def _record_failed_api_auth(request: Request) -> None:
    """Persist failed API authentication attempts as web_log events for R10 detection."""
    try:
        cfg = request.app.state.settings
        factory = request.app.state.session_factory
        client_ip = request.client.host if request.client else "127.0.0.1"
        client_port = request.client.port if request.client else 0
        now_iso = datetime.now(UTC).isoformat()
        raw_line = (
            f"{now_iso} INFO: {client_ip}:{client_port} - "
            f'"{request.method} {request.url.path} HTTP/1.1" 403'
        )
        rules = load_rules(cfg.paths.rules_dir)
        rec = RawRecord(source_type="web_log", host=cfg.app.host_name, raw_text=raw_line)
        with session_scope(factory) as audit_session:
            ingest_and_detect(
                Repository(audit_session),
                [rec],
                rules,
                dedup_window_seconds=cfg.detection.dedup_window_seconds,
                stale_after_days=cfg.intel.stale_after_days,
            )
    except Exception as exc:
        logger.warning("Failed to record API auth telemetry: %s", exc)
