"""FastAPI application factory."""

from __future__ import annotations

from fastapi import FastAPI

from minisoc.ai.llm_client import LLMClient, create_llm_client
from minisoc.api.auth import hash_api_key
from minisoc.api.routes import router
from minisoc.config import Settings, get_settings
from minisoc.db.repository import Repository
from minisoc.db.session import create_db_engine, get_session_factory, init_db, session_scope


def create_app(
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
) -> FastAPI:
    """Create and configure the MiniSOC FastAPI application."""
    cfg = settings or get_settings()
    engine = create_db_engine(cfg.database.url)
    init_db(engine)
    factory = get_session_factory(engine)

    with session_scope(factory) as session:
        repo = Repository(session)
        repo.ensure_api_key("default", hash_api_key(cfg.api_key))

    app = FastAPI(
        title="MiniSOC API",
        version="1.0.0",
        description="Lightweight Security Operations platform REST API.",
    )
    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = factory
    app.state.default_api_key = cfg.api_key
    app.state.llm_client = llm_client if llm_client is not None else create_llm_client(cfg)
    app.include_router(router)
    return app


app = create_app()
