"""Database engine and session dependency."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlmodel import Session, SQLModel, create_engine

from app.core.config import get_settings

_engine: Engine | None = None


def enforce_sqlite_foreign_keys(engine: Engine) -> Engine:
    """SQLite ignores FOREIGN KEY constraints unless each connection turns them on. PostgreSQL
    always enforces them, so without this a dangling reference that SQLite accepts in the demo
    would fail in production. Turn them on so both databases behave the same."""
    if engine.dialect.name == "sqlite":

        @event.listens_for(engine, "connect")
        def _fk_on(dbapi_connection: Any, _record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


def get_engine() -> Engine:
    global _engine
    if _engine is None:
        url = get_settings().database_url
        connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
        _engine = enforce_sqlite_foreign_keys(create_engine(url, connect_args=connect_args))
    return _engine


def init_db(engine: Engine | None = None) -> None:
    """Create all tables. Used by tests and the seed script; production uses Alembic."""
    import app.models  # noqa: F401  (register tables on the metadata)

    SQLModel.metadata.create_all(engine or get_engine())


def get_session() -> Iterator[Session]:
    with Session(get_engine()) as session:
        yield session
