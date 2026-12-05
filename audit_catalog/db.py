"""Session factory. Connection settings come from environment variables only."""

from __future__ import annotations

import os
from collections.abc import Iterator

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

DEFAULT_URL = "sqlite+pysqlite:///:memory:"


def database_url() -> str:
    """`AUDIT_DATABASE_URL` wins; otherwise an in-memory SQLite database for tests."""
    return os.environ.get("AUDIT_DATABASE_URL", DEFAULT_URL)


def build_engine(url: str | None = None) -> Engine:
    url = url or database_url()
    kwargs: dict[str, object] = {"future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    else:
        kwargs["pool_pre_ping"] = True
    return create_engine(url, **kwargs)


def session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)


def session_scope(factory: sessionmaker[Session]) -> Iterator[Session]:
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
