"""Shared fixtures. SQLite in memory by default; PostgreSQL when AUDIT_TEST_DATABASE_URL is set."""

from __future__ import annotations

import os
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from audit_catalog.catalog import Base, load_catalog_from_yaml, sync_catalog_table
from audit_catalog.gate import AuditEvent  # noqa: F401  (registers the table)

ORG_ID = uuid.UUID("11111111-1111-4111-8111-111111111111")
SITE_ID = uuid.UUID("22222222-2222-4222-8222-222222222222")
ACTOR_ID = uuid.UUID("33333333-3333-4333-8333-333333333333")

YAML_PATH = Path(__file__).resolve().parents[1] / "audit_catalog" / "catalog.yaml"

TEST_URL = os.environ.get("AUDIT_TEST_DATABASE_URL", "").strip()
IS_POSTGRES = TEST_URL.startswith(("postgresql", "postgres"))


@pytest.fixture(autouse=True)
def clean_gate_env(monkeypatch):
    """Each test starts with no gateway keys and no strict mode, so defaults are the default."""
    for name in ("AUDIT_GATEWAY_SECRET", "AUDIT_GATEWAY_SECRETS", "AUDIT_STRICT_UNREGISTERED"):
        monkeypatch.delenv(name, raising=False)
    yield


@pytest.fixture(scope="session")
def engine():
    """One engine per session: creating the schema per test is needless round trips."""
    if IS_POSTGRES:
        eng = create_engine(TEST_URL, pool_pre_ping=True, future=True)
        Base.metadata.drop_all(eng)
        Base.metadata.create_all(eng)
    else:
        eng = create_engine(
            "sqlite+pysqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
            future=True,
        )
        Base.metadata.create_all(eng)
    yield eng
    if IS_POSTGRES:
        Base.metadata.drop_all(eng)
    eng.dispose()


@pytest.fixture(scope="session")
def factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)


@pytest.fixture()
def session(engine, factory) -> Session:
    """Every test starts from an empty pair of tables."""
    for table in ("audit_events", "audit_catalog"):
        with engine.begin() as conn:
            conn.execute(text(f"DELETE FROM {table}"))
    s = factory()
    try:
        yield s
    finally:
        s.rollback()
        s.close()


@pytest.fixture()
def seeded(session):
    """Load the shipped catalog YAML into the empty table."""
    entries = load_catalog_from_yaml(YAML_PATH)
    result = sync_catalog_table(
        session, entries, org_id=ORG_ID, site_id=SITE_ID, actor_id=ACTOR_ID
    )
    session.commit()
    return {"entries": entries, "result": result}
