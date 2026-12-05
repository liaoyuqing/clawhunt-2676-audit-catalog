"""Two catalog loads overlapping in time must not collide on the unique index."""

from __future__ import annotations

import threading
import uuid

import pytest
from sqlalchemy import func, select

from audit_catalog.catalog import (
    AuditCatalog,
    CatalogRepository,
    load_catalog_from_yaml,
    sync_catalog_table,
)

from .conftest import ACTOR_ID, IS_POSTGRES, ORG_ID, SITE_ID, YAML_PATH

OTHER_SITE = uuid.UUID("44444444-4444-4444-8444-444444444444")


def _entry(action: str):
    from audit_catalog.catalog import CatalogEntry, Sensitivity

    return CatalogEntry(
        action=action,
        display_name="查看手机号明文",
        module="会员档案",
        sensitivity=Sensitivity.HIGH_RISK,
        requires_reason=True,
        realtime_alert=True,
    )


def _load(session_factory, entries) -> None:
    """One full load in its own transaction, committed on exit."""
    with session_factory() as session:
        sync_catalog_table(session, entries, org_id=ORG_ID, site_id=SITE_ID, actor_id=ACTOR_ID)
        session.commit()


def _row_counts(session_factory) -> list[tuple[str, int]]:
    with session_factory() as probe:
        return [
            (action, count)
            for action, count in probe.execute(
                select(AuditCatalog.action, func.count())
                .where(AuditCatalog.org_id == ORG_ID)
                .group_by(AuditCatalog.action)
            ).all()
        ]


def test_back_to_back_loads_never_raise_integrity_error(factory):
    """The second load hits rows the first one already created: upsert absorbs it."""
    entries = load_catalog_from_yaml(YAML_PATH)
    _load(factory, entries)
    _load(factory, entries)
    counts = _row_counts(factory)
    assert len(counts) == len(entries)
    assert all(count == 1 for _, count in counts)


def test_reload_after_overlap_still_reports_no_creates(factory):
    entries = load_catalog_from_yaml(YAML_PATH)
    _load(factory, entries)
    _load(factory, entries)
    with factory() as session:
        again = sync_catalog_table(session, entries, org_id=ORG_ID, site_id=SITE_ID, actor_id=ACTOR_ID)
        session.commit()
    assert again.created == 0
    assert again.updated == len(entries)


@pytest.mark.skipif(IS_POSTGRES, reason="interleaved uncommitted upserts on one row deadlock on PG")
def test_interleaved_sessions_on_sqlite_keep_one_row(factory):
    """Two sessions upsert the same action from different sites, interleaved, on SQLite.

    This is the SQLite half of the overlap question, guarded by the real database: the row count
    still has to stay at one because the conflict target is (org_id, action). It is skipped on
    PostgreSQL on purpose -- two uncommitted upserts of the same row deadlock there, and the real
    server-side overlap is covered by the threaded test below instead.
    """
    first = _entry("member.phone.view_plain")
    second = _entry("member.phone.view_plain")
    s1, s2 = factory(), factory()
    try:
        sync_catalog_table(s1, [first], org_id=ORG_ID, site_id=SITE_ID, actor_id=ACTOR_ID)
        s1.flush()
        sync_catalog_table(s2, [second], org_id=ORG_ID, site_id=OTHER_SITE, actor_id=ACTOR_ID)
        s2.flush()
        s1.commit()
        s2.commit()
    finally:
        s1.close()
        s2.close()

    with factory() as probe:
        rows = probe.scalars(
            select(AuditCatalog).where(
                AuditCatalog.org_id == ORG_ID,
                AuditCatalog.action == "member.phone.view_plain",
            )
        ).all()
    assert len(rows) == 1
    assert rows[0].site_id == OTHER_SITE, "the later upsert refreshed the row instead of duplicating it"


@pytest.mark.skipif(not IS_POSTGRES, reason="real row-lock overlap needs a server-side database")
def test_concurrent_loads_on_postgres_commit_without_collision(factory):
    """Two real threads load at the same instant; row locks serialise them, upsert wins."""
    entries = load_catalog_from_yaml(YAML_PATH)
    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            barrier.wait(timeout=10)
            _load(factory, entries)
        except BaseException as exc:  # noqa: BLE001 - the test asserts nothing escapes
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert not errors, f"concurrent load raised {errors!r}"
    counts = _row_counts(factory)
    assert len(counts) == len(entries)
    assert all(count == 1 for _, count in counts)
    with factory() as probe:
        assert len(CatalogRepository(probe).list_active(ORG_ID)) == len(entries)
