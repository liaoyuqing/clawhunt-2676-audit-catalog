"""The conflict target is (org_id, action) on both dialects -- site_id is an ordinary column."""

from __future__ import annotations

import re
import uuid

import pytest
import sqlalchemy as sa
from sqlalchemy import func, select
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError

from audit_catalog.catalog import (
    CONFLICT_COLUMNS,
    AuditCatalog,
    CatalogEntry,
    Sensitivity,
    _upsert_statement,
    load_catalog_from_yaml,
    sync_catalog_table,
)

from .conftest import ACTOR_ID, ORG_ID, SITE_ID, YAML_PATH

OTHER_SITE = uuid.UUID("44444444-4444-4444-8444-444444444444")
CONFLICT_RE = re.compile(r"ON\s+CONFLICT\s*\(\s*org_id\s*,\s*action\s*\)", re.IGNORECASE)


def _entry(action: str = "member.phone.view_plain") -> CatalogEntry:
    return CatalogEntry(
        action=action,
        display_name="查看手机号明文",
        module="会员档案",
        sensitivity=Sensitivity.HIGH_RISK,
        requires_reason=True,
        realtime_alert=True,
    )


def _compiled_upsert(session, **overrides) -> str:
    """Compile the real upsert for the session's dialect with the same values sync uses."""
    values = dict(
        id=uuid.uuid4(), org_id=ORG_ID, site_id=SITE_ID, action="member.phone.view_plain",
        display_name="查看手机号明文", module="会员档案", sensitivity=Sensitivity.HIGH_RISK,
        requires_reason=True, realtime_alert=True,
        created_at=sa.func.now(), created_by=ACTOR_ID, updated_at=sa.func.now(), deleted_at=None,
    )
    values.update(overrides)
    statement = _upsert_statement(session)
    return str(statement.values(**values).on_conflict_do_update(
        index_elements=list(CONFLICT_COLUMNS),
        set_={"site_id": SITE_ID, "display_name": "查看手机号明文"},
    ).compile(dialect=session.get_bind().dialect))


def _row_count(session) -> int:
    return session.scalar(select(func.count()).select_from(AuditCatalog).where(AuditCatalog.org_id == ORG_ID))


def test_sqlite_conflict_target_is_org_and_action(session):
    """SQLite only accepts an explicit target; it must be the unique index, not site_id."""
    sql = _compiled_upsert(session)
    assert CONFLICT_RE.search(sql), sql
    target = sql.split("ON CONFLICT", 1)[1].split("DO UPDATE", 1)[0]
    assert "site_id" not in target.lower(), f"site_id must not be a conflict target: {target!r}"


def test_postgres_compiles_to_the_same_explicit_target():
    statement = pg_insert(AuditCatalog).values(
        id=uuid.uuid4(), org_id=ORG_ID, site_id=SITE_ID, action="member.phone.view_plain",
        display_name="查看手机号明文", module="会员档案", sensitivity=Sensitivity.HIGH_RISK,
        requires_reason=True, realtime_alert=True,
        created_at=sa.func.now(), created_by=ACTOR_ID, updated_at=sa.func.now(), deleted_at=None,
    ).on_conflict_do_update(index_elements=list(CONFLICT_COLUMNS), set_={"site_id": SITE_ID})
    sql = str(statement.compile(dialect=postgresql.dialect()))
    assert CONFLICT_RE.search(sql), sql
    assert CONFLICT_COLUMNS == ("org_id", "action")


def test_row_with_other_site_id_is_absorbed_by_same_org_action(session):
    """Same (org_id, action), different site_id: the row is updated, never duplicated."""
    sync_catalog_table(session, [_entry()], org_id=ORG_ID, site_id=SITE_ID, actor_id=ACTOR_ID)
    session.commit()
    assert _row_count(session) == 1

    sync_catalog_table(session, [_entry()], org_id=ORG_ID, site_id=OTHER_SITE, actor_id=ACTOR_ID)
    session.commit()  # no IntegrityError: the conflict target ignores site_id

    assert _row_count(session) == 1
    row = session.scalars(select(AuditCatalog)).one()
    assert row.site_id == OTHER_SITE, "DO UPDATE refreshes site_id instead of inserting a second row"


def test_audit_catalog_has_site_id_column_and_org_action_unique_index(engine):
    """Pins the disputed facts as executable assertions: site_id exists, the index is (org_id, action)."""
    inspector = sa.inspect(engine)
    columns = {column["name"] for column in inspector.get_columns("audit_catalog")}
    assert "site_id" in columns
    assert {"id", "org_id", "site_id", "action", "deleted_at"} <= columns

    unique = [index for index in inspector.get_indexes("audit_catalog") if index.get("unique")]
    unique += [
        {"name": c["name"], "column_names": c["column_names"]}
        for c in inspector.get_unique_constraints("audit_catalog")
    ]
    targets = [tuple(index["column_names"]) for index in unique]
    assert ("org_id", "action") in targets, targets
    assert all("site_id" not in target for target in targets), targets


def test_back_to_back_loads_on_sqlite_never_raise(factory):
    """The shipped YAML, loaded twice on a real SQLite database, keeps one row per action."""
    entries = load_catalog_from_yaml(YAML_PATH)
    for _ in range(2):
        with factory() as s:
            sync_catalog_table(s, entries, org_id=ORG_ID, site_id=SITE_ID, actor_id=ACTOR_ID)
            s.commit()
    with factory() as probe:
        counts = probe.execute(
            select(AuditCatalog.action, func.count())
            .where(AuditCatalog.org_id == ORG_ID)
            .group_by(AuditCatalog.action)
        ).all()
    assert len(counts) == len(entries)
    assert all(count == 1 for _, count in counts)


def test_plain_insert_without_conflict_target_still_violates_on_sqlite(session):
    """Negative control: the uniqueness really is enforced, so the upsert is what avoids the error."""
    sync_catalog_table(session, [_entry()], org_id=ORG_ID, site_id=SITE_ID, actor_id=ACTOR_ID)
    session.commit()
    with pytest.raises(IntegrityError):
        session.execute(sa.insert(AuditCatalog).values(
            id=uuid.uuid4(), org_id=ORG_ID, site_id=OTHER_SITE, action="member.phone.view_plain",
            display_name="dup", module="会员档案", sensitivity=Sensitivity.HIGH_RISK,
            requires_reason=True, realtime_alert=True,
            created_at=sa.func.now(), created_by=ACTOR_ID, updated_at=sa.func.now(), deleted_at=None,
        ))
        session.flush()
    session.rollback()

