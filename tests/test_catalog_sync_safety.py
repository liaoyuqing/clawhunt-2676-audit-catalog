"""Safety of catalog sync: soft-delete is opt-in, reported first, and all-or-nothing."""

from __future__ import annotations

import logging

import pytest

from audit_catalog import catalog
from audit_catalog.catalog import (
    CatalogEntry,
    CatalogRepository,
    Sensitivity,
    sync_catalog_table,
)

from .conftest import ACTOR_ID, ORG_ID, SITE_ID

LOGGER = "audit_catalog.catalog"


def _entry(action: str, *, display_name: str | None = None) -> CatalogEntry:
    return CatalogEntry(
        action=action,
        display_name=display_name if display_name is not None else f"name-{action}",
        module="members",
        sensitivity=Sensitivity.SENSITIVE,
        requires_reason=False,
        realtime_alert=False,
    )


def _sync(session, entries, **kwargs):
    return sync_catalog_table(
        session, entries, org_id=ORG_ID, site_id=SITE_ID, actor_id=ACTOR_ID, **kwargs
    )


def _active(session) -> list[str]:
    return [row.action for row in CatalogRepository(session).list_active(ORG_ID)]


def test_missing_rows_are_kept_by_default(session):
    _sync(session, [_entry("a.keep"), _entry("b.absent")]);
    session.commit()

    result = _sync(session, [_entry("a.keep")])
    session.commit()

    assert result.deactivated == ()
    assert _active(session) == ["a.keep", "b.absent"]
    assert CatalogRepository(session).get(ORG_ID, "b.absent") is not None


def test_deactivate_missing_true_soft_deletes_and_reports(session, caplog):
    _sync(session, [_entry("a.keep"), _entry("b.absent")]);
    session.commit()

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        result = _sync(session, [_entry("a.keep")], deactivate_missing=True)
    session.commit()

    assert result.deactivated == ("b.absent",)
    assert _active(session) == ["a.keep"]
    assert "deactivating 1 catalog rows not present in YAML" in caplog.text
    assert "b.absent" in caplog.text
    assert CatalogRepository(session).get(ORG_ID, "b.absent") is None


def test_sync_rolls_back_as_a_whole_on_error(session, monkeypatch):
    """A failure part-way through the batch must not leave a half-loaded catalog."""
    _sync(session, [_entry("a.keep")])
    session.commit()
    before = _active(session)

    real_utcnow = catalog._utcnow
    calls = {"n": 0}
    partial = {}

    def flaky_utcnow():
        calls["n"] += 1
        if calls["n"] > 3:  # three stamps per row: the second row never completes
            partial["written"] = _active(session)
            raise RuntimeError("simulated failure part-way through the batch")
        return real_utcnow()

    monkeypatch.setattr(catalog, "_utcnow", flaky_utcnow)
    with pytest.raises(RuntimeError):
        _sync(session, [_entry("d.new"), _entry("e.new")])
    session.rollback()

    assert "d.new" in partial["written"], "the first row must have been written before the failure"
    assert _active(session) == before
    assert "d.new" not in _active(session)


def test_deactivate_reports_before_deleting(session):
    _sync(session, [_entry("a.keep"), _entry("b.absent")]);
    session.commit()

    seen: list[list[str]] = []

    class Snapshot(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            seen.append(_active(session))

    handler = Snapshot()
    logger = logging.getLogger(LOGGER)
    logger.addHandler(handler)
    try:
        result = _sync(session, [_entry("a.keep")], deactivate_missing=True)
    finally:
        logger.removeHandler(handler)
    session.commit()

    assert result.deactivated == ("b.absent",)
    assert seen and "b.absent" in seen[0], "the warning must fire while the row is still active"
    assert _active(session) == ["a.keep"]
