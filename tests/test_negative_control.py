"""Reverse controls: prove the guard reacts to catalog data, not to hardcoded rules."""

from __future__ import annotations

import dataclasses

from sqlalchemy import select

from audit_catalog.catalog import CatalogRepository, sync_catalog_table
from audit_catalog.gate import AuditEvent, AuditWriteRequest, GuardedWriteService, InMemoryAlertSink

from .conftest import ACTOR_ID, ORG_ID, SITE_ID


def _request(action: str, reason: str | None = None) -> AuditWriteRequest:
    return AuditWriteRequest(
        action=action,
        actor_id=ACTOR_ID,
        target_type="member_org",
        target_id="org-demo-0001",
        reason=reason,
        site_id=SITE_ID,
    )


def test_disabling_requires_reason_makes_the_same_write_pass(session, seeded):
    """Control for AC3: flip the flag in the catalog and the rejection disappears."""
    entry = next(e for e in seeded["entries"] if e.action == "member.org.delete")
    relaxed = dataclasses.replace(entry, requires_reason=False)
    sync_catalog_table(
        session, [relaxed], org_id=ORG_ID, site_id=SITE_ID, actor_id=ACTOR_ID
    )
    session.commit()
    assert CatalogRepository(session).get(ORG_ID, "member.org.delete").requires_reason is False

    service = GuardedWriteService(session, org_id=ORG_ID, alert_sink=InMemoryAlertSink())
    decision = service.record(_request("member.org.delete"))
    session.commit()
    assert decision.accepted is True
    assert len(session.scalars(select(AuditEvent)).all()) == 1


def test_registering_an_action_silences_the_warning(session, seeded, caplog):
    """Control for AC2: the very same action stops warning once it is registered."""
    import logging

    from audit_catalog.catalog import CatalogEntry, Sensitivity

    new_entry = CatalogEntry(
        action="legacy.unknown.action",
        display_name="历史遗留操作",
        module="数据中台",
        sensitivity=Sensitivity.SENSITIVE,
        requires_reason=False,
        realtime_alert=False,
    )
    sync_catalog_table(
        session, [new_entry], org_id=ORG_ID, site_id=SITE_ID, actor_id=ACTOR_ID,
        deactivate_missing=False,
    )
    session.commit()

    service = GuardedWriteService(session, org_id=ORG_ID, alert_sink=InMemoryAlertSink())
    with caplog.at_level(logging.WARNING, logger="audit_catalog.gate"):
        decision = service.record(_request("legacy.unknown.action"))
    session.commit()
    assert decision.registered is True
    assert decision.warnings == ()
    assert not [r for r in caplog.records if "not registered" in r.getMessage()]


def test_soft_deleted_catalog_row_falls_back_to_unregistered(session, seeded, caplog):
    """A soft-deleted entry is not a valid registration any more."""
    import logging

    row = CatalogRepository(session).get(ORG_ID, "audit.log.view")
    from datetime import datetime, timezone

    row.deleted_at = datetime.now(timezone.utc)
    session.commit()

    service = GuardedWriteService(session, org_id=ORG_ID, alert_sink=InMemoryAlertSink())
    with caplog.at_level(logging.WARNING, logger="audit_catalog.gate"):
        decision = service.record(_request("audit.log.view"))
    session.commit()
    assert decision.registered is False
    assert "unregistered_action" in decision.warnings
