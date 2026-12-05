"""Property checks: the guard must behave the same for every generated input."""

from __future__ import annotations

import uuid

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import select

from audit_catalog.catalog import CatalogEntry, Sensitivity, parse_catalog_document
from audit_catalog.gate import (
    AuditEvent,
    AuditWriteRequest,
    GuardedWriteService,
    InMemoryAlertSink,
    ReasonRequiredError,
    normalize_reason,
)

from .conftest import ACTOR_ID, ORG_ID, SITE_ID

BLANKS = st.text(alphabet=" \t\n\u3000", min_size=0, max_size=6)

# The database session is intentionally shared across generated inputs: each
# example only reads the catalog and appends, so state does not leak between them.
SHARED = [HealthCheck.function_scoped_fixture]
# NUL is excluded because PostgreSQL text columns reject U+0000 while SQLite accepts it;
# the guard itself does not care, so the property should stay on storable strings.
MESSY_ACTION = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="\x00"),
    min_size=1,
    max_size=40,
)


def _service(session) -> GuardedWriteService:
    return GuardedWriteService(session, org_id=ORG_ID, alert_sink=InMemoryAlertSink())


@given(reason=BLANKS)
@settings(max_examples=30, deadline=None, suppress_health_check=SHARED)
def test_whitespace_only_reason_never_satisfies_the_requirement(session, seeded, reason):
    assert normalize_reason(reason) is None
    with pytest.raises(ReasonRequiredError):
        _service(session).record(
            AuditWriteRequest(
                action="member.org.delete",
                actor_id=ACTOR_ID,
                target_type="member_org",
                target_id="org-demo-0001",
                reason=reason,
                site_id=SITE_ID,
            )
        )
    session.rollback()


@given(action=MESSY_ACTION)
@settings(max_examples=25, deadline=None, suppress_health_check=SHARED)
def test_unknown_action_always_warns_never_raises(session, seeded, action):
    known = {e.action for e in seeded["entries"]}
    service = _service(session)
    decision = service.record(
        AuditWriteRequest(
            action=action,
            actor_id=ACTOR_ID,
            target_type="member_org",
            target_id="org-demo-0001",
            reason="synthetic probe reason",
            site_id=SITE_ID,
        )
    )
    session.commit()
    assert decision.registered is (action in known)
    assert decision.accepted is True
    assert ("unregistered_action" in decision.warnings) is (action not in known)


ACTION_NAME = st.text(alphabet="abcdefghijklmnopqrstuvwxyz._", min_size=1, max_size=20)
LEVEL = st.sampled_from(["普通", "敏感", "高危"])


@given(rows=st.lists(st.tuples(ACTION_NAME, LEVEL, st.booleans(), st.booleans()), min_size=1, max_size=8))
@settings(max_examples=20, deadline=None)
def test_generated_documents_parse_or_fail_loudly(rows):
    """A generated catalog either parses into the same number of entries or raises."""
    from audit_catalog.catalog import CatalogFormatError

    doc = {
        "actions": [
            {
                "action": action,
                "display_name": f"操作 {idx}",
                "module": "生成模块",
                "sensitivity": level,
                "requires_reason": reason,
                "realtime_alert": alert,
            }
            for idx, (action, level, reason, alert) in enumerate(rows)
        ]
    }
    unique = len({r[0] for r in rows})
    if unique != len(rows):
        with pytest.raises(CatalogFormatError):
            parse_catalog_document(doc)
        return
    entries = parse_catalog_document(doc)
    assert len(entries) == len(rows)
    assert {e.action for e in entries} == {r[0] for r in rows}
