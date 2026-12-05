"""AC2 (unregistered action warns) and AC3 (missing reason is rejected)."""

from __future__ import annotations

import logging
import uuid

import pytest
from sqlalchemy import select

from audit_catalog.gate import (
    AuditEvent,
    AuditWriteRequest,
    GuardedWriteService,
    InMemoryAlertSink,
    ReasonRequiredError,
    UnregisteredActionError,
)

from .conftest import ACTOR_ID, ORG_ID, SITE_ID

LOGGER = "audit_catalog.gate"


def _request(action: str, reason: str | None = None) -> AuditWriteRequest:
    return AuditWriteRequest(
        action=action,
        actor_id=ACTOR_ID,
        target_type="member_org",
        target_id="org-demo-0001",
        reason=reason,
        site_id=SITE_ID,
    )


def _service(session, sink=None) -> GuardedWriteService:
    return GuardedWriteService(session, org_id=ORG_ID, alert_sink=sink or InMemoryAlertSink())


def _events(session):
    return session.scalars(select(AuditEvent)).all()


# ---------------------------------------------------------------- AC2


def test_unregistered_action_emits_warning_log(session, seeded, caplog):
    service = _service(session)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        decision = service.record(_request("legacy.unknown.action"))
    session.commit()

    assert decision.accepted is True
    assert decision.registered is False
    assert "unregistered_action" in decision.warnings
    records = [r for r in caplog.records if r.name == LOGGER and r.levelno == logging.WARNING]
    assert records, "no WARNING record was emitted for the unregistered action"
    joined = " | ".join(r.getMessage() for r in records)
    assert "legacy.unknown.action" in joined
    assert "not registered in audit_catalog" in joined


def test_unregistered_write_is_still_persisted_and_flagged(session, seeded):
    service = _service(session)
    decision = service.record(_request("legacy.unknown.action"))
    session.commit()

    rows = _events(session)
    assert len(rows) == 1
    assert rows[0].action == "legacy.unknown.action"
    assert rows[0].registered is False
    assert rows[0].alert_fired is False
    assert decision.event_id == rows[0].id


def test_registered_action_logs_no_unregistered_warning(session, seeded, caplog):
    service = _service(session)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        decision = service.record(_request("audit.log.view"))
    session.commit()

    assert decision.registered is True
    assert decision.warnings == ()
    assert not [r for r in caplog.records if "not registered" in r.getMessage()]


def test_unregistered_action_warns_and_is_recorded_everywhere(session, seeded, caplog):
    """AC2 keeps the write, but it is visible in the response, the log and the alert channel."""
    sink = InMemoryAlertSink()
    service = _service(session, sink=sink)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        decision = service.record(_request("legacy.unknown.action"))
    session.commit()

    assert decision.accepted is True
    assert decision.registered is False
    assert decision.warnings == ("unregistered_action",)
    assert [entry["kind"] for entry in sink.sent] == ["unregistered_action"]
    assert sink.sent[0]["action"] == "legacy.unknown.action"
    assert len(_events(session)) == 1


def test_unregistered_alert_fires_even_when_catalog_row_missing(session):
    """No catalog row means no realtime_alert flag -- the unregistered alert must not depend on it."""
    sink = InMemoryAlertSink()
    service = _service(session, sink=sink)
    decision = service.record(_request("never.registered.at.all"))
    session.commit()
    assert decision.alert_fired is False, "the catalog flag stays false, the alert still goes out"
    assert sink.sent and sink.sent[0]["kind"] == "unregistered_action"


def test_unregistered_action_rejected_in_strict_mode(session, seeded, monkeypatch, caplog):
    """Opt-in strict mode turns the warning path into a refusal, and the refusal leaves nothing."""
    monkeypatch.setenv("AUDIT_STRICT_UNREGISTERED", "1")
    service = _service(session)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        with pytest.raises(UnregisteredActionError) as exc:
            service.record(_request("legacy.unknown.action"))

    assert exc.value.code == "unregistered_action"
    assert _events(session) == [], "strict mode must not persist the event"
    assert any("not registered in audit_catalog" in r.getMessage() for r in caplog.records)

    decision = service.record(_request("audit.log.view"))
    session.commit()
    assert decision.accepted is True, "the session is still usable after the refusal"


def test_unregistered_action_with_reason_still_warns(session, seeded, caplog):
    """A reason does not make an unknown action legitimate; it is still a warning path."""
    service = _service(session)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        decision = service.record(_request("legacy.unknown.action", reason="排查历史订单"))
    session.commit()
    assert decision.registered is False
    assert any("not registered in audit_catalog" in r.getMessage() for r in caplog.records)


# ---------------------------------------------------------------- AC3


def test_missing_reason_is_rejected_and_not_persisted(session, seeded, caplog):
    service = _service(session)
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        with pytest.raises(ReasonRequiredError) as exc:
            service.record(_request("member.phone.view_plain"))

    assert exc.value.action == "member.phone.view_plain"
    assert exc.value.code == "reason_required"
    assert "requires a reason" in str(exc.value)
    # The service rolls its own session back, so no manual rollback is needed by the caller.
    assert _events(session) == [], "rejected write must not persist an audit event"
    assert any("reason is required but missing" in r.getMessage() for r in caplog.records)


def test_rejection_leaves_the_session_reusable(session, seeded):
    """A refusal is undone inside the service: the same session keeps working afterwards."""
    service = _service(session)
    with pytest.raises(ReasonRequiredError):
        service.record(_request("member.phone.view_plain"))
    assert _events(session) == []

    decision = service.record(_request("member.phone.view_plain", reason="客服核对会员来电"))
    session.commit()
    assert decision.accepted is True
    [event] = _events(session)
    assert event.reason == "客服核对会员来电"


@pytest.mark.parametrize("blank", [None, "", "   ", "\t\n"])
def test_blank_reason_counts_as_missing(session, seeded, blank):
    service = _service(session)
    with pytest.raises(ReasonRequiredError):
        service.record(_request("contract.amount.update", reason=blank))
    assert _events(session) == []


@pytest.mark.parametrize("reason", ["改", "改价", "改价格"])
def test_short_but_present_reason_is_accepted(session, seeded, reason):
    """AC3 rejects *missing* reasons only: a present one-character reason is valid."""
    service = _service(session)
    decision = service.record(_request("contract.amount.update", reason=reason))
    session.commit()
    assert decision.accepted is True
    assert decision.registered is True
    [event] = _events(session)
    assert event.reason == reason


def test_action_not_requiring_reason_accepts_none(session, seeded):
    service = _service(session, sink=InMemoryAlertSink())
    decision = service.record(_request("audit.log.view"))
    session.commit()
    assert decision.accepted is True
    assert decision.registered is True
    row = _events(session)[0]
    assert row.reason is None, "optional reason stays empty rather than being invented"
    assert row.alert_fired is False


def test_reason_is_trimmed_before_persisting(session, seeded):
    service = _service(session)
    service.record(_request("member.phone.view_plain", reason="  客服核对会员来电  "))
    session.commit()
    assert _events(session)[0].reason == "客服核对会员来电"


# ---------------------------------------------------------------- alerts


def test_realtime_alert_fires_only_for_flagged_actions(session, seeded):
    sink = InMemoryAlertSink()
    service = _service(session, sink=sink)

    hot = service.record(_request("member.org.delete", reason="会员企业退租确认"))
    cold = service.record(_request("account.disable", reason="离职回收账号"))
    quiet = service.record(_request("audit.log.view"))
    session.commit()

    assert hot.alert_fired is True
    assert cold.alert_fired is False
    assert quiet.alert_fired is False
    assert [s["action"] for s in sink.sent] == ["member.org.delete"]
    assert sink.sent[0]["display_name"] == "删除会员企业"


def test_alert_flag_is_persisted_on_the_event(session, seeded):
    sink = InMemoryAlertSink()
    service = _service(session, sink=sink)
    service.record(_request("pricing.rule.update", reason="季度价格调整评审通过"))
    session.commit()
    row = _events(session)[0]
    assert row.alert_fired is True
    assert row.registered is True

