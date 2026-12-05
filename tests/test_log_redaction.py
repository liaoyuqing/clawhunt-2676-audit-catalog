"""Log hygiene: a refused or unregistered write must not leak operator free text or PII."""

from __future__ import annotations

import logging

import pytest

from audit_catalog.gate import (
    AuditWriteRequest,
    GuardedWriteService,
    InMemoryAlertSink,
    ReasonRequiredError,
    reason_for_log,
    safe_repr,
)

from .conftest import ACTOR_ID, ORG_ID, SITE_ID

GATE_LOGGER = "audit_catalog.gate"

# Representative PII an operator might paste into a free-text reason.
PHONE = "13800001234"
EMAIL = "a@b.com"
ID_CARD = "110101199003071234"
SECRET_REASON = f"客服核对 {PHONE} / {EMAIL} / {ID_CARD}"


def _request(action: str, reason: str | None = None) -> AuditWriteRequest:
    return AuditWriteRequest(
        action=action,
        actor_id=ACTOR_ID,
        target_type="member_org",
        target_id="org-demo-0001",
        reason=reason,
        site_id=SITE_ID,
    )


def _service(session) -> GuardedWriteService:
    return GuardedWriteService(session, org_id=ORG_ID, alert_sink=InMemoryAlertSink())


def _warnings(caplog) -> str:
    return " | ".join(r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING)


def test_operator_text_never_reaches_the_log(session, seeded, caplog):
    """Neither the accepted path (INFO alert line) nor the rejected one may echo free text.

    The accepted write carries a reason full of PII; the rejected one carries a blank reason.
    Across both, no log line may contain the pasted phone number, mailbox or id card.
    """
    service = _service(session)
    with caplog.at_level(logging.DEBUG, logger=GATE_LOGGER):
        service.record(_request("member.phone.view_plain", reason=SECRET_REASON))
        with pytest.raises(ReasonRequiredError):
            service.record(_request("member.phone.view_plain", reason="   "))

    text = caplog.text
    for needle in (PHONE, EMAIL, ID_CARD, SECRET_REASON):
        assert needle not in text, f"log leaked PII: {needle}"
    assert "rejected audit write" in text, "the rejection line itself is not suppressed"


def test_unregistered_warning_still_names_the_action(session, seeded, caplog):
    """Redaction must not gut the warning: the action name is the useful part."""
    service = _service(session)
    with caplog.at_level(logging.WARNING, logger=GATE_LOGGER):
        service.record(_request("legacy.unknown.action", reason=SECRET_REASON))
    session.commit()

    text = _warnings(caplog)
    assert "legacy.unknown.action" in text
    assert "not registered in audit_catalog" in text
    assert PHONE not in text
    assert SECRET_REASON not in text


@pytest.mark.parametrize("blank", [None, "", "   "])
def test_reason_absent_is_logged_as_none(session, seeded, caplog, blank):
    service = _service(session)
    with caplog.at_level(logging.WARNING, logger=GATE_LOGGER):
        with pytest.raises(ReasonRequiredError):
            service.record(_request("member.phone.view_plain", reason=blank))
    assert "reason=None" in caplog.text, "a blank reason is normalised to None before logging"


def test_reason_for_log_keeps_only_length_and_a_two_char_prefix():
    rendered = reason_for_log(SECRET_REASON)
    assert PHONE not in rendered
    assert EMAIL not in rendered
    assert f"len={len(SECRET_REASON)}" in rendered
    assert rendered.startswith("'客服'..")
    assert reason_for_log(None) == "None"


def test_safe_repr_drops_the_value_entirely_by_default():
    """Default rendering is length-only: no prefix, no value."""
    rendered = safe_repr(PHONE)
    assert PHONE not in rendered
    assert "len=11" in rendered
    assert "<redacted>" in rendered


def test_target_value_is_never_logged(session, seeded, caplog):
    """Target ids can be PII too, so they stay out of the log entirely."""
    service = _service(session)
    with caplog.at_level(logging.WARNING, logger=GATE_LOGGER):
        service.record(
            AuditWriteRequest(
                action="legacy.unknown.action",
                actor_id=ACTOR_ID,
                target_type="member",
                target_id=PHONE,
                site_id=SITE_ID,
            )
        )
    session.commit()
    assert PHONE not in caplog.text


def test_rejection_log_line_is_stable(session, seeded, caplog):
    """One predictable line shape, so operators can alert on it."""
    service = _service(session)
    with caplog.at_level(logging.WARNING, logger=GATE_LOGGER):
        with pytest.raises(ReasonRequiredError):
            service.record(_request("member.phone.view_plain"))
    [record] = [r for r in caplog.records if "rejected audit write" in r.getMessage()]
    message = record.getMessage()
    assert message.startswith("rejected audit write for 'member.phone.view_plain'")
    assert "reason is required but missing" in message
    assert "reason=None" in message
