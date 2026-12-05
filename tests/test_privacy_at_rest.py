"""At-rest protection: the two free-text columns are sealed in the database, open in the app."""

from __future__ import annotations

import base64
import uuid

import pytest
from cryptography.exceptions import InvalidTag
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from audit_catalog.catalog import Base
from audit_catalog.gate import AuditEvent, AuditWriteRequest, GuardedWriteService
from audit_catalog.privacy import (
    CIPHERTEXT_PREFIX,
    decrypt_text,
    encrypt_text,
    field_key,
    is_encrypted,
    row_scope,
)

ORG_A = uuid.UUID("11111111-1111-4111-8111-111111111111")
ORG_B = uuid.UUID("99999999-9999-4999-8999-999999999999")
ACTOR = uuid.UUID("33333333-3333-4333-8333-333333333333")
KEY_HEX = "a3" * 32
PII_REASON = "13800001234 客户要求改价"


@pytest.fixture()
def secure(monkeypatch):
    """A private in-memory database and a key, isolated from every other test."""
    monkeypatch.setenv("AUDIT_FIELD_KEY", KEY_HEX)
    eng = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(eng)
    maker = sessionmaker(bind=eng, expire_on_commit=False, future=True)
    yield maker
    eng.dispose()


def _write(session, *, org_id=ORG_A, action="member.phone.view_plain", reason=PII_REASON, target_id="org-demo-0001"):
    service = GuardedWriteService(session, org_id=org_id)
    decision = service.record(
        AuditWriteRequest(
            action=action,
            actor_id=ACTOR,
            target_type="member_org",
            target_id=target_id,
            reason=reason,
        )
    )
    session.commit()
    return decision.event_id


def _raw(session, event_id) -> tuple[str | None, str]:
    session.expire_all()
    row = session.execute(
        text("select reason, target_id from audit_events where id = :i"), {"i": event_id.hex}
    ).one()
    return row[0], row[1]


def test_reason_is_ciphertext_in_raw_sql_but_reads_back_verbatim(secure):
    with secure() as s:
        event_id = _write(s)
        raw_reason, _ = _raw(s, event_id)
        assert raw_reason.startswith(CIPHERTEXT_PREFIX)
        assert "13800001234" not in raw_reason
        assert "客户要求改价" not in raw_reason
        assert s.get(AuditEvent, event_id).reason == PII_REASON


def test_target_id_encrypted_at_rest(secure):
    with secure() as s:
        event_id = _write(s, target_id="org-demo-0001")
        _, raw_target = _raw(s, event_id)
        assert raw_target.startswith(CIPHERTEXT_PREFIX)
        assert "org-demo-0001" not in raw_target
        assert s.get(AuditEvent, event_id).target_id == "org-demo-0001"


def test_without_key_plaintext_and_warns(monkeypatch, caplog):
    monkeypatch.delenv("AUDIT_FIELD_KEY", raising=False)
    from audit_catalog import privacy

    monkeypatch.setattr(privacy, "_warned", False)
    eng = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(eng)
    maker = sessionmaker(bind=eng, expire_on_commit=False, future=True)
    with caplog.at_level("WARNING", logger="audit_catalog.privacy"):
        with maker() as s:
            event_id = _write(s)
            raw_reason, raw_target = _raw(s, event_id)
    assert "field encryption disabled" in caplog.text
    assert raw_reason == PII_REASON
    assert raw_target == "org-demo-0001"
    eng.dispose()


def test_ciphertext_is_bound_to_org_action_column(secure):
    with secure() as s:
        a_id = _write(s, org_id=ORG_A, action="member.phone.view_plain")
        b_id = _write(s, org_id=ORG_B, action="member.org.delete", reason="正常原因", target_id="org-b")
        forged, _ = _raw(s, a_id)
        # Someone with a dump moves A's sealed reason onto B's row: the AAD no longer matches.
        s.execute(
            text("update audit_events set reason = :r where id = :i"), {"r": forged, "i": b_id.hex}
        )
        s.commit()
        s.expire_all()
        with pytest.raises((InvalidTag, ValueError)):
            s.get(AuditEvent, b_id)


def test_legacy_plaintext_rows_still_readable(monkeypatch, secure):
    # Written while encryption was off, read afterwards with a key configured.
    with secure() as s:
        monkeypatch.delenv("AUDIT_FIELD_KEY", raising=False)
        legacy_id = _write(s)
    with secure() as s:
        raw_reason, _ = _raw(s, legacy_id)
        assert raw_reason == PII_REASON
        assert not is_encrypted(raw_reason)
        assert s.get(AuditEvent, legacy_id).reason == PII_REASON


def test_round_trip_helpers_and_key_derivation(monkeypatch):
    monkeypatch.setenv("AUDIT_FIELD_KEY", KEY_HEX)
    assert len(field_key()) == 32
    monkeypatch.setenv("AUDIT_FIELD_KEY", "a short passphrase, not a key")
    assert len(field_key()) == 32, "any string is derived with SHA-256"
    monkeypatch.setenv("AUDIT_FIELD_KEY", base64.urlsafe_b64encode(b"k" * 32).decode())
    assert field_key() == b"k" * 32
    monkeypatch.setenv("AUDIT_FIELD_KEY", KEY_HEX)
    with row_scope(ORG_A, "member.phone.view_plain"):
        sealed = encrypt_text(PII_REASON, column="reason")
        assert sealed.startswith(CIPHERTEXT_PREFIX)
        assert decrypt_text(sealed, column="reason") == PII_REASON
        assert encrypt_text(sealed, column="reason") == sealed, "already sealed stays as is"
        assert encrypt_text(None, column="reason") is None


def test_same_plaintext_yields_different_ciphertext(monkeypatch):
    monkeypatch.setenv("AUDIT_FIELD_KEY", KEY_HEX)
    with row_scope(ORG_A, "member.phone.view_plain"):
        first = encrypt_text(PII_REASON, column="reason")
        second = encrypt_text(PII_REASON, column="reason")
    assert first != second, "a fresh nonce per write keeps equal values unlinkable"
