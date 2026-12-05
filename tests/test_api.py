"""HTTP contract: gateway-supplied identity headers plus the guarded write endpoint."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from audit_catalog.api import create_app
from audit_catalog.gate import AuditEvent

from .conftest import ACTOR_ID, ORG_ID, SITE_ID


GATEWAY_SECRET = "test-gateway-secret"
_HEADER_NAMES = {"x_org_id": "X-Org-Id", "x_site_id": "X-Site-Id", "x_actor_id": "X-Actor-Id"}


@pytest.fixture(autouse=True)
def _gateway_secret(monkeypatch):
    """Endpoints require the gateway secret; an unset secret must deny."""
    monkeypatch.setenv("AUDIT_GATEWAY_SECRET", GATEWAY_SECRET)


def _headers(**overrides: str | None) -> dict[str, str]:
    """The trusted headers the upstream gateway injects, secret included."""
    headers = {
        "X-Org-Id": str(ORG_ID),
        "X-Site-Id": str(SITE_ID),
        "X-Actor-Id": str(ACTOR_ID),
        "X-Gateway-Secret": GATEWAY_SECRET,
    }
    for key, value in overrides.items():
        if value is not None:
            headers[_HEADER_NAMES[key]] = value
    return headers


def _payload(action: str, reason: str | None = None) -> dict:
    """No identity fields: they are not accepted from the body any more."""
    body = {"action": action, "target_type": "member_org", "target_id": "org-demo-0001"}
    if reason is not None:
        body["reason"] = reason
    return body


def _events(factory) -> list[AuditEvent]:
    with factory() as s:
        return list(s.scalars(select(AuditEvent)))


def test_healthz():
    client = TestClient(create_app())
    assert client.get("/healthz").json() == {"status": "ok"}


def test_catalog_endpoint_lists_seeded_rows(factory):
    from audit_catalog.catalog import load_catalog_from_yaml, sync_catalog_table

    from .conftest import YAML_PATH

    with factory() as s:
        sync_catalog_table(
            s,
            load_catalog_from_yaml(YAML_PATH),
            org_id=ORG_ID,
            site_id=SITE_ID,
            actor_id=ACTOR_ID,
        )
        s.commit()

    client = TestClient(create_app(factory))
    resp = client.get("/api/v1/audit/catalog", headers=_headers())
    assert resp.status_code == 200
    rows = resp.json()
    assert len(rows) >= 20
    sample = next(r for r in rows if r["action"] == "member.phone.view_plain")
    assert sample == {
        "action": "member.phone.view_plain",
        "display_name": "查看手机号明文",
        "module": "会员档案",
        "sensitivity": "high_risk",
        "requires_reason": True,
        "realtime_alert": True,
    }


def test_write_unregistered_action_returns_201_with_warning_flag(factory, seeded):
    client = TestClient(create_app(factory))
    resp = client.post("/api/v1/audit/events", json=_payload("legacy.unknown.action"), headers=_headers())
    assert resp.status_code == 201
    body = resp.json()
    assert body["registered"] is False
    assert body["warnings"] == ["unregistered_action"]
    assert body["alert_fired"] is False
    assert body["sensitivity"] is None


def test_write_requires_reason_returns_422(factory, seeded):
    client = TestClient(create_app(factory))
    resp = client.post("/api/v1/audit/events", json=_payload("member.org.delete"), headers=_headers())
    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert detail == {"code": "reason_required", "action": "member.org.delete"}


def test_write_with_reason_returns_201(factory, seeded):
    client = TestClient(create_app(factory))
    resp = client.post(
        "/api/v1/audit/events",
        json=_payload("member.org.delete", reason="会员企业退租，合同已终止"),
        headers=_headers(),
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["registered"] is True
    assert body["alert_fired"] is True
    assert body["sensitivity"] == "high_risk"
    assert body["display_name"] == "删除会员企业"


def test_rejected_write_leaves_the_table_untouched(factory, seeded):
    """A 422 must not create a row, and the next legal write still lands."""
    client = TestClient(create_app(factory))
    rejected = client.post("/api/v1/audit/events", json=_payload("member.org.delete"), headers=_headers())
    assert rejected.status_code == 422
    assert _events(factory) == []

    accepted = client.post(
        "/api/v1/audit/events",
        json=_payload("member.org.delete", reason="会员企业退租，合同已终止"),
        headers=_headers(),
    )
    assert accepted.status_code == 201
    assert len(_events(factory)) == 1


def test_rejected_write_does_not_change_the_event_count(factory, seeded):
    """The listing endpoint sees no extra row after a refusal."""
    client = TestClient(create_app(factory))
    client.post(
        "/api/v1/audit/events",
        json=_payload("member.org.delete", reason="会员企业退租，合同已终止"),
        headers=_headers(),
    )
    before = len(_events(factory))
    client.post("/api/v1/audit/events", json=_payload("member.org.delete"), headers=_headers())
    assert len(_events(factory)) == before


def test_identity_headers_are_persisted_on_the_event(factory, seeded):
    """The event belongs to the org/actor named by the headers."""
    client = TestClient(create_app(factory))
    resp = client.post(
        "/api/v1/audit/events",
        json=_payload("member.org.delete", reason="会员企业退租，合同已终止"),
        headers=_headers(),
    )
    assert resp.status_code == 201
    [event] = _events(factory)
    assert event.org_id == ORG_ID
    assert event.site_id == SITE_ID
    assert event.actor_id == ACTOR_ID
    assert event.created_by == ACTOR_ID


def test_missing_actor_header_returns_401_and_writes_nothing(factory, seeded):
    client = TestClient(create_app(factory))
    headers = _headers()
    del headers["X-Actor-Id"]
    resp = client.post(
        "/api/v1/audit/events",
        json=_payload("member.org.delete", reason="会员企业退租，合同已终止"),
        headers=headers,
    )
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "identity_required"
    assert _events(factory) == []


def test_body_identity_is_ignored_and_cannot_forge_another_org(factory, seeded):
    """A body that lies about org_id/actor_id must not change what is stored."""
    other_org = uuid.UUID("99999999-9999-4999-8999-999999999999")
    payload = _payload("member.org.delete", reason="会员企业退租，合同已终止")
    payload.update({"org_id": str(other_org), "actor_id": str(other_org), "site_id": str(other_org)})
    client = TestClient(create_app(factory))
    resp = client.post("/api/v1/audit/events", json=payload, headers=_headers())
    assert resp.status_code == 201
    [event] = _events(factory)
    assert event.org_id == ORG_ID, "the forged body org_id must be ignored"
    assert event.actor_id == ACTOR_ID, "the forged body actor_id must be ignored"


def test_malformed_identity_header_returns_401(factory, seeded):
    client = TestClient(create_app(factory))
    resp = client.post(
        "/api/v1/audit/events",
        json=_payload("member.org.delete", reason="会员企业退租，合同已终止"),
        headers=_headers(x_org_id="not-a-uuid"),
    )
    assert resp.status_code == 401
    assert resp.json()["detail"] == {"code": "identity_required", "header": "X-Org-Id"}
    assert _events(factory) == []


def test_catalog_endpoint_requires_identity_headers():
    client = TestClient(create_app())
    resp = client.get("/api/v1/audit/catalog")
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "identity_required"


def test_missing_gateway_secret_config_denies_even_with_valid_identity(monkeypatch):
    """An unset AUDIT_GATEWAY_SECRET must fail closed, not open."""
    monkeypatch.delenv("AUDIT_GATEWAY_SECRET", raising=False)
    client = TestClient(create_app())
    resp = client.get("/api/v1/audit/catalog", headers=_headers())
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "gateway_secret_required"


@pytest.mark.parametrize("secret", [None, "", "wrong-secret"])
def test_gateway_secret_mismatch_returns_401(factory, seeded, secret):
    headers = _headers()
    if secret is None:
        del headers["X-Gateway-Secret"]
    else:
        headers["X-Gateway-Secret"] = secret
    client = TestClient(create_app(factory))
    resp = client.post(
        "/api/v1/audit/events",
        json=_payload("member.org.delete", reason="会员企业退租，合同已终止"),
        headers=headers,
    )
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "gateway_secret_required"
    assert _events(factory) == []


def test_gateway_secret_present_returns_201(factory, seeded):
    client = TestClient(create_app(factory))
    resp = client.post(
        "/api/v1/audit/events",
        json=_payload("member.org.delete", reason="会员企业退租，合同已终止"),
        headers=_headers(),
    )
    assert resp.status_code == 201


def test_gateway_secret_list_accepts_any_member(factory, seeded, monkeypatch):
    """AUDIT_GATEWAY_SECRETS is a comma-separated set; any current member is enough."""
    monkeypatch.delenv("AUDIT_GATEWAY_SECRET", raising=False)
    monkeypatch.setenv("AUDIT_GATEWAY_SECRETS", "old-key, current-key ,next-key")
    client = TestClient(create_app(factory))
    for secret in ("old-key", "current-key", "next-key"):
        headers = _headers()
        headers["X-Gateway-Secret"] = secret
        resp = client.get("/api/v1/audit/catalog", headers=headers)
        assert resp.status_code == 200, secret
    stale = _headers()
    stale["X-Gateway-Secret"] = "retired-key"
    assert client.get("/api/v1/audit/catalog", headers=stale).status_code == 401


def test_gateway_secret_rotation_without_restart(factory, seeded, monkeypatch):
    """The key list is read per request: a rotation applies to the next call, no restart."""
    monkeypatch.setenv("AUDIT_GATEWAY_SECRETS", "first-key")
    client = TestClient(create_app(factory))
    first = _headers()
    first["X-Gateway-Secret"] = "first-key"
    assert client.get("/api/v1/audit/catalog", headers=first).status_code == 200

    monkeypatch.setenv("AUDIT_GATEWAY_SECRETS", "second-key,third-key")
    second = _headers()
    second["X-Gateway-Secret"] = "second-key"
    assert client.get("/api/v1/audit/catalog", headers=second).status_code == 200
    assert client.get("/api/v1/audit/catalog", headers=first).status_code == 401, "a retired key dies at once"


def test_gateway_secrets_absent_fails_closed(factory, seeded, monkeypatch):
    monkeypatch.delenv("AUDIT_GATEWAY_SECRET", raising=False)
    monkeypatch.delenv("AUDIT_GATEWAY_SECRETS", raising=False)
    client = TestClient(create_app(factory))
    resp = client.get("/api/v1/audit/catalog", headers=_headers())
    assert resp.status_code == 401
    assert resp.json()["detail"]["code"] == "gateway_secret_required"


def test_strict_mode_unregistered_action_returns_409(factory, seeded, monkeypatch):
    """With AUDIT_STRICT_UNREGISTERED on, an unknown action is refused instead of stored."""
    monkeypatch.setenv("AUDIT_STRICT_UNREGISTERED", "true")
    client = TestClient(create_app(factory))
    resp = client.post("/api/v1/audit/events", json=_payload("legacy.unknown.action"), headers=_headers())
    assert resp.status_code == 409
    assert resp.json()["detail"] == {"code": "unregistered_action", "action": "legacy.unknown.action"}
    assert _events(factory) == []

    ok = client.post("/api/v1/audit/events", json=_payload("audit.log.view"), headers=_headers())
    assert ok.status_code == 201, "a registered action still goes through in strict mode"
    assert len(_events(factory)) == 1
