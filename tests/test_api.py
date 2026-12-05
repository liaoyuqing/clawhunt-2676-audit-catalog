"""HTTP contract: gateway-supplied identity headers plus the guarded write endpoint."""

from __future__ import annotations

import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from audit_catalog.api import create_app
from audit_catalog.gate import AuditEvent

from .conftest import ACTOR_ID, ORG_ID, SITE_ID


_HEADER_NAMES = {"x_org_id": "X-Org-Id", "x_site_id": "X-Site-Id", "x_actor_id": "X-Actor-Id"}


def _headers(**overrides: str | None) -> dict[str, str]:
    """The three trusted headers the upstream gateway injects."""
    headers = {"X-Org-Id": str(ORG_ID), "X-Site-Id": str(SITE_ID), "X-Actor-Id": str(ACTOR_ID)}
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
    assert detail["code"] == "reason_required"
    assert detail["action"] == "member.org.delete"
    assert detail["display_name"] == "删除会员企业"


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
