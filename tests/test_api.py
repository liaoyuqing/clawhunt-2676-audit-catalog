"""HTTP contract of the guarded write endpoint and the catalog listing."""

from __future__ import annotations

from fastapi.testclient import TestClient

from audit_catalog.api import create_app

from .conftest import ACTOR_ID, ORG_ID, SITE_ID


def _payload(action: str, reason: str | None = None) -> dict:
    body = {
        "org_id": str(ORG_ID),
        "site_id": str(SITE_ID),
        "action": action,
        "actor_id": str(ACTOR_ID),
        "target_type": "member_org",
        "target_id": "org-demo-0001",
    }
    if reason is not None:
        body["reason"] = reason
    return body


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
    resp = client.get("/api/v1/audit/catalog", params={"org_id": str(ORG_ID)})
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
    resp = client.post("/api/v1/audit/events", json=_payload("legacy.unknown.action"))
    assert resp.status_code == 201
    body = resp.json()
    assert body["registered"] is False
    assert body["warnings"] == ["unregistered_action"]
    assert body["alert_fired"] is False
    assert body["sensitivity"] is None


def test_write_requires_reason_returns_422(factory, seeded):
    client = TestClient(create_app(factory))
    resp = client.post("/api/v1/audit/events", json=_payload("member.org.delete"))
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
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["registered"] is True
    assert body["alert_fired"] is True
    assert body["sensitivity"] == "high_risk"
    assert body["display_name"] == "删除会员企业"

