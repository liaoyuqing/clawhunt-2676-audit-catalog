"""AC1: the shipped catalog has at least 20 entries with complete fields."""

from __future__ import annotations

import uuid

import pytest
import yaml

from audit_catalog.catalog import (
    REQUIRED_FIELDS,
    CatalogFormatError,
    CatalogRepository,
    Sensitivity,
    load_catalog_from_yaml,
    parse_catalog_document,
    sync_catalog_table,
)

from .conftest import ACTOR_ID, ORG_ID, SITE_ID, YAML_PATH


def _raw_items():
    doc = yaml.safe_load(YAML_PATH.read_text(encoding="utf-8"))
    return doc["actions"]


def test_yaml_has_at_least_twenty_entries():
    entries = load_catalog_from_yaml(YAML_PATH)
    assert len(entries) >= 20, f"catalog only has {len(entries)} entries"
    assert len(entries) == len({e.action for e in entries}), "duplicate action codes"


@pytest.mark.parametrize("item", _raw_items(), ids=[i["action"] for i in _raw_items()])
def test_every_entry_has_complete_fields(item):
    for key in REQUIRED_FIELDS:
        assert key in item, f"{item.get('action')} missing {key}"
    assert isinstance(item["display_name"], str) and item["display_name"].strip()
    assert isinstance(item["module"], str) and item["module"].strip()
    assert item["sensitivity"] in {"普通", "敏感", "高危"}
    assert isinstance(item["requires_reason"], bool)
    assert isinstance(item["realtime_alert"], bool)


def test_named_sensitive_actions_are_covered():
    actions = {e.action for e in load_catalog_from_yaml(YAML_PATH)}
    required = {
        "member.phone.view_plain",
        "data.bulk_export",
        "rbac.permission.grant",
        "member.org.delete",
        "contract.amount.update",
        "pricing.rule.update",
        "account.disable",
        "audit.retention.update",
    }
    assert required <= actions, f"missing: {sorted(required - actions)}"


def test_all_three_levels_and_both_flags_are_used():
    entries = load_catalog_from_yaml(YAML_PATH)
    assert {e.sensitivity for e in entries} == {
        Sensitivity.NORMAL,
        Sensitivity.SENSITIVE,
        Sensitivity.HIGH_RISK,
    }
    assert any(e.requires_reason for e in entries)
    assert any(e.realtime_alert for e in entries)
    assert len({e.module for e in entries}) >= 5


def test_every_high_risk_action_requires_a_reason():
    for entry in load_catalog_from_yaml(YAML_PATH):
        if entry.sensitivity is Sensitivity.HIGH_RISK:
            assert entry.requires_reason, f"{entry.action} is high risk but does not require a reason"


def test_loader_rejects_missing_field():
    doc = {"actions": [{"action": "x.y", "display_name": "某操作", "module": "模块", "sensitivity": "普通"}]}
    with pytest.raises(CatalogFormatError) as exc:
        parse_catalog_document(doc)
    assert "requires_reason" in str(exc.value)


def test_loader_rejects_unknown_level_and_duplicate():
    bad_level = {
        "actions": [
            {
                "action": "x.y",
                "display_name": "某操作",
                "module": "模块",
                "sensitivity": "极高危",
                "requires_reason": False,
                "realtime_alert": False,
            }
        ]
    }
    with pytest.raises(CatalogFormatError):
        parse_catalog_document(bad_level)

    dup = {
        "actions": [
            {
                "action": "x.y",
                "display_name": "某操作",
                "module": "模块",
                "sensitivity": "普通",
                "requires_reason": False,
                "realtime_alert": False,
            }
        ]
        * 2
    }
    with pytest.raises(CatalogFormatError) as exc:
        parse_catalog_document(dup)
    assert "duplicate" in str(exc.value)


def test_yaml_loads_into_table(session, seeded):
    rows = CatalogRepository(session).list_active(ORG_ID)
    assert len(rows) == seeded["result"].total >= 20
    assert seeded["result"].created == len(rows)
    for row in rows:
        assert isinstance(row.id, uuid.UUID)
        assert row.org_id == ORG_ID and row.site_id == SITE_ID
        assert row.created_by == ACTOR_ID
        assert row.deleted_at is None
        assert row.display_name and row.module
        assert isinstance(row.requires_reason, bool)
        assert isinstance(row.realtime_alert, bool)


def test_reload_is_idempotent(session, seeded):
    again = sync_catalog_table(
        session, seeded["entries"], org_id=ORG_ID, site_id=SITE_ID, actor_id=ACTOR_ID
    )
    session.commit()
    assert again.created == 0
    assert again.updated == seeded["result"].total
    assert len(CatalogRepository(session).list_active(ORG_ID)) == seeded["result"].total


def test_removed_action_is_kept_unless_explicitly_deactivated(session, seeded):
    kept = [e for e in seeded["entries"] if e.action != "lead.recycle"]
    result = sync_catalog_table(
        session, kept, org_id=ORG_ID, site_id=SITE_ID, actor_id=ACTOR_ID
    )
    session.commit()
    assert result.deactivated == ()
    assert CatalogRepository(session).get(ORG_ID, "lead.recycle") is not None


def test_removed_action_is_soft_deleted_when_asked(session, seeded):
    kept = [e for e in seeded["entries"] if e.action != "lead.recycle"]
    result = sync_catalog_table(
        session,
        kept,
        org_id=ORG_ID,
        site_id=SITE_ID,
        actor_id=ACTOR_ID,
        deactivate_missing=True,
    )
    session.commit()
    assert result.deactivated == ("lead.recycle",)
    assert CatalogRepository(session).get(ORG_ID, "lead.recycle") is None

