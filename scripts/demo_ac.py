"""Produce the AC evidence logs by exercising the real code paths."""

from __future__ import annotations

import logging
import os
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from audit_catalog.catalog import Base, CatalogRepository, load_catalog_from_yaml, sync_catalog_table
from audit_catalog.gate import (
    AuditEvent,
    AuditWriteRequest,
    GuardedWriteService,
    InMemoryAlertSink,
    ReasonRequiredError,
)

ORG = uuid.UUID("11111111-1111-4111-8111-111111111111")
SITE = uuid.UUID("22222222-2222-4222-8222-222222222222")
ACTOR = uuid.UUID("33333333-3333-4333-8333-333333333333")
YAML = Path(__file__).resolve().parents[1] / "audit_catalog" / "catalog.yaml"


def request(action: str, reason: str | None = None) -> AuditWriteRequest:
    return AuditWriteRequest(
        action=action,
        actor_id=ACTOR,
        target_type="member_org",
        target_id="org-demo-0001",
        reason=reason,
        site_id=SITE,
    )


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s %(name)s %(message)s",
        stream=sys.stdout,
    )
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    maker = sessionmaker(bind=engine, expire_on_commit=False, future=True)
    entries = load_catalog_from_yaml(YAML)

    with maker() as s:
        loaded = sync_catalog_table(s, entries, org_id=ORG, site_id=SITE, actor_id=ACTOR)
        s.commit()
        rows = CatalogRepository(s).list_active(ORG)

    print("== AC1 ==")
    print(f"catalog_entries={len(rows)} required_min=20 pass={len(rows) >= 20}")
    print(f"modules={len({r.module for r in rows})} created={loaded.created}")
    for r in rows[:3]:
        print(f"  {r.action} | {r.display_name} | {r.module} | {r.sensitivity.value} | reason={r.requires_reason} | alert={r.realtime_alert}")

    sink = InMemoryAlertSink()
    with maker() as s:
        service = GuardedWriteService(s, org_id=ORG, alert_sink=sink)
        print("== AC2 ==")
        decision = service.record(request("legacy.unknown.action"))
        s.commit()
        print(f"action={decision.action} accepted={decision.accepted} registered={decision.registered} warnings={decision.warnings}")
        print(f"unregistered_alert={'unregistered_action' in [x.get('kind') for x in sink.sent]}")

        print("== AC3 ==")
        try:
            service.record(request("member.phone.view_plain"))
        except ReasonRequiredError as exc:
            s.rollback()
            print(f"rejected code={exc.code} action={exc.action} message={exc}")
        events = s.scalars(select(AuditEvent)).all()
        print(f"persisted_events={len(events)} rejected_persisted={len(events) != 1}")
        short = service.record(request("member.phone.view_plain", reason="查"))
        s.commit()
        print(f"short_reason_accepted={short.accepted} reason_stored={s.get(AuditEvent, short.event_id).reason!r}")

        print("== redaction ==")
        captured: list[str] = []

        class _Grab(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                captured.append(record.getMessage())

        grab = _Grab(level=logging.DEBUG)
        logging.getLogger("audit_catalog.gate").addHandler(grab)
        try:
            service.record(request("legacy.unknown.action", reason="客服核对 13800001234 a@b.com"))
            try:
                service.record(request("member.phone.view_plain", reason="   "))
            except ReasonRequiredError:
                pass
        finally:
            logging.getLogger("audit_catalog.gate").removeHandler(grab)
        joined = " | ".join(captured)
        print(f"log lines={len(captured)} leaked_phone={'13800001234' in joined} leaked_mail={'a@b.com' in joined}")
        print(f"rejection_line_names_action={'rejected audit write for' in joined and 'member.phone.view_plain' in joined}")

        print("== upsert ==")
        from sqlalchemy.dialects import sqlite as sqlite_dialect

        from audit_catalog.catalog import CONFLICT_COLUMNS, _upsert_statement

        probe = _upsert_statement(s)
        sql = str(
            probe.values(
                id=uuid.uuid4(), org_id=ORG, site_id=SITE, action="member.phone.view_plain",
                display_name="查看手机号明文", module="会员档案", sensitivity=rows[0].sensitivity,
                requires_reason=True, realtime_alert=True, created_at=rows[0].created_at,
                created_by=ACTOR, updated_at=rows[0].updated_at, deleted_at=None,
            ).on_conflict_do_update(index_elements=list(CONFLICT_COLUMNS), set_={"site_id": SITE})
            .compile(dialect=sqlite_dialect.dialect())
        )
        target = sql.split("ON CONFLICT", 1)[1].split("DO UPDATE", 1)[0].strip()
        print(f"conflict_columns={CONFLICT_COLUMNS} rendered_target={target!r} site_id_in_target={'site_id' in target}")

        print("== privacy ==")
        # A throwaway key, set in-process: the demo must not depend on a secret being configured.
        os.environ["AUDIT_FIELD_KEY"] = "9f" * 32
        sealed = service.record(request("member.phone.view_plain", reason="13800001234 客户要求改价"))
        s.commit()
        raw_reason, raw_target = s.execute(
            text("select reason, target_id from audit_events where id = :i"), {"i": sealed.event_id.hex}
        ).one()
        opened = s.get(AuditEvent, sealed.event_id)
        print(f"at_rest_prefix={raw_reason[:7]!r} plain_leaked={'13800001234' in raw_reason} target_leaked={'org-demo-0001' in raw_target}")
        print(f"read_back_verbatim={opened.reason == '13800001234 客户要求改价'} target_read_back={opened.target_id!r}")
        del os.environ["AUDIT_FIELD_KEY"]

        print("== sync safety ==")
        keep_default = sync_catalog_table(
            s, entries[:-1], org_id=ORG, site_id=SITE, actor_id=ACTOR
        )
        s.commit()
        print(f"default deactivated={len(keep_default.deactivated)} rows_kept={len(CatalogRepository(s).list_active(ORG))}")
        asked = sync_catalog_table(
            s, entries[:-1], org_id=ORG, site_id=SITE, actor_id=ACTOR, deactivate_missing=True
        )
        s.commit()
        print(f"explicit opt-in deactivated={list(asked.deactivated)} rows_left={len(CatalogRepository(s).list_active(ORG))}")

        print("== alerts ==")
        hot = service.record(request("contract.amount.update", reason="客户合同补充协议调整金额"))
        quiet = service.record(request("audit.log.view"))
        s.commit()
        print(f"high_risk alert_fired={hot.alert_fired} normal alert_fired={quiet.alert_fired} sink={len(sink.sent)}")
        print(f"total_events={len(s.scalars(select(AuditEvent)).all())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
