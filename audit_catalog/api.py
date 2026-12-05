"""FastAPI surface: catalog listing plus the guarded audit-write endpoint."""

from __future__ import annotations

import os
import uuid
from contextlib import contextmanager

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from audit_catalog.catalog import Base, CatalogRepository
from audit_catalog.gate import (
    AuditRejected,
    AuditWriteRequest,
    GuardedWriteService,
    InMemoryAlertSink,
    ReasonRequiredError,
)

ALERT_SINK = InMemoryAlertSink()


class AuditWriteIn(BaseModel):
    org_id: uuid.UUID
    site_id: uuid.UUID
    action: str = Field(min_length=1, max_length=120)
    actor_id: uuid.UUID
    target_type: str = Field(min_length=1, max_length=60)
    target_id: str = Field(min_length=1, max_length=120)
    reason: str | None = None


class AuditWriteOut(BaseModel):
    accepted: bool
    registered: bool
    alert_fired: bool
    sensitivity: str | None
    display_name: str | None
    warnings: list[str]
    event_id: uuid.UUID


def _engine():
    url = os.environ.get("AUDIT_DATABASE_URL", "sqlite+pysqlite:///:memory:")
    return create_engine(url, connect_args={"check_same_thread": False} if url.startswith("sqlite") else {})


def create_app(factory: sessionmaker[Session] | None = None) -> FastAPI:
    app = FastAPI(title="audit-catalog", version="0.1.0")
    maker = factory or sessionmaker(bind=_engine(), expire_on_commit=False, future=True)

    @contextmanager
    def session():
        s = maker()
        try:
            yield s
            s.commit()
        finally:
            s.close()

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/audit/catalog")
    def list_catalog(org_id: uuid.UUID) -> list[dict[str, object]]:
        with session() as s:
            rows = CatalogRepository(s).list_active(org_id)
            return [
                {
                    "action": r.action,
                    "display_name": r.display_name,
                    "module": r.module,
                    "sensitivity": r.sensitivity.value,
                    "requires_reason": r.requires_reason,
                    "realtime_alert": r.realtime_alert,
                }
                for r in rows
            ]

    @app.post("/api/v1/audit/events", status_code=status.HTTP_201_CREATED)
    def write_event(payload: AuditWriteIn) -> AuditWriteOut:
        with session() as s:
            service = GuardedWriteService(s, org_id=payload.org_id, alert_sink=ALERT_SINK)
            try:
                decision = service.record(
                    AuditWriteRequest(
                        action=payload.action,
                        actor_id=payload.actor_id,
                        target_type=payload.target_type,
                        target_id=payload.target_id,
                        reason=payload.reason,
                        site_id=payload.site_id,
                    )
                )
            except ReasonRequiredError as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail={"code": exc.code, "action": exc.action, "display_name": exc.display_name, "message": exc.detail},
                ) from exc
            except AuditRejected as exc:
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail={"code": exc.code}) from exc
            return AuditWriteOut(
                accepted=decision.accepted,
                registered=decision.registered,
                alert_fired=decision.alert_fired,
                sensitivity=decision.sensitivity.value if decision.sensitivity else None,
                display_name=decision.display_name,
                warnings=list(decision.warnings),
                event_id=decision.event_id,
            )

    return app


app = create_app()
