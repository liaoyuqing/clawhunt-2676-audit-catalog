"""FastAPI surface: catalog listing plus the guarded audit-write endpoint."""

from __future__ import annotations

import logging
import os
import secrets
import uuid
from contextlib import contextmanager
from dataclasses import dataclass

from fastapi import Depends, FastAPI, Header, HTTPException, status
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
    UnregisteredActionError,
)

logger = logging.getLogger("audit_catalog.api")

ALERT_SINK = InMemoryAlertSink()

IDENTITY_HEADERS = ("X-Org-Id", "X-Site-Id", "X-Actor-Id")
GATEWAY_SECRET_ENV = "AUDIT_GATEWAY_SECRET"
GATEWAY_SECRETS_ENV = "AUDIT_GATEWAY_SECRETS"


@dataclass(frozen=True)
class Identity:
    """Who is acting. Populated from gateway headers, never from the request body."""

    org_id: uuid.UUID
    site_id: uuid.UUID
    actor_id: uuid.UUID


def parse_identity_headers(raw: dict[str, str | None]) -> Identity:
    """Parse the three trusted headers; anything missing or malformed is rejected."""
    values: list[uuid.UUID] = []
    for name in IDENTITY_HEADERS:
        value = (raw.get(name) or "").strip()
        if not value:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "identity_required", "header": name},
            )
        try:
            values.append(uuid.UUID(value))
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"code": "identity_required", "header": name},
            ) from None
    return Identity(*values)


def current_identity(
    x_org_id: str | None = Header(default=None),
    x_site_id: str | None = Header(default=None),
    x_actor_id: str | None = Header(default=None),
) -> Identity:
    """Dependency: identity is injected by the upstream gateway, not sent by callers."""
    return parse_identity_headers({"X-Org-Id": x_org_id, "X-Site-Id": x_site_id, "X-Actor-Id": x_actor_id})


def accepted_gateway_secrets() -> list[str]:
    """Read the key list on every request so a rotation takes effect without a restart."""
    raw = os.environ.get(GATEWAY_SECRETS_ENV, "")
    keys = [part.strip() for part in raw.split(",") if part.strip()]
    legacy = os.environ.get(GATEWAY_SECRET_ENV, "").strip()
    if legacy and legacy not in keys:
        keys.append(legacy)
    return keys


def require_gateway_secret(
    x_gateway_secret: str | None = Header(default=None),
) -> None:
    """Dependency: the gateway must present a current shared secret; no configured key denies."""
    expected = accepted_gateway_secrets()
    supplied = (x_gateway_secret or "").strip()
    if not expected or not supplied:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "gateway_secret_required"},
        )
    # Any member of the set is accepted; compare_digest keeps every check constant-time.
    matched = False
    for candidate in expected:
        if secrets.compare_digest(candidate, supplied):
            matched = True
    if not matched:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "gateway_secret_required"},
        )


class AuditWriteIn(BaseModel):
    """The request body carries *what* happened only; identity comes from headers."""

    action: str = Field(min_length=1, max_length=120)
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
    app = FastAPI(title="audit-catalog", version="0.2.0")
    maker = factory or sessionmaker(bind=_engine(), expire_on_commit=False, future=True)

    @contextmanager
    def session():
        """Commit on success; a failed request rolls its own work back before it leaves the view."""
        s = maker()
        try:
            yield s
            s.commit()
        except BaseException:
            s.rollback()
            raise
        finally:
            s.close()

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/audit/catalog")
    def list_catalog(
        identity: Identity = Depends(current_identity),
        _: None = Depends(require_gateway_secret),
    ) -> list[dict[str, object]]:
        with session() as s:
            rows = CatalogRepository(s).list_active(identity.org_id)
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
    def write_event(
        payload: AuditWriteIn,
        identity: Identity = Depends(current_identity),
        _: None = Depends(require_gateway_secret),
    ) -> AuditWriteOut:
        with session() as s:
            service = GuardedWriteService(s, org_id=identity.org_id, alert_sink=ALERT_SINK)
            try:
                decision = service.record(
                    AuditWriteRequest(
                        action=payload.action,
                        actor_id=identity.actor_id,
                        target_type=payload.target_type,
                        target_id=payload.target_id,
                        reason=payload.reason,
                        site_id=identity.site_id,
                    )
                )
            except ReasonRequiredError as exc:
                # Roll back before answering: the refusal must not depend on the caller's transaction,
                # and a rolled-back session is safe to reuse for the next request. The service already
                # logged the rejection (action only, never the reason), so no second line is written here.
                s.rollback()
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail={"code": exc.code, "action": exc.action},
                ) from exc
            except AuditRejected as exc:
                # Covers the strict-mode unregistered refusal and any future guard rejection.
                s.rollback()
                logger.warning("rejected audit write for %r: %s", payload.action, exc.code)
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail={"code": exc.code, "action": payload.action},
                ) from exc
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
