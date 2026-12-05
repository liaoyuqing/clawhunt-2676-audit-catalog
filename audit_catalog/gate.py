"""Guarded write path: validate an audit write against the catalog before persisting."""

from __future__ import annotations

import logging
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Protocol

from sqlalchemy import Boolean, DateTime, String
from sqlalchemy.orm import Mapped, Session, mapped_column

from audit_catalog.catalog import Base, CatalogRepository, Sensitivity
from audit_catalog.privacy import EncryptedString, EncryptedText, protect, row_scope

logger = logging.getLogger("audit_catalog.gate")

STRICT_UNREGISTERED_ENV = "AUDIT_STRICT_UNREGISTERED"


def strict_unregistered_enabled() -> bool:
    """Opt-in: with the flag on, an unregistered action is refused instead of merely warned about."""
    return os.environ.get(STRICT_UNREGISTERED_ENV, "").strip().lower() in ("1", "true", "yes", "on")


# Log redaction policy: a log line may name the action, the org and the event id. Free text
# (the operator's reason) and target values never reach the log -- a truncated prefix is the
# most that may be shown -- so a log leak cannot turn into a PII leak.
REASON_LOG_PREFIX = 2
REDACTED = "<redacted>"


def safe_repr(value: str | None, *, prefix: int = 0) -> str:
    """Render caller-supplied text for logs without echoing it: length, plus an optional prefix."""
    if not value:
        return "None"
    if prefix <= 0:
        return f"{REDACTED} len={len(value)}"
    return f"{value[:prefix]!r}.. {REDACTED} len={len(value)}"


def reason_for_log(reason: str | None) -> str:
    """The reason is operator free text: only its length and a two-character prefix may be logged."""
    return safe_repr(reason, prefix=REASON_LOG_PREFIX)


class AuditRejected(Exception):
    """Base class for writes the guard refuses to persist."""

    code = "audit_rejected"


class ReasonRequiredError(AuditRejected):
    """The catalog marks the action as requiring a reason and none was supplied."""

    code = "reason_required"

    def __init__(self, action: str, display_name: str, detail: str) -> None:
        self.action = action
        self.display_name = display_name
        self.detail = detail
        super().__init__(f"action {action!r} requires a reason: {detail}")


class UnregisteredActionError(AuditRejected):
    """Opt-in strict mode: an action missing from the catalog is refused instead of recorded."""

    code = "unregistered_action"

    def __init__(self, action: str) -> None:
        self.action = action
        self.detail = "action is not registered in audit_catalog"
        super().__init__(f"action {action!r} is not registered in audit_catalog")


class AuditEvent(Base):
    """The append-only record the guarded write path produces."""

    __tablename__ = "audit_events"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(index=True)
    site_id: Mapped[uuid.UUID] = mapped_column(index=True)
    action: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    actor_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    target_type: Mapped[str] = mapped_column(String(60), nullable=False)
    target_id: Mapped[str] = mapped_column(EncryptedString(512, "target_id"), nullable=False)
    reason: Mapped[str | None] = mapped_column(EncryptedText("reason"), nullable=True)
    registered: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    alert_fired: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_by: Mapped[uuid.UUID] = mapped_column(nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


protect(AuditEvent)


class AlertSink(Protocol):
    """Real-time alert transport (Redis pub/sub, webhook, ...) is stubbed for now."""

    def emit(self, event: AuditEvent, display_name: str) -> None: ...

    def emit_unregistered(self, event: AuditEvent, action: str) -> None: ...


class InMemoryAlertSink:
    """Test/stub sink that only keeps what would have been published."""

    def __init__(self) -> None:
        self.sent: list[dict[str, str]] = []

    def emit(self, event: AuditEvent, display_name: str) -> None:
        self.sent.append({"action": event.action, "display_name": display_name, "event_id": str(event.id)})

    def emit_unregistered(self, event: AuditEvent, action: str) -> None:
        """An unregistered action is always alerted, even when the catalog cannot flag it."""
        self.sent.append(
            {"kind": "unregistered_action", "action": action, "display_name": "", "event_id": str(event.id)}
        )


@dataclass(frozen=True)
class AuditWriteRequest:
    action: str
    actor_id: uuid.UUID
    target_type: str
    target_id: str
    reason: str | None = None
    site_id: uuid.UUID | None = None


@dataclass(frozen=True)
class Decision:
    """Outcome of the guard for one write attempt."""

    accepted: bool
    action: str
    registered: bool
    sensitivity: Sensitivity | None = None
    display_name: str | None = None
    alert_fired: bool = False
    warnings: tuple[str, ...] = field(default_factory=tuple)
    event_id: uuid.UUID | None = None


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def normalize_reason(reason: str | None) -> str | None:
    """Trim; treat blank strings as absent so a whitespace-only reason cannot satisfy a requirement."""
    if reason is None:
        return None
    cleaned = reason.strip()
    return cleaned or None


class GuardedWriteService:
    """Single entry point for writing an audited action."""

    def __init__(
        self,
        session: Session,
        *,
        org_id: uuid.UUID,
        alert_sink: AlertSink | None = None,
        alert_hook: Callable[[AuditEvent, str], None] | None = None,
    ) -> None:
        self.session = session
        self.org_id = org_id
        self.repo = CatalogRepository(session)
        self.alert_sink = alert_sink
        self.alert_hook = alert_hook

    def record(self, request: AuditWriteRequest) -> Decision:
        """Validate then persist.

        A rejection is raised before the event is built and the session is rolled back here, so a
        refused write leaves nothing behind without the caller having to undo anything.
        """
        row = self.repo.get(self.org_id, request.action)
        warnings: list[str] = []

        if row is None:
            warnings.append("unregistered_action")
            logger.warning(
                "audit action %r is not registered in audit_catalog (org=%s); recorded as unregistered",
                request.action,
                self.org_id,
            )
            if strict_unregistered_enabled():
                # Opt-in strict mode only: AC2 asks for a warning, so the default keeps writing.
                logger.warning("rejected unregistered audit write for %r (strict mode)", request.action)
                self.session.rollback()
                raise UnregisteredActionError(request.action)

        reason = normalize_reason(request.reason)
        if row is not None and row.requires_reason and reason is None:
            logger.warning(
                "rejected audit write for %r: reason is required but missing (reason=%s)",
                request.action,
                reason_for_log(reason),
            )
            self.session.rollback()
            raise ReasonRequiredError(request.action, row.display_name, "reason is required but missing")

        event = AuditEvent(
            org_id=self.org_id,
            site_id=request.site_id or uuid.uuid4(),
            action=request.action,
            actor_id=request.actor_id,
            target_type=request.target_type,
            target_id=request.target_id,
            reason=reason,
            registered=row is not None,
            alert_fired=False,
            created_at=_utcnow(),
            created_by=request.actor_id,
            updated_at=_utcnow(),
        )
        self.session.add(event)
        # The AAD binds the ciphertext to this org and action: two flushes in one transaction each
        # get their own scope, so a value cannot be lifted into another row.
        with row_scope(self.org_id, request.action):
            self.session.flush()

        fired = False
        if row is not None and row.realtime_alert:
            fired = True
            event.alert_fired = True
            if self.alert_sink is not None:
                self.alert_sink.emit(event, row.display_name)
            if self.alert_hook is not None:
                self.alert_hook(event, row.display_name)
            logger.info("realtime alert emitted for %r", request.action)

        if row is None:
            logger.warning(
                "audit event %s persisted with unregistered action %r", event.id, request.action
            )
            # Unregistered is never silent: the response warnings, the log and the alert channel all
            # report it, whether or not the catalog could flag the action.
            if self.alert_sink is not None:
                self.alert_sink.emit_unregistered(event, request.action)

        return Decision(
            accepted=True,
            action=request.action,
            registered=row is not None,
            sensitivity=row.sensitivity if row is not None else None,
            display_name=row.display_name if row is not None else None,
            alert_fired=fired,
            warnings=tuple(warnings),
            event_id=event.id,
        )
