"""Catalog model, YAML loader and DB sync."""

from __future__ import annotations

import enum
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Sequence

import yaml
from sqlalchemy import Boolean, DateTime, Enum, Index, String, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

logger = logging.getLogger("audit_catalog.catalog")


class Base(DeclarativeBase):
    """Declarative base shared by every table in this service."""


class Sensitivity(str, enum.Enum):
    """Sensitivity level of an audited action."""

    NORMAL = "normal"
    SENSITIVE = "sensitive"
    HIGH_RISK = "high_risk"


ZH_LEVEL = {
    "普通": Sensitivity.NORMAL,
    "敏感": Sensitivity.SENSITIVE,
    "高危": Sensitivity.HIGH_RISK,
}


class AuditCatalog(Base):
    """One row per registered action. Business-table conventions from the brief."""

    __tablename__ = "audit_catalog"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(index=True)
    site_id: Mapped[uuid.UUID] = mapped_column(index=True)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    display_name: Mapped[str] = mapped_column(String(200), nullable=False)
    module: Mapped[str] = mapped_column(String(80), nullable=False)
    sensitivity: Mapped[Sensitivity] = mapped_column(
        Enum(
            Sensitivity,
            name="sensitivity_level",
            native_enum=False,
            values_callable=lambda enum_cls: [member.value for member in enum_cls],
        ),
        nullable=False,
    )
    requires_reason: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    realtime_alert: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_by: Mapped[uuid.UUID] = mapped_column(nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("uq_audit_catalog_org_action", "org_id", "action", unique=True),
    )


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# The conflict target is the unique index `uq_audit_catalog_org_action`. It is spelled out as a
# module constant instead of being inferred: SQLite only accepts ON CONFLICT with an explicit
# conflict target, and `site_id` is an ordinary column that is NOT part of it (it is refreshed by
# the DO UPDATE branch). Both dialects therefore share exactly one target.
CONFLICT_COLUMNS = ("org_id", "action")


def _upsert_statement(session: Session):
    """Pick the dialect INSERT so `ON CONFLICT (org_id, action) DO UPDATE` works on both."""
    module = sqlite_insert if session.get_bind().dialect.name == "sqlite" else pg_insert
    return module(AuditCatalog)


@dataclass(frozen=True)
class CatalogEntry:
    """Validated catalog row as it appears in the YAML file."""

    action: str
    display_name: str
    module: str
    sensitivity: Sensitivity
    requires_reason: bool
    realtime_alert: bool

    @property
    def level_label(self) -> str:
        return {Sensitivity.NORMAL: "普通", Sensitivity.SENSITIVE: "敏感", Sensitivity.HIGH_RISK: "高危"}[self.sensitivity]


@dataclass
class BulkLoadResult:
    total: int
    created: int
    updated: int
    deactivated: tuple[str, ...] = ()
    entries: list[CatalogEntry] = field(default_factory=list)


class CatalogFormatError(ValueError):
    """Raised when the YAML document does not satisfy the catalog schema."""


REQUIRED_FIELDS = ("action", "display_name", "module", "sensitivity", "requires_reason", "realtime_alert")


def _require(doc: dict, key: str, where: str):
    if key not in doc:
        raise CatalogFormatError(f"{where}: missing field {key!r}")
    return doc[key]


def parse_catalog_document(doc: object) -> list[CatalogEntry]:
    """Translate the raw YAML document into validated entries."""
    if not isinstance(doc, dict) or "actions" not in doc:
        raise CatalogFormatError("top level must be a mapping with an 'actions' list")
    raw_items = doc["actions"]
    if not isinstance(raw_items, list) or not raw_items:
        raise CatalogFormatError("'actions' must be a non-empty list")

    seen: set[str] = set()
    entries: list[CatalogEntry] = []
    for idx, item in enumerate(raw_items):
        where = f"actions[{idx}]"
        if not isinstance(item, dict):
            raise CatalogFormatError(f"{where}: must be a mapping")
        for key in REQUIRED_FIELDS:
            _require(item, key, where)
        action = item["action"]
        if not isinstance(action, str) or not action.strip():
            raise CatalogFormatError(f"{where}: action must be a non-empty string")
        if action in seen:
            raise CatalogFormatError(f"{where}: duplicate action {action!r}")
        seen.add(action)
        level_raw = item["sensitivity"]
        if level_raw not in ZH_LEVEL:
            raise CatalogFormatError(f"{where}: sensitivity must be one of 普通/敏感/高危, got {level_raw!r}")
        for flag in ("requires_reason", "realtime_alert"):
            if not isinstance(item[flag], bool):
                raise CatalogFormatError(f"{where}: {flag} must be a boolean")
        entries.append(
            CatalogEntry(
                action=action,
                display_name=str(item["display_name"]),
                module=str(item["module"]),
                sensitivity=ZH_LEVEL[level_raw],
                requires_reason=item["requires_reason"],
                realtime_alert=item["realtime_alert"],
            )
        )
    return entries


def load_catalog_from_yaml(path: str | Path) -> list[CatalogEntry]:
    """Read and validate a catalog YAML file."""
    text = Path(path).read_text(encoding="utf-8")
    doc = yaml.safe_load(text)
    return parse_catalog_document(doc)


class CatalogRepository:
    """Read access for the write guard; always scoped by org."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def get(self, org_id: uuid.UUID, action: str) -> AuditCatalog | None:
        stmt = select(AuditCatalog).where(
            AuditCatalog.org_id == org_id,
            AuditCatalog.action == action,
            AuditCatalog.deleted_at.is_(None),
        )
        return self.session.scalars(stmt).one_or_none()

    def list_active(self, org_id: uuid.UUID) -> Sequence[AuditCatalog]:
        stmt = select(AuditCatalog).where(
            AuditCatalog.org_id == org_id,
            AuditCatalog.deleted_at.is_(None),
        ).order_by(AuditCatalog.action)
        return self.session.scalars(stmt).all()


def upsert_entries(
    session: Session,
    entries: Iterable[CatalogEntry],
    *,
    org_id: uuid.UUID,
    site_id: uuid.UUID,
    actor_id: uuid.UUID,
) -> None:
    """Write every entry with one statement per row; the conflict target is explicit."""
    statement = _upsert_statement(session)
    for entry in entries:
        session.execute(statement.values(
            id=uuid.uuid4(), org_id=org_id, site_id=site_id, action=entry.action,
            display_name=entry.display_name, module=entry.module,
            sensitivity=entry.sensitivity, requires_reason=entry.requires_reason,
            realtime_alert=entry.realtime_alert, created_at=_utcnow(),
            created_by=actor_id, updated_at=_utcnow(), deleted_at=None,
        ).on_conflict_do_update(
            index_elements=list(CONFLICT_COLUMNS),
            set_={
                "site_id": site_id,
                "display_name": entry.display_name,
                "module": entry.module,
                "sensitivity": entry.sensitivity,
                "requires_reason": entry.requires_reason,
                "realtime_alert": entry.realtime_alert,
                "updated_at": _utcnow(),
                "deleted_at": None,
            },
        ))


def deactivate_absent_actions(
    session: Session,
    entries: Iterable[CatalogEntry],
    *,
    org_id: uuid.UUID,
) -> tuple[str, ...]:
    """Soft-delete active rows absent from the YAML, naming them before the write."""
    keep = {entry.action for entry in entries}
    repo = CatalogRepository(session)
    doomed = [row for row in repo.list_active(org_id) if row.action not in keep]
    if not doomed:
        return ()
    names = ", ".join(sorted(row.action for row in doomed))
    logger.warning("deactivating %d catalog rows not present in YAML: %s", len(doomed), names)
    deactivated = tuple(sorted(row.action for row in doomed))
    for row in doomed:
        row.deleted_at = _utcnow()
        row.updated_at = _utcnow()
    return deactivated


def sync_catalog_table(
    session: Session,
    entries: Iterable[CatalogEntry],
    *,
    org_id: uuid.UUID,
    site_id: uuid.UUID,
    actor_id: uuid.UUID,
    deactivate_missing: bool = False,
) -> BulkLoadResult:
    """Upsert entries inside the caller's transaction; nothing is committed here.

    Missing rows are kept by default. Soft-deleting them needs an explicit
    ``deactivate_missing=True``: the doomed actions are logged first and echoed back in
    ``BulkLoadResult.deactivated`` so the caller can audit or undo them. Any error raises
    before commit, so the caller's rollback drops the whole batch.
    """
    entries = list(entries)
    repo = CatalogRepository(session)
    existing = {row.action for row in repo.list_active(org_id)}
    created = sum(1 for entry in entries if entry.action not in existing)
    updated = len(entries) - created
    upsert_entries(session, entries, org_id=org_id, site_id=site_id, actor_id=actor_id)
    deactivated = (
        deactivate_absent_actions(session, entries, org_id=org_id) if deactivate_missing else ()
    )
    session.flush()
    return BulkLoadResult(
        total=len(entries), created=created, updated=updated,
        deactivated=deactivated, entries=entries,
    )
