"""Field-level encryption for the two free-text audit columns (`reason`, `target_id`).

Log redaction (`gate.reason_for_log`) stops operator text from reaching a log file; this module
stops it from reaching a *storage* dump. Both are needed: one guards the output path, one guards
the data at rest (backups, replicas, `pg_dump`, an analyst with a read-only DSN).

Ciphertext envelope: `enc:v1:<base64(nonce||ciphertext)>`, AES-256-GCM, 12-byte nonce, AAD bound
to `<org_id>|<action>|<column>` so a value copied into another org/action/column fails to open.
Key comes from `AUDIT_FIELD_KEY` (64 hex chars, base64 of 32 bytes, or any string, which is then
derived with SHA-256). With no key configured the field is stored as plain text and a single
WARNING is emitted: an un-keyed deployment stays readable and migratable, but says so out loud.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Iterator

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import String, Text, event
from sqlalchemy.orm import attributes
from sqlalchemy.types import TypeDecorator

logger = logging.getLogger("audit_catalog.privacy")

FIELD_KEY_ENV = "AUDIT_FIELD_KEY"
CIPHERTEXT_PREFIX = "enc:v1:"
NONCE_BYTES = 12
AUDIT_EVENTS_TABLE = "audit_events"
ENCRYPTED_COLUMNS = ("reason", "target_id")

_scope: ContextVar[str] = ContextVar("audit_field_scope", default="")
_warned = False


def field_key() -> bytes | None:
    """32 raw bytes from the environment, or None when field encryption is switched off."""
    raw = os.environ.get(FIELD_KEY_ENV, "").strip()
    if not raw:
        return None
    if len(raw) == 64:
        try:
            return bytes.fromhex(raw)
        except ValueError:
            pass
    try:
        decoded = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except Exception:  # noqa: BLE001 - any malformed value falls through to the hash
        decoded = b""
    if len(decoded) == 32:
        return decoded
    return hashlib.sha256(raw.encode("utf-8")).digest()


def encryption_enabled() -> bool:
    return field_key() is not None


def scope_for(org_id: object, action: object) -> str:
    """The associated data row: a ciphertext only opens under its own org and action."""
    return f"{org_id}|{action}"


@contextmanager
def row_scope(org_id: object, action: object) -> Iterator[None]:
    """Bind the row context for the duration of a flush so bind params pick up the right AAD."""
    token = _scope.set(scope_for(org_id, action))
    try:
        yield
    finally:
        _scope.reset(token)


def is_encrypted(value: object) -> bool:
    return isinstance(value, str) and value.startswith(CIPHERTEXT_PREFIX)


def _warn_disabled_once() -> None:
    global _warned
    if _warned:
        return
    _warned = True
    logger.warning(
        "field encryption disabled - reason/target_id stored as plain text (set %s to enable)",
        FIELD_KEY_ENV,
    )


def encrypt_text(
    value: str | None,
    *,
    column: str,
    scope: str | None = None,
) -> str | None:
    """Encrypt one value; passthrough when the value is empty, already sealed, or no key is set."""
    if value is None or value == "" or is_encrypted(value):
        return value
    key = field_key()
    if key is None:
        _warn_disabled_once()
        return value
    aad = f"{_scope.get() if scope is None else scope}|{column}".encode("utf-8")
    nonce = os.urandom(NONCE_BYTES)
    sealed = AESGCM(key).encrypt(nonce, value.encode("utf-8"), aad)
    return CIPHERTEXT_PREFIX + base64.b64encode(nonce + sealed).decode("ascii")


def decrypt_text(
    value: str | None,
    *,
    column: str,
    scope: str | None = None,
) -> str | None:
    """Open one value; plain text (legacy rows, or no key) is returned untouched."""
    if not is_encrypted(value):
        return value
    key = field_key()
    if key is None:
        _warn_disabled_once()
        return value
    blob = base64.b64decode(str(value)[len(CIPHERTEXT_PREFIX):])
    nonce, sealed = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
    aad = f"{_scope.get() if scope is None else scope}|{column}".encode("utf-8")
    # InvalidTag is the point: a value moved to another org/action/column cannot be opened.
    return AESGCM(key).decrypt(nonce, sealed, aad).decode("utf-8")


class EncryptedText(TypeDecorator):
    """TEXT column whose bound value is sealed and whose loaded value is opened."""

    impl = Text
    cache_ok = True

    def __init__(self, column_name: str = "reason") -> None:
        super().__init__()
        self.column_name = column_name

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        return encrypt_text(value, column=self.column_name)

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        return value


class EncryptedString(TypeDecorator):
    """VARCHAR column with the same seal/open behaviour (the ciphertext is ~1.4x the plain text)."""

    impl = String(512)
    cache_ok = True

    def __init__(self, length: int = 512, column_name: str = "target_id") -> None:
        super().__init__()
        self.impl = String(length)
        self.length = length
        self.column_name = column_name

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        return encrypt_text(value, column=self.column_name)

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        return value


def _open_instance(obj: object) -> None:
    """Replace the sealed values on a freshly loaded row with their plain text."""
    table = getattr(obj, "__table__", None)
    if table is None or table.name != AUDIT_EVENTS_TABLE:
        return
    raw = getattr(obj, "__dict__", {})
    scope = scope_for(raw.get("org_id"), raw.get("action"))
    for column in ENCRYPTED_COLUMNS:
        stored = raw.get(column)
        if is_encrypted(stored):
            plain = decrypt_text(stored, column=column, scope=scope)
            attributes.set_committed_value(obj, column, plain)


def protect(mapped_class: object) -> None:
    """Open the sealed columns on load and refresh for one mapped class."""
    event.listen(mapped_class, "load", lambda target, context: _open_instance(target))
    event.listen(mapped_class, "refresh", lambda target, context, attrs: _open_instance(target))
