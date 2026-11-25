"""Audit log: every human and agent action that matters leaves a row here."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from ogar.db.models import AuditLogRow
from ogar.domain.models import Actor


def record(
    session: AsyncSession,
    *,
    actor: Actor,
    action: str,
    outcome: str,
    object_ref: str | None = None,
    operation_id: uuid.UUID | None = None,
    detail: dict[str, Any] | None = None,
) -> AuditLogRow:
    """Add an audit row to ``session`` (committed with the caller's transaction)."""
    row = AuditLogRow(
        actor_type=actor.type,
        actor_id=actor.id,
        action=action,
        outcome=outcome,
        object_ref=object_ref,
        operation_id=operation_id,
        detail=detail or {},
    )
    session.add(row)
    return row
