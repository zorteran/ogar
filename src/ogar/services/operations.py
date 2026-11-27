"""Operation CRUD. The scope is validated on the way in and on the way out."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.audit import log as audit
from ogar.config import ClassificationConfig
from ogar.db.models import OperationRow
from ogar.domain.models import Actor, Operation, Phase, Scope


class OperationNotFoundError(LookupError):
    pass


def _scope(raw: dict[str, Any]) -> Scope:
    scope = Scope.model_validate(raw)
    if scope.window_days is not None:  # a rolling window is anchored at "now", by the program
        now = datetime.now(UTC)
        scope = scope.model_copy(
            update={"time_from": now - timedelta(days=scope.window_days), "time_to": now}
        )
    return scope


def _to_domain(row: OperationRow) -> Operation:
    return Operation(
        id=row.id,
        name=row.name,
        phase=Phase(row.phase),
        classification=row.classification,
        team=row.team,
        environment=row.environment or "default",
        scope=_scope(row.scope),
    )


async def create_operation(
    session: AsyncSession,
    *,
    name: str,
    scope: Scope,
    classification: str,
    classifications: ClassificationConfig,
    actor: Actor,
    team: str | None = None,
    environment: str = "default",
) -> Operation:
    classifications.check(classification)
    row = OperationRow(
        id=uuid.uuid4(),
        name=name,
        phase=Phase.PREPARE.value,
        classification=classification,
        team=team,
        environment=environment,
        scope=scope.model_dump(mode="json"),
    )
    session.add(row)
    audit.record(
        session,
        actor=actor,
        action="operation.create",
        outcome="ok",
        object_ref=f"operation:{row.id}",
        operation_id=row.id,
        detail={"name": name, "scope": row.scope},
    )
    await session.flush()
    return _to_domain(row)


async def get_operation(session: AsyncSession, ref: str | uuid.UUID) -> Operation:
    """Look up by id or by unique name."""
    stmt = select(OperationRow)
    try:
        stmt = stmt.where(
            OperationRow.id == (ref if isinstance(ref, uuid.UUID) else uuid.UUID(ref))
        )
    except ValueError:
        stmt = stmt.where(OperationRow.name == ref)
    row = (await session.execute(stmt)).scalar_one_or_none()
    if row is None:
        raise OperationNotFoundError(str(ref))
    return _to_domain(row)


async def list_operations(session: AsyncSession) -> list[Operation]:
    rows = (await session.execute(select(OperationRow).order_by(OperationRow.created_at))).scalars()
    return [_to_domain(r) for r in rows]


async def update_scope(
    session: AsyncSession,
    ref: str | uuid.UUID,
    *,
    scope: Scope,
    reason: str,
    actor: Actor,
) -> Operation:
    """Replace the scope of an operation. The scope is the boundary the guard enforces, so a
    change is never silent: it needs a reason and leaves an audit row with what was widened
    and what was narrowed (the full before/after is in the row)."""
    if not reason.strip():
        raise ValueError("a scope change needs a reason")
    current = await get_operation(session, ref)
    row = await session.get(OperationRow, current.id)
    assert row is not None
    before = Scope.model_validate(row.scope)
    old_targets = _targets(before)
    new_targets = _targets(scope)
    row.scope = scope.model_dump(mode="json")
    audit.record(
        session,
        actor=actor,
        action="operation.scope_change",
        outcome="ok",
        object_ref=str(row.id),
        operation_id=row.id,
        detail={
            "reason": reason.strip()[:500],
            "added": sorted(new_targets - old_targets),
            "removed": sorted(old_targets - new_targets),
            "actions_added": sorted(set(scope.allowed_actions) - set(before.allowed_actions)),
            "actions_removed": sorted(set(before.allowed_actions) - set(scope.allowed_actions)),
            "window": [_window(before), _window(scope)],
            "before": before.model_dump(mode="json"),
        },
    )
    await session.flush()
    return _to_domain(row)


def _targets(scope: Scope) -> set[str]:
    out = set(scope.index_patterns)
    for source, patterns in scope.sources.items():
        out |= {f"{source}={p}" for p in patterns}
    return out


def _window(scope: Scope) -> str:
    if scope.window_days is not None:
        return f"last {scope.window_days} days"
    return f"{scope.time_from.isoformat()} .. {scope.time_to.isoformat()}"
