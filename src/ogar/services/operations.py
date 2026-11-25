"""Operation CRUD. The scope is validated on the way in and on the way out."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.audit import log as audit
from ogar.config import ClassificationConfig
from ogar.db.models import OperationRow
from ogar.domain.models import Actor, Operation, Phase, Scope


class OperationNotFoundError(LookupError):
    pass


def _to_domain(row: OperationRow) -> Operation:
    return Operation(
        id=row.id,
        name=row.name,
        phase=Phase(row.phase),
        classification=row.classification,
        team=row.team,
        environment=row.environment or "default",
        scope=Scope.model_validate(row.scope),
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
