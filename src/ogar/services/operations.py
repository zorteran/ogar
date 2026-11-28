"""Operation CRUD. The scope is validated on the way in and on the way out.

An operation is put away by *archiving* (reversible, read-only, nothing is lost). Hard deletion
exists only for an operation that is empty."""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.audit import log as audit
from ogar.config import ClassificationConfig
from ogar.db.models import (
    ActionRequestRow,
    FindingReviewRow,
    GraphEdgeRow,
    GraphNodeRow,
    HuntAnchorRow,
    HuntMemoryRow,
    HuntScheduleRow,
    MissionRow,
    OperationRow,
    QueryLedgerRow,
)
from ogar.domain.models import Actor, Operation, Phase, Scope

ArchiveFilter = Literal["active", "archived", "all"]
REASON_MIN, REASON_MAX = 3, 500


class OperationNotFoundError(LookupError):
    pass


class OperationStateError(Exception):
    """The operation is not in a state that allows this (already archived, not archived).
    ``code`` is machine-readable (HTTP 409)."""

    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.code = code


class OperationBusyError(Exception):
    """Archiving refused: work is still going on. ``blockers`` names it, by kind."""

    code = "operation_busy"

    def __init__(self, name: str, blockers: dict[str, list[dict[str, str]]]) -> None:
        listed = ", ".join(f"{len(v)} {k}" for k, v in blockers.items() if v)
        super().__init__(f"operation {name!r} is busy ({listed}); finish or reject it first")
        self.blockers = blockers


class OperationNotEmptyError(Exception):
    """Deletion refused: the operation holds work or evidence. Archive it instead."""

    code = "operation_not_empty"

    def __init__(self, name: str, counts: dict[str, int]) -> None:
        listed = ", ".join(f"{n} {k}" for k, n in counts.items())
        super().__init__(
            f"operation {name!r} is not empty ({listed}); archive it instead - "
            "deleting would destroy evidence and the audit trail"
        )
        self.counts = counts


class ConfirmationError(ValueError):
    """The confirmation text does not equal the operation's name."""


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
        created_at=row.created_at,
        archived_at=row.archived_at,
        archived_by=row.archived_by,
        archive_reason=row.archive_reason,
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


async def list_operations(
    session: AsyncSession, archived: ArchiveFilter = "active"
) -> list[Operation]:
    """Operations in creation order. The default is the active ones only, so every caller that
    never heard of archiving keeps seeing what it saw before."""
    stmt = select(OperationRow).order_by(OperationRow.created_at)
    if archived == "active":
        stmt = stmt.where(OperationRow.archived_at.is_(None))
    elif archived == "archived":
        stmt = stmt.where(OperationRow.archived_at.is_not(None))
    return [_to_domain(r) for r in (await session.execute(stmt)).scalars()]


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
    and what was narrowed (the full before/after is in the row). Not on an archived operation."""
    if not reason.strip():
        raise ValueError("a scope change needs a reason")
    current = await get_operation(session, ref)
    current.require_writable()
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


# ------------------------------------------------------------------ archive


async def _locked_row(session: AsyncSession, ref: str | uuid.UUID) -> OperationRow:
    current = await get_operation(session, ref)
    row = await session.get(OperationRow, current.id, with_for_update=True)
    assert row is not None
    return row


async def blockers(
    session: AsyncSession, operation_id: uuid.UUID, *, jobs: Iterable[dict[str, str]] = ()
) -> dict[str, list[dict[str, str]]]:
    """What keeps an operation from being archived: running missions, running jobs (known to
    the API process only, so the caller passes them) and action requests nobody decided."""
    missions = (
        await session.execute(
            select(MissionRow.id, MissionRow.title).where(
                MissionRow.operation_id == operation_id,
                MissionRow.status.in_(("running", "queued")),
            )
        )
    ).all()
    actions = (
        await session.execute(
            select(ActionRequestRow.id, ActionRequestRow.kind, ActionRequestRow.summary).where(
                ActionRequestRow.operation_id == operation_id, ActionRequestRow.status == "pending"
            )
        )
    ).all()
    return {
        "missions": [{"id": str(i), "title": t} for i, t in missions],
        "jobs": list(jobs),
        "actions": [{"id": str(i), "kind": k, "summary": sm[:200]} for i, k, sm in actions],
    }


async def archive_operation(
    session: AsyncSession,
    ref: str | uuid.UUID,
    *,
    reason: str,
    actor: Actor,
    jobs: Iterable[dict[str, str]] = (),
) -> Operation:
    """Put an operation away: read-only from now on, nothing is deleted, reversible.

    Refused (:class:`OperationBusyError`) while something is still running or waiting for a
    decision. A reason is required and goes to the audit row."""
    reason = reason.strip()
    if not REASON_MIN <= len(reason) <= REASON_MAX:
        raise ValueError(f"the reason must be {REASON_MIN}-{REASON_MAX} characters")
    row = await _locked_row(session, ref)
    if row.archived_at is not None:
        raise OperationStateError(f"operation {row.name!r} is already archived", "already_archived")
    found = await blockers(session, row.id, jobs=jobs)
    if any(found.values()):
        raise OperationBusyError(row.name, found)
    row.archived_at = datetime.now(UTC)
    row.archived_by = str(actor)
    row.archive_reason = reason
    audit.record(
        session,
        actor=actor,
        action="operation.archived",
        outcome="ok",
        object_ref=f"operation:{row.id}",
        operation_id=row.id,
        detail={"name": row.name, "reason": reason},
    )
    await session.flush()
    return _to_domain(row)


async def unarchive_operation(
    session: AsyncSession, ref: str | uuid.UUID, *, actor: Actor
) -> Operation:
    row = await _locked_row(session, ref)
    if row.archived_at is None:
        raise OperationStateError(f"operation {row.name!r} is not archived", "not_archived")
    was = {
        "archived_at": row.archived_at.isoformat(),
        "archived_by": row.archived_by,
        "reason": row.archive_reason,
    }
    row.archived_at = None
    row.archived_by = None
    row.archive_reason = None
    audit.record(
        session,
        actor=actor,
        action="operation.unarchived",
        outcome="ok",
        object_ref=f"operation:{row.id}",
        operation_id=row.id,
        detail={"name": row.name, "was": was},
    )
    await session.flush()
    return _to_domain(row)


# ------------------------------------------------------------------ delete (empty operations only)


async def _count(session: AsyncSession, table: Any, *where: Any) -> int:
    return int(
        (await session.execute(select(func.count()).select_from(table).where(*where))).scalar_one()
    )


async def content_counts(session: AsyncSession, row: OperationRow) -> dict[str, int]:
    """What an operation holds that must not be destroyed (non-zero entries only)."""
    scope = str(row.id)
    groups = (
        await session.execute(
            select(GraphNodeRow.props).where(
                GraphNodeRow.scope == scope, GraphNodeRow.kind == "alert_group"
            )
        )
    ).scalars()
    counts = {
        "missions": await _count(session, MissionRow, MissionRow.operation_id == row.id),
        "ledger_rows": await _count(session, QueryLedgerRow, QueryLedgerRow.operation_id == row.id),
        "action_requests": await _count(
            session, ActionRequestRow, ActionRequestRow.operation_id == row.id
        ),
        "detection_candidates": await _count(
            session,
            GraphNodeRow,
            GraphNodeRow.scope == scope,
            GraphNodeRow.kind == "detection_candidate",
        ),
        "judged_alert_groups": sum(1 for props in groups if props.get("verdict")),
        # append-only analyst verdicts and remembered hunts name the operation too
        "finding_reviews": await _count(
            session, FindingReviewRow, FindingReviewRow.operation_id == row.id
        ),
        "memory_entries": await _count(
            session, HuntMemoryRow, HuntMemoryRow.operation_id == row.id
        ),
        "schedules": await _count(session, HuntScheduleRow, HuntScheduleRow.operation_id == row.id),
    }
    return {k: n for k, n in counts.items() if n}


async def delete_operation(
    session: AsyncSession, ref: str | uuid.UUID, *, confirm: str, actor: Actor
) -> dict[str, Any]:
    """Hard-delete an EMPTY operation (no missions, ledger, actions, candidates, verdicts).

    Removes the operation row and its own environment-graph rows (discovery, inventory, focus,
    undecided alert groups). The audit rows of the operation stay: ``audit_log.operation_id``
    is not a foreign key and the table is append-only. Anything else is archived, not deleted."""
    row = await _locked_row(session, ref)
    if confirm != row.name:
        raise ConfirmationError("the confirmation must equal the operation's name")
    held = await content_counts(session, row)
    if held:
        raise OperationNotEmptyError(row.name, held)
    scope = str(row.id)
    node_ids = select(GraphNodeRow.id).where(GraphNodeRow.scope == scope)
    kinds = (
        await session.execute(
            select(GraphNodeRow.kind, func.count())
            .where(GraphNodeRow.scope == scope)
            .group_by(GraphNodeRow.kind)
        )
    ).all()
    # explicit, not left to ON DELETE CASCADE: the in-memory test database does not enforce it
    anchors = await session.execute(
        delete(HuntAnchorRow).where(
            HuntAnchorRow.hunt_node_id.in_(node_ids) | HuntAnchorRow.target_node_id.in_(node_ids)
        )
    )
    edges = await session.execute(
        delete(GraphEdgeRow).where(
            GraphEdgeRow.src_id.in_(node_ids) | GraphEdgeRow.dst_id.in_(node_ids)
        )
    )
    await session.execute(delete(GraphNodeRow).where(GraphNodeRow.scope == scope))
    detail = {
        "name": row.name,
        "environment": row.environment,
        "removed": {
            "graph_nodes": {kind: n for kind, n in kinds},
            "graph_edges": edges.rowcount,  # type: ignore[attr-defined]
            "hunt_anchors": anchors.rowcount,  # type: ignore[attr-defined]
        },
    }
    operation_id = row.id
    await session.delete(row)
    audit.record(
        session,
        actor=actor,
        action="operation.deleted",
        outcome="ok",
        object_ref=f"operation:{operation_id}",
        operation_id=operation_id,
        detail=detail,
    )
    await session.flush()
    return {"id": str(operation_id), **detail}


# ------------------------------------------------------------------ list overview


def _aware(ts: datetime) -> datetime:
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


async def overview(session: AsyncSession) -> list[dict[str, Any]]:
    """One row per operation with the counts the operations list shows, in a handful of grouped
    queries (not one summary call per operation). ``last_activity`` is the newest of: the
    operation's creation or archiving, a mission created or closed, an action requested."""
    ops = (await session.execute(select(OperationRow))).scalars().all()
    rows: dict[uuid.UUID, dict[str, Any]] = {
        o.id: {
            "id": str(o.id),
            "missions": 0,
            "missions_running": 0,
            "findings": 0,
            "gaps": 0,
            "pending_actions": 0,
            "last_activity": _aware(max(o.created_at, o.archived_at or o.created_at)),
        }
        for o in ops
    }

    def touch(op_id: uuid.UUID, *stamps: datetime | None) -> None:
        row = rows.get(op_id)
        if row is None:
            return
        for stamp in stamps:
            if stamp is not None and _aware(stamp) > row["last_activity"]:
                row["last_activity"] = _aware(stamp)

    for op_id, status, n, created, closed in (
        await session.execute(
            select(
                MissionRow.operation_id,
                MissionRow.status,
                func.count(),
                func.max(MissionRow.created_at),
                func.max(MissionRow.closed_at),
            ).group_by(MissionRow.operation_id, MissionRow.status)
        )
    ).all():
        if op_id in rows:
            rows[op_id]["missions"] += n
            if status == "running":
                rows[op_id]["missions_running"] += n
        touch(op_id, created, closed)
    for op_id, kind, n in (
        await session.execute(
            select(MissionRow.operation_id, GraphNodeRow.kind, func.count())
            .join(MissionRow, MissionRow.id == GraphNodeRow.mission_id)
            .where(GraphNodeRow.graph == "hunt", GraphNodeRow.kind.in_(("finding", "gap")))
            .group_by(MissionRow.operation_id, GraphNodeRow.kind)
        )
    ).all():
        if op_id in rows:
            rows[op_id]["findings" if kind == "finding" else "gaps"] += n
    for op_id, status, n, requested in (
        await session.execute(
            select(
                ActionRequestRow.operation_id,
                ActionRequestRow.status,
                func.count(),
                func.max(ActionRequestRow.requested_at),
            ).group_by(ActionRequestRow.operation_id, ActionRequestRow.status)
        )
    ).all():
        if op_id in rows and status == "pending":
            rows[op_id]["pending_actions"] += n
        touch(op_id, requested)
    return list(rows.values())
