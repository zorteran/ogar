"""Actuator: the only path by which OGAR changes anything outside its own database.

Rules, all enforced here:

* an action kind must be registered, and must be listed in the operation's
  ``scope.allowed_actions`` - otherwise the request is refused and audited;
* a request is only a row with status ``pending``; nothing runs;
* only a human can approve, and the approver's identity is recorded;
* execution happens once, its result (or failure) is stored, and every step is audited.

OGAR does not do response: there are no actions here that isolate hosts, block traffic or
change sensors.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from ogar.audit import log as audit
from ogar.config import Settings
from ogar.db.models import ActionRequestRow
from ogar.db.session import SessionFactory
from ogar.domain.models import Actor, Operation

Executor = Callable[[Settings, Operation, dict[str, Any]], Awaitable[dict[str, Any]]]


class ActionError(Exception):
    """A refused or impossible action step. ``code`` is machine-readable (the API returns it
    next to the text): ``unknown_action_kind``, ``action_not_allowed``, ``human_required``,
    ``action_not_found``, ``action_not_pending``, ``self_approval``."""

    def __init__(self, message: str, code: str = "action_error") -> None:
        super().__init__(message)
        self.code = code


def _identity(value: str) -> str:
    return value.strip().casefold()


def _same_person(requested_by: str, decider: Actor) -> bool:
    """Is the decider the human who requested the action? Agents and ``system:*`` requesters
    never match: a human decider is a different person from them by construction."""
    return _identity(requested_by) == _identity(str(decider))


class Actuator:
    def __init__(self, sessions: SessionFactory, settings: Settings) -> None:
        self._sessions = sessions
        self._settings = settings
        self._executors: dict[str, Executor] = {}

    def register(self, kind: str, executor: Executor) -> None:
        self._executors[kind] = executor

    @property
    def kinds(self) -> list[str]:
        return sorted(self._executors)

    async def request(
        self,
        operation: Operation,
        *,
        kind: str,
        summary: str,
        params: dict[str, Any],
        actor: Actor,
        mission_id: uuid.UUID | None = None,
    ) -> ActionRequestRow:
        """Queue a write for approval. Raises :class:`ActionError` when it is not allowed
        (and ``OperationArchivedError`` on an archived operation)."""
        operation.require_writable()
        self._require_environment(operation)
        problem = None
        code = "action_error"
        if kind not in self._executors:
            problem = f"unknown action kind {kind!r}"
            code = "unknown_action_kind"
        elif kind not in operation.scope.allowed_actions:
            code = "action_not_allowed"
            problem = (
                f"action {kind!r} is not allowed in operation {operation.name!r} "
                f"(allowed: {', '.join(operation.scope.allowed_actions) or 'none'})"
            )
        async with self._sessions() as session, session.begin():
            if problem:
                audit.record(
                    session,
                    actor=actor,
                    action="action.blocked",
                    outcome="rejected_scope",
                    object_ref=kind,
                    operation_id=operation.id,
                    detail={"reason": problem, "summary": summary},
                )
            else:
                row = ActionRequestRow(
                    id=uuid.uuid4(),
                    operation_id=operation.id,
                    mission_id=mission_id,
                    kind=kind,
                    summary=summary,
                    params=params,
                    status="pending",
                    requested_by=str(actor),
                    classification=operation.classification,
                )
                session.add(row)
                audit.record(
                    session,
                    actor=actor,
                    action="action.requested",
                    outcome="pending",
                    object_ref=f"action_request:{row.id}",
                    operation_id=operation.id,
                    detail={"kind": kind, "summary": summary},
                )
        if problem:
            raise ActionError(problem, code)
        return row

    def _require_environment(self, operation: Operation) -> None:
        names = self._settings.environment_names()
        if operation.environment not in names:
            raise ActionError(
                f"this instance is not configured for environment {operation.environment!r} "
                f"(configured: {', '.join(sorted(names))}); decide on the instance that serves "
                "it. The request stays pending.",
                "environment_not_configured",
            )

    async def decide(
        self, operation: Operation, action_id: uuid.UUID, *, approve: bool, actor: Actor
    ) -> ActionRequestRow:
        operation.require_writable()
        if actor.type != "human":
            raise ActionError("only a human can approve or reject an action", "human_required")
        if approve:
            # Executors read THIS instance's configuration (allowlists, writers). Two instances
            # with different configurations can share one database: an approval given on the
            # wrong one must be refused and leave the request pending, not burn it as failed.
            self._require_environment(operation)
        refused = False
        async with self._sessions() as session, session.begin():
            row = await session.get(ActionRequestRow, action_id, with_for_update=True)
            if row is None or row.operation_id != operation.id:
                raise ActionError("action request not found", "action_not_found")
            if row.status != "pending":
                raise ActionError(f"action is already {row.status}", "action_not_pending")
            if approve and self._settings.api.four_eyes and _same_person(row.requested_by, actor):
                # refused (the request stays pending) and the refusal is audited; raised below,
                # after the audit row is committed
                refused = True
                audit.record(
                    session,
                    actor=actor,
                    action="action.approval_refused",
                    outcome="self_approval",
                    object_ref=f"action_request:{row.id}",
                    operation_id=operation.id,
                    detail={"kind": row.kind},
                )
                kind, params = row.kind, {}
            else:
                row.status = "approved" if approve else "rejected"
                row.decided_by = str(actor)
                row.decided_at = datetime.now(UTC)
                audit.record(
                    session,
                    actor=actor,
                    action="action.approved" if approve else "action.rejected",
                    outcome=row.status,
                    object_ref=f"action_request:{row.id}",
                    operation_id=operation.id,
                    detail={"kind": row.kind},
                )
                kind, params = row.kind, dict(row.params)
        if refused:
            raise ActionError(
                "you requested this action yourself; a second person has to approve it "
                "(you can still reject it to withdraw it). The request stays pending.",
                "self_approval",
            )
        if not approve:
            return row
        try:
            result = await self._executors[kind](self._settings, operation, params)
            status = "executed"
        except Exception as exc:  # executors talk to external systems
            result = {"error": f"{type(exc).__name__}: {exc}"}
            status = "failed"
        async with self._sessions() as session, session.begin():
            row = await session.get(ActionRequestRow, action_id)
            assert row is not None
            row.status = status
            row.result = result
            audit.record(
                session,
                actor=actor,
                action="action.executed" if status == "executed" else "action.failed",
                outcome=status,
                object_ref=f"action_request:{row.id}",
                operation_id=operation.id,
                detail={"kind": kind, "result": result},
            )
        return row

    async def list(
        self, operation_id: uuid.UUID, status: str | None = None
    ) -> list[ActionRequestRow]:
        stmt = select(ActionRequestRow).where(ActionRequestRow.operation_id == operation_id)
        if status:
            stmt = stmt.where(ActionRequestRow.status == status)
        async with self._sessions() as session:
            return list(
                (await session.execute(stmt.order_by(ActionRequestRow.requested_at))).scalars()
            )
