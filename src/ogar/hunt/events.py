"""Mission events: persisted for the UI feed, and fanned out in-process to wake the planner."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from ogar.db.models import MissionEventRow
from ogar.domain.models import Actor

#: event kinds that change what the planner should look at
GRAPH_CHANGES = frozenset(
    {
        "hypothesis.created", "hypothesis.concluded", "intent.done", "intent.failed",
        "observation.recorded", "finding.recorded", "lead.recorded", "lead.updated",
        "gap.recorded", "note.added", "hint.added",
    }
)  # fmt: skip


class EventBus:
    """In-process fan-out. One engine process per mission, so no broker is needed (ADR-006)."""

    def __init__(self) -> None:
        self._queues: dict[uuid.UUID, list[asyncio.Queue[str]]] = {}

    def subscribe(self, mission_id: uuid.UUID) -> asyncio.Queue[str]:
        queue: asyncio.Queue[str] = asyncio.Queue()
        self._queues.setdefault(mission_id, []).append(queue)
        return queue

    def publish(self, mission_id: uuid.UUID, kind: str) -> None:
        for queue in self._queues.get(mission_id, []):
            queue.put_nowait(kind)


def emit(
    session: AsyncSession,
    *,
    kind: str,
    actor: Actor,
    mission_id: uuid.UUID | None = None,
    operation_id: uuid.UUID | None = None,
    payload: dict[str, Any] | None = None,
) -> None:
    session.add(
        MissionEventRow(
            mission_id=mission_id,
            operation_id=operation_id,
            kind=kind,
            actor=str(actor),
            payload=payload or {},
        )
    )
