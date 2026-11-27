"""One driver per mission (and one triage queue run per operation).

A mission is driven by one planner loop. Two of them (the API and a CLI ``mission resume``, or
two API replicas) would each wake a planner on the same state and assign the same work twice.
The lease is a PostgreSQL session-level advisory lock held on a dedicated connection for as long
as the mission runs: it disappears with the process, so a crash never leaves a mission locked.
Other databases (SQLite in tests) get an in-process guard, which is all a single process needs.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

from sqlalchemy import text

from ogar.db.session import SessionFactory
from ogar.hunt.service import HuntError

#: first key of the two-int advisory lock: keeps mission leases apart from any other lock
_NAMESPACE = 0x0647_4152  # "OGAR", shortened to fit a signed int4
#: the alert-triage queue of an operation (``ogar.hunt.alert_queue``) has its own lock space
_QUEUE_NAMESPACE = _NAMESPACE + 1

_local: set[uuid.UUID] = set()
_local_queues: set[uuid.UUID] = set()


class MissionBusyError(HuntError):
    """Another process (or task) is already running this mission."""


class QueueBusyError(HuntError):
    """Another process (or task) is already running this operation's alert queue."""


def _key(mission_id: uuid.UUID) -> int:
    """Signed 32-bit key from the mission id (a collision only makes two missions exclusive)."""
    return int.from_bytes(mission_id.bytes[:4], "big", signed=True)


@asynccontextmanager
async def _advisory(
    sessions: SessionFactory,
    namespace: int,
    ident: uuid.UUID,
    local: set[uuid.UUID],
    busy: Callable[[str], HuntError],
    what: str,
) -> AsyncIterator[None]:
    if ident in local:
        raise busy(f"{what} {ident} is already running in this process")
    local.add(ident)
    try:
        async with sessions() as session:
            postgres = session.get_bind().dialect.name == "postgresql"
            if postgres:
                got = await session.scalar(
                    text("SELECT pg_try_advisory_lock(:ns, :key)"),
                    {"ns": namespace, "key": _key(ident)},
                )
                await session.commit()  # the lock belongs to the connection, not the transaction
                if not got:
                    raise busy(f"{what} {ident} is already being run by another process")
            try:
                yield
            finally:
                if postgres:
                    await session.execute(
                        text("SELECT pg_advisory_unlock(:ns, :key)"),
                        {"ns": namespace, "key": _key(ident)},
                    )
                    await session.commit()
    finally:
        local.discard(ident)


@asynccontextmanager
async def mission_lease(sessions: SessionFactory, mission_id: uuid.UUID) -> AsyncIterator[None]:
    """Hold the right to drive ``mission_id``; raises ``MissionBusyError`` when it is taken."""
    async with _advisory(sessions, _NAMESPACE, mission_id, _local, MissionBusyError, "mission"):
        yield


@asynccontextmanager
async def queue_lease(sessions: SessionFactory, operation_id: uuid.UUID) -> AsyncIterator[None]:
    """Hold the alert queue of ``operation_id``: one sync/triage run at a time, so two cron
    runs never triage the same queue. Raises ``QueueBusyError`` when it is taken."""
    async with _advisory(
        sessions,
        _QUEUE_NAMESPACE,
        operation_id,
        _local_queues,
        QueueBusyError,
        "alert queue of operation",
    ):
        yield
