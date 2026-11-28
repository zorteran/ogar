"""One driver per mission (and one triage queue run per operation).

A mission is driven by one planner loop. Two of them (the API and a CLI ``mission resume``, or
two API replicas) would each wake a planner on the same state and assign the same work twice.
The lease is a PostgreSQL session-level advisory lock held on a dedicated, pool-less connection
(AUTOCOMMIT, checked out for the whole lease and closed afterwards, never returned to a pool) for
as long as the mission runs: it disappears with the process, so a crash never leaves a mission
locked.
Other databases (SQLite in tests) get an in-process guard, which is all a single process needs.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from ogar.db.session import SessionFactory, lease_engine
from ogar.hunt.service import HuntError

#: first key of the two-int advisory lock: keeps mission leases apart from any other lock
_NAMESPACE = 0x0647_4152  # "OGAR", shortened to fit a signed int4
#: the alert-triage queue of an operation (``ogar.hunt.alert_queue``) has its own lock space
_QUEUE_NAMESPACE = _NAMESPACE + 1

log = logging.getLogger(__name__)
_RELEASE_TIMEOUT = 10.0

_local: set[uuid.UUID] = set()
_local_queues: set[uuid.UUID] = set()


class MissionBusyError(HuntError):
    """Another process (or task) is already running this mission."""


class QueueBusyError(HuntError):
    """Another process (or task) is already running this operation's alert queue."""


def _key(mission_id: uuid.UUID) -> int:
    """Signed 32-bit key from the mission id (a collision only makes two missions exclusive)."""
    return int.from_bytes(mission_id.bytes[:4], "big", signed=True)


async def _release(conn: AsyncConnection, namespace: int, key: int, locked: bool) -> None:
    """Unlock on the very connection that locked, then close it (never reuse it).

    A failed or false unlock invalidates the connection; closing the backend connection drops
    every session-level lock it held, so the lease cannot outlive this call."""
    try:
        if locked:
            freed = await asyncio.wait_for(
                conn.scalar(
                    text("SELECT pg_advisory_unlock(:ns, :key)"), {"ns": namespace, "key": key}
                ),
                _RELEASE_TIMEOUT,
            )
            if freed is not True:
                log.error(
                    "advisory unlock (%s, %s) returned %r: dropping the connection",
                    namespace,
                    key,
                    freed,
                )
                await conn.invalidate()
    except BaseException:
        log.exception("advisory unlock (%s, %s) failed: dropping the connection", namespace, key)
        with contextlib.suppress(Exception):
            await conn.invalidate()
    finally:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(conn.close(), _RELEASE_TIMEOUT)


async def _shielded(coro: Awaitable[None]) -> None:
    """Run ``coro`` to completion even if the caller is cancelled meanwhile (re-raised after)."""
    task = asyncio.ensure_future(coro)
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            if task.cancelled():
                raise
            cancelled = True
    if cancelled:
        raise asyncio.CancelledError
    task.result()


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
        engine = lease_engine(sessions)
        if engine is None or engine.dialect.name != "postgresql":
            yield  # in-process guard only (SQLite in tests)
            return
        key = _key(ident)
        conn = await engine.connect()  # dedicated: a NullPool connection nobody else can get
        locked = False
        try:
            conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
            got = await conn.scalar(
                text("SELECT pg_try_advisory_lock(:ns, :key)"), {"ns": namespace, "key": key}
            )
            locked = bool(got)
            if not locked:
                raise busy(f"{what} {ident} is already being run by another process")
            yield
        finally:
            await _shielded(_release(conn, namespace, key, locked))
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
