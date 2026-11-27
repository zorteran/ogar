"""One driver per mission.

A mission is driven by one planner loop. Two of them (the API and a CLI ``mission resume``, or
two API replicas) would each wake a planner on the same state and assign the same work twice.
The lease is a PostgreSQL session-level advisory lock held on a dedicated connection for as long
as the mission runs: it disappears with the process, so a crash never leaves a mission locked.
Other databases (SQLite in tests) get an in-process guard, which is all a single process needs.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import text

from ogar.db.session import SessionFactory
from ogar.hunt.service import HuntError

#: first key of the two-int advisory lock: keeps mission leases apart from any other lock
_NAMESPACE = 0x0647_4152  # "OGAR", shortened to fit a signed int4

_local: set[uuid.UUID] = set()


class MissionBusyError(HuntError):
    """Another process (or task) is already running this mission."""


def _key(mission_id: uuid.UUID) -> int:
    """Signed 32-bit key from the mission id (a collision only makes two missions exclusive)."""
    return int.from_bytes(mission_id.bytes[:4], "big", signed=True)


@asynccontextmanager
async def mission_lease(sessions: SessionFactory, mission_id: uuid.UUID) -> AsyncIterator[None]:
    """Hold the right to drive ``mission_id``; raises ``MissionBusyError`` when it is taken."""
    if mission_id in _local:
        raise MissionBusyError(f"mission {mission_id} is already running in this process")
    _local.add(mission_id)
    try:
        async with sessions() as session:
            postgres = session.get_bind().dialect.name == "postgresql"
            if postgres:
                got = await session.scalar(
                    text("SELECT pg_try_advisory_lock(:ns, :key)"),
                    {"ns": _NAMESPACE, "key": _key(mission_id)},
                )
                await session.commit()  # the lock belongs to the connection, not the transaction
                if not got:
                    raise MissionBusyError(
                        f"mission {mission_id} is already being run by another process"
                    )
            try:
                yield
            finally:
                if postgres:
                    await session.execute(
                        text("SELECT pg_advisory_unlock(:ns, :key)"),
                        {"ns": _NAMESPACE, "key": _key(mission_id)},
                    )
                    await session.commit()
    finally:
        _local.discard(mission_id)
