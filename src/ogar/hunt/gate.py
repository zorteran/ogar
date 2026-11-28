"""A limit on missions driven at once by one process, with a first-in-first-out queue.

Every mission competes for the same model endpoint; five at once on one local model make each
of them (and interactive chat) many times slower. The gate lets ``engine.max_concurrent_missions``
missions through; the rest wait with status ``queued`` and move up as slots free. The gate is
owned by :class:`ogar.agents.deps.Deps`, so two ``Deps`` (two tests, two processes) never share
one. It is in memory only: a restart forgets the queue, and
:func:`ogar.hunt.recovery.queued_to_restart` rebuilds it from the database.
"""

from __future__ import annotations

import asyncio
import uuid
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress

from ogar.hunt.service import HuntService

QUEUED = "queued"


class MissionGate:
    def __init__(self, limit: int) -> None:
        if limit < 1:
            raise ValueError("max_concurrent_missions must be at least 1")
        self.limit = limit
        self._running = 0
        self._waiters: deque[tuple[uuid.UUID, asyncio.Future[None]]] = deque()

    @property
    def running(self) -> int:
        return self._running

    def queue_position(self, mission_id: uuid.UUID) -> int | None:
        """1 = next in line; ``None`` when the mission is not waiting here."""
        for index, (waiting, _) in enumerate(self._waiters, start=1):
            if waiting == mission_id:
                return index
        return None

    def _release(self) -> None:
        self._running -= 1
        while self._waiters and self._running < self.limit:
            _, future = self._waiters.popleft()
            if not future.done():  # a cancelled waiter is skipped
                self._running += 1
                future.set_result(None)

    @asynccontextmanager
    async def slot(self, hunt: HuntService, mission_id: uuid.UUID) -> AsyncIterator[None]:
        """Hold a driving slot for the mission. When none is free the mission is marked
        ``queued`` until its turn, then back to ``open``. Always released, also when the work
        fails or the task is cancelled."""
        if self._running < self.limit and not self._waiters:
            self._running += 1
        else:
            future: asyncio.Future[None] = asyncio.get_running_loop().create_future()
            entry = (mission_id, future)
            self._waiters.append(entry)
            try:
                await hunt.set_status(mission_id, QUEUED, event="mission.queued")
                await future
            except BaseException:
                if future.done() and not future.cancelled():
                    self._release()  # the slot was handed over just before the cancel
                else:
                    with suppress(ValueError):
                        self._waiters.remove(entry)
                raise
            try:
                await hunt.set_status(mission_id, "open", event="mission.dequeued")
            except BaseException:
                self._release()
                raise
        try:
            yield
        finally:
            self._release()
