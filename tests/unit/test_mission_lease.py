"""One driver per mission (in-process guard; the PostgreSQL lock has an integration test)."""

from __future__ import annotations

import uuid

import pytest

from ogar.agents.deps import Deps
from ogar.hunt.lease import MissionBusyError, mission_lease


async def test_second_driver_is_refused_and_the_lease_is_released(deps: Deps) -> None:
    mission, other = uuid.uuid4(), uuid.uuid4()
    async with mission_lease(deps.sessions, mission):
        with pytest.raises(MissionBusyError):
            async with mission_lease(deps.sessions, mission):
                pass
        async with mission_lease(deps.sessions, other):  # another mission is not affected
            pass
    async with mission_lease(deps.sessions, mission):  # free again after the first driver left
        pass


async def test_lease_is_released_when_the_driver_crashes(deps: Deps) -> None:
    mission = uuid.uuid4()
    with pytest.raises(RuntimeError):
        async with mission_lease(deps.sessions, mission):
            raise RuntimeError("boom")
    async with mission_lease(deps.sessions, mission):
        pass
