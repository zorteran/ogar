"""engine.max_concurrent_missions: a queue in front of the mission driver, and what a restart
does to it. Also the instance facts GET /api/session reports to the UI."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.api import app as api_module
from ogar.api.app import app
from ogar.db.models import Base
from ogar.db.session import SessionFactory, make_session_factory
from ogar.domain.models import Operation
from ogar.hunt.gate import MissionGate
from ogar.hunt.recovery import queued_to_restart, recover_interrupted
from ogar.services import auth
from tests.conftest import ANALYST
from tests.helpers import scripted_team


@pytest.fixture
async def sessions(tmp_path: Path) -> AsyncIterator[SessionFactory]:
    """A database with one connection per session, like PostgreSQL. The shared fixture uses a
    single StaticPool connection: there a concurrent reader's ROLLBACK (every closed read-only
    session issues one) silently discards another session's flushed, uncommitted write, which
    made the ``queued`` status write vanish about one run in four. Missions run concurrently
    here, so this file needs real connection isolation."""
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{tmp_path / 'gate.db'}", connect_args={"timeout": 30}
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield make_session_factory(engine)
    await engine.dispose()


@pytest.fixture
async def client(deps: Deps) -> AsyncIterator[httpx.AsyncClient]:
    app.state.deps = deps
    app.state.tasks = set()
    deps.llm = scripted_team()
    deps.settings.engine.planner_debounce_s = 0.0
    deps.mission_gate = MissionGate(1)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        yield http


async def _start(client: httpx.AsyncClient, operation: Operation, text: str) -> str:
    created = await client.post(
        f"/api/operations/{operation.id}/missions", json={"input_text": text, "start": True}
    )
    assert created.status_code == 201
    return str(created.json()["id"])


async def _status(client: httpx.AsyncClient, mission_id: str) -> dict[str, Any]:
    mission: dict[str, Any] = (await client.get(f"/api/missions/{mission_id}")).json()["mission"]
    return mission


async def _until(client: httpx.AsyncClient, mission_id: str, status: str) -> dict[str, Any]:
    for _ in range(200):
        mission = await _status(client, mission_id)
        if mission["status"] == status:
            return mission
        await asyncio.sleep(0.02)
    raise AssertionError(f"mission {mission_id} never became {status}: {mission['status']}")


async def _finish() -> None:
    await asyncio.gather(*list(app.state.tasks))


async def test_second_mission_waits_for_the_first_then_runs(
    client: httpx.AsyncClient, operation: Operation, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = roles.run_intake
    release = asyncio.Event()
    started: list[str] = []

    async def intake(deps: Deps, op: Operation, mission_id: uuid.UUID) -> Any:
        started.append(str(mission_id))
        if len(started) == 1:
            await release.wait()  # the first mission holds the only slot
        return await real(deps, op, mission_id)

    monkeypatch.setattr(roles, "run_intake", intake)
    first = await _start(client, operation, "Look for C2 beaconing (first)")
    second = await _start(client, operation, "Look for C2 beaconing (second)")
    third = await _start(client, operation, "Look for C2 beaconing (third)")

    queued = await _until(client, second, "queued")
    assert queued["queue_position"] == 1
    assert (await _until(client, third, "queued"))["queue_position"] == 2
    assert (await _status(client, first))["queue_position"] is None
    listed = {
        m["id"]: m for m in (await client.get(f"/api/operations/{operation.id}/missions")).json()
    }
    assert listed[second]["status"] == "queued" and listed[second]["queue_position"] == 1
    assert listed[third]["queue_position"] == 2
    assert started == [first]  # nothing of the others has run

    release.set()
    await _finish()
    assert started == [first, second, third]  # order preserved
    for mission_id in (first, second, third):
        mission = await _status(client, mission_id)
        assert mission["status"] == "closed" and mission["queue_position"] is None
    assert deps_gate(client).running == 0


def deps_gate(client: httpx.AsyncClient) -> MissionGate:
    gate: MissionGate = app.state.deps.mission_gate
    return gate


async def test_five_missions_run_strictly_in_creation_order(
    client: httpx.AsyncClient, operation: Operation, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = roles.run_intake
    started: list[str] = []

    async def intake(deps: Deps, op: Operation, mission_id: uuid.UUID) -> Any:
        started.append(str(mission_id))
        return await real(deps, op, mission_id)

    monkeypatch.setattr(roles, "run_intake", intake)
    ids = [await _start(client, operation, f"Look for C2 beaconing ({n})") for n in range(5)]
    await _finish()
    assert started == ids
    for mission_id in ids:
        assert (await _status(client, mission_id))["status"] == "closed"


async def test_failing_first_mission_releases_the_slot(
    client: httpx.AsyncClient, operation: Operation, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = roles.run_intake
    release = asyncio.Event()
    calls: list[str] = []

    async def intake(deps: Deps, op: Operation, mission_id: uuid.UUID) -> Any:
        calls.append(str(mission_id))
        if len(calls) == 1:
            await release.wait()
            raise RuntimeError("model endpoint down")
        return await real(deps, op, mission_id)

    monkeypatch.setattr(roles, "run_intake", intake)
    first = await _start(client, operation, "Look for C2 beaconing (first)")
    second = await _start(client, operation, "Look for C2 beaconing (second)")
    await _until(client, second, "queued")
    release.set()
    await _finish()
    assert (await _status(client, first))["status"] == "failed"
    assert (await _status(client, second))["status"] == "closed"
    assert deps_gate(client).running == 0


async def test_cancelled_waiter_leaves_the_queue(deps: Deps, operation: Operation) -> None:
    gate = MissionGate(1)
    holder = await deps.hunt.create_mission(
        operation, title="holder", input_text="holder text", actor=ANALYST
    )
    waiting = await deps.hunt.create_mission(
        operation, title="waiting", input_text="waiting text", actor=ANALYST
    )

    async def wait() -> None:
        async with gate.slot(deps.hunt, waiting.id):
            pass

    async with gate.slot(deps.hunt, holder.id):
        task = asyncio.create_task(wait())
        for _ in range(100):
            if gate.queue_position(waiting.id) == 1:
                break
            await asyncio.sleep(0.01)
        assert gate.queue_position(waiting.id) == 1
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert gate.queue_position(waiting.id) is None
    assert gate.running == 0
    # a slot is free again for anybody
    async with gate.slot(deps.hunt, waiting.id):
        assert gate.running == 1


async def test_queued_missions_are_started_again_after_a_restart(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    older = await deps.hunt.create_mission(
        operation, title="older", input_text="Look for C2 beaconing (older)", actor=ANALYST
    )
    newer = await deps.hunt.create_mission(
        operation, title="newer", input_text="Look for C2 beaconing (newer)", actor=ANALYST
    )
    alert = await deps.hunt.create_mission(
        operation,
        title="alert",
        input_text="Look for C2 beaconing (alert)",
        input_kind="alert",
        actor=ANALYST,
    )
    for row in (newer, older, alert):
        await deps.hunt.set_status(row.id, "queued")

    # not touched by the CLI's recovery (it cannot tell them from orphans of another process)
    assert await recover_interrupted(deps) == []
    assert (await deps.hunt.get_mission(alert.id)).status == "queued"
    # what the server does at startup: alert triage missions are failed (the triage that would
    # judge them died), the others are restarted oldest first
    assert [m for _, m in await queued_to_restart(deps)] == [older.id, newer.id]
    done = await recover_interrupted(deps, include_queued=True)
    assert [r.mission_id for r in done] == [alert.id]
    assert (await deps.hunt.get_mission(alert.id)).status == "failed"

    await api_module._restart_queued(app, deps)
    await _finish()
    assert (await deps.hunt.get_mission(older.id)).status == "closed"
    assert (await deps.hunt.get_mission(newer.id)).status == "closed"


async def test_session_says_what_kind_of_instance_it_is(
    client: httpx.AsyncClient, deps: Deps
) -> None:
    info = (await client.get("/api/session", headers={"X-Ogar-User": "anna"})).json()
    assert info["auth_mode"] == "none" and info["user"] == "anna" and info["role"] == "admin"
    assert info["four_eyes"] is False  # nobody can be told apart without sign-in
    assert info["max_concurrent_missions"] == deps.settings.engine.max_concurrent_missions == 2

    deps.settings.api.auth = "token"
    try:
        async with deps.sessions() as session, session.begin():
            token = await auth.create_token(session, name="wiktor", role="lead", actor=ANALYST)
        info = (
            await client.get("/api/session", headers={"Authorization": f"Bearer {token}"})
        ).json()
        assert info["auth_mode"] == "token" and info["user"] == "wiktor"
        assert info["four_eyes"] is True and info["role"] == "lead"
        deps.settings.api.require_second_approver = False
        info = (
            await client.get("/api/session", headers={"Authorization": f"Bearer {token}"})
        ).json()
        assert info["four_eyes"] is False
    finally:
        deps.settings.api.auth = "none"
        deps.settings.api.require_second_approver = True
