"""Four-eyes: the human who requested a write cannot approve it (api.require_second_approver)."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import select

from ogar.actuator.service import ActionError, Actuator
from ogar.config import Settings
from ogar.db.models import ActionRequestRow, AuditLogRow
from ogar.db.session import SessionFactory
from ogar.domain.models import SYSTEM, Actor, Operation
from tests.conftest import make_scope


async def _setup(
    sessions: SessionFactory, operation: Operation, settings: Settings
) -> tuple[Actuator, Operation, list[dict[str, Any]]]:
    executed: list[dict[str, Any]] = []

    async def tag(_: Settings, op: Operation, params: dict[str, Any]) -> dict[str, Any]:
        executed.append(params)
        return {"success": True}

    actuator = Actuator(sessions, settings)
    actuator.register("arkime.tag_sessions", tag)
    allowed = operation.model_copy(
        update={"scope": make_scope(allowed_actions=["arkime.tag_sessions"])}
    )
    return actuator, allowed, executed


def _settings(**api: Any) -> Settings:
    return Settings.model_validate({"api": api})


async def _request(actuator: Actuator, op: Operation, by: Actor) -> uuid.UUID:
    row = await actuator.request(
        op, kind="arkime.tag_sessions", summary="s", params={"n": 1}, actor=by
    )
    return row.id


async def test_requester_cannot_approve_own_action(
    sessions: SessionFactory, operation: Operation
) -> None:
    actuator, op, executed = await _setup(sessions, operation, Settings())
    alice = Actor(type="human", id="alice")
    action_id = await _request(actuator, op, alice)
    # identities are compared normalised: case and padding do not make a second person
    for me in (alice, Actor(type="human", id="Alice ")):
        with pytest.raises(ActionError) as caught:
            await actuator.decide(op, action_id, approve=True, actor=me)
        assert caught.value.code == "self_approval"
    assert executed == []
    async with sessions() as session:
        row = await session.get(ActionRequestRow, action_id)
        assert row is not None and row.status == "pending" and row.decided_by is None
        refusals = [
            a
            for a in (await session.execute(select(AuditLogRow))).scalars()
            if a.action == "action.approval_refused"
        ]
    assert len(refusals) == 2 and refusals[0].outcome == "self_approval"

    done = await actuator.decide(op, action_id, approve=True, actor=Actor(type="human", id="bob"))
    assert done.status == "executed" and done.decided_by == "human:bob" and executed == [{"n": 1}]


async def test_requester_can_reject_own_action(
    sessions: SessionFactory, operation: Operation
) -> None:
    actuator, op, executed = await _setup(sessions, operation, Settings())
    alice = Actor(type="human", id="alice")
    action_id = await _request(actuator, op, alice)
    row = await actuator.decide(op, action_id, approve=False, actor=alice)
    assert row.status == "rejected" and row.decided_by == "human:alice" and executed == []


@pytest.mark.parametrize("requester", [Actor(type="agent", id="worker:1"), SYSTEM])
async def test_agent_or_system_request_is_approved_by_any_human(
    sessions: SessionFactory, operation: Operation, requester: Actor
) -> None:
    actuator, op, executed = await _setup(sessions, operation, Settings())
    action_id = await _request(actuator, op, requester)
    done = await actuator.decide(op, action_id, approve=True, actor=Actor(type="human", id="ui"))
    assert done.status == "executed" and executed == [{"n": 1}]


async def test_second_approver_rule_can_be_switched_off(
    sessions: SessionFactory, operation: Operation
) -> None:
    actuator, op, executed = await _setup(
        sessions, operation, _settings(require_second_approver=False)
    )
    alice = Actor(type="human", id="alice")
    done = await actuator.decide(op, await _request(actuator, op, alice), approve=True, actor=alice)
    assert done.status == "executed" and executed == [{"n": 1}]


async def test_second_approver_rule_is_skipped_without_sign_in(
    sessions: SessionFactory, operation: Operation
) -> None:
    """api.auth none: everybody is 'human:ui', the rule cannot hold; the API says so instead."""
    settings = _settings(auth="none")
    assert settings.api.four_eyes is False
    actuator, op, executed = await _setup(sessions, operation, settings)
    ui = Actor(type="human", id="ui")
    done = await actuator.decide(op, await _request(actuator, op, ui), approve=True, actor=ui)
    assert done.status == "executed" and executed == [{"n": 1}]
