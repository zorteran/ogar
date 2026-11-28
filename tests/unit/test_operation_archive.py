"""Archiving an operation (read-only, reversible) and deleting an empty one."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from ogar.actuator.service import Actuator
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.api.app import app
from ogar.backends.base import QueryLanguage
from ogar.config import Settings
from ogar.db.models import (
    ActionRequestRow,
    AuditLogRow,
    GraphNodeRow,
    HuntScheduleRow,
    MissionRow,
    OperationRow,
)
from ogar.db.session import SessionFactory
from ogar.dco import phases
from ogar.dco.inventory import import_inventory_text
from ogar.domain.models import Actor, Operation, OperationArchivedError, QueryContext
from ogar.graphs import store
from ogar.graphs.kinds import AlertGroup, Graph
from ogar.hunt import alert_queue, recurring
from ogar.services import operations
from tests.conftest import ANALYST, make_scope

LEAD = Actor(type="human", id="lead")


@pytest.fixture
async def client(deps: Deps) -> AsyncIterator[httpx.AsyncClient]:
    app.state.deps = deps
    app.state.tasks = set()
    if hasattr(app.state, "jobs"):
        del app.state.jobs
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        yield http


async def _archive(
    sessions: SessionFactory, operation: Operation, reason: str = "finished test"
) -> Operation:
    async with sessions() as session, session.begin():
        return await operations.archive_operation(session, operation.id, reason=reason, actor=LEAD)


async def _audit(sessions: SessionFactory, action: str) -> list[AuditLogRow]:
    async with sessions() as session:
        return list(
            (await session.execute(select(AuditLogRow).where(AuditLogRow.action == action)))
            .scalars()
            .all()
        )


async def _new_operation(sessions: SessionFactory, name: str, **row: Any) -> uuid.UUID:
    op_id = uuid.uuid4()
    async with sessions() as session, session.begin():
        session.add(
            OperationRow(
                id=op_id,
                name=name,
                phase="prepare",
                classification="JAWNE",
                scope=make_scope().model_dump(mode="json"),
                **row,
            )
        )
    return op_id


async def _mission(sessions: SessionFactory, op_id: uuid.UUID, status: str = "open") -> uuid.UUID:
    mission_id = uuid.uuid4()
    async with sessions() as session, session.begin():
        session.add(
            MissionRow(
                id=mission_id,
                operation_id=op_id,
                title="beaconing",
                input_kind="text",
                input_text="look for beaconing",
                status=status,
                classification="JAWNE",
                created_by="human:tester",
            )
        )
    return mission_id


# ------------------------------------------------------------------ archive / unarchive


async def test_archive_and_unarchive_leave_audit_rows_and_the_reason(
    sessions: SessionFactory, operation: Operation
) -> None:
    archived = await _archive(sessions, operation, "  engagement over  ")
    assert archived.archived and archived.archive_reason == "engagement over"
    assert archived.archived_by == "human:lead" and archived.archived_at is not None
    rows = await _audit(sessions, "operation.archived")
    assert [r.detail["reason"] for r in rows] == ["engagement over"]
    assert rows[0].operation_id == operation.id

    with pytest.raises(operations.OperationStateError) as twice:
        await _archive(sessions, operation)
    assert twice.value.code == "already_archived"

    async with sessions() as session, session.begin():
        active = await operations.unarchive_operation(session, operation.name, actor=LEAD)
    assert not active.archived and active.archive_reason is None
    assert (await _audit(sessions, "operation.unarchived"))[0].detail["was"]["reason"]
    async with sessions() as session, session.begin():
        with pytest.raises(operations.OperationStateError) as not_archived:
            await operations.unarchive_operation(session, operation.id, actor=LEAD)
    assert not_archived.value.code == "not_archived"


async def test_a_reason_is_required(sessions: SessionFactory, operation: Operation) -> None:
    for bad in ("", "  ab ", "x" * 501):
        with pytest.raises(ValueError, match="reason"):
            await _archive(sessions, operation, bad)


async def test_archiving_is_refused_while_work_is_going_on(
    sessions: SessionFactory, operation: Operation
) -> None:
    running = await _mission(sessions, operation.id, "running")
    actuator = Actuator(sessions, Settings())
    actuator.register("noop", _noop)
    allowed = operation.model_copy(update={"scope": make_scope(allowed_actions=["noop"])})
    pending = await actuator.request(allowed, kind="noop", summary="s", params={}, actor=ANALYST)
    with pytest.raises(operations.OperationBusyError) as busy:
        async with sessions() as session, session.begin():
            await operations.archive_operation(
                session,
                operation.id,
                reason="done",
                actor=LEAD,
                jobs=[{"id": "j1", "kind": "discovery"}],
            )
    found = busy.value.blockers
    assert [m["id"] for m in found["missions"]] == [str(running)]
    assert [a["id"] for a in found["actions"]] == [str(pending.id)]
    assert found["jobs"] == [{"id": "j1", "kind": "discovery"}]
    assert busy.value.code == "operation_busy"
    # the failed attempt left no trace on the operation
    assert not (await _get(sessions, operation)).archived

    async with sessions() as session, session.begin():
        row = await session.get(MissionRow, running)
        assert row is not None
        row.status = "closed"
        action = await session.get(ActionRequestRow, pending.id)
        assert action is not None
        action.status = "rejected"
    assert (await _archive(sessions, operation)).archived


async def _get(sessions: SessionFactory, operation: Operation) -> Operation:
    async with sessions() as session:
        return await operations.get_operation(session, operation.id)


async def _noop(settings: Any, op: Operation, params: dict[str, Any]) -> dict[str, Any]:
    return {"ok": True}


async def test_list_filter_defaults_to_active(
    sessions: SessionFactory, operation: Operation
) -> None:
    other = await _new_operation(sessions, "op-old")
    await _archive(sessions, await _get_by_id(sessions, other))
    async with sessions() as session:
        assert [o.name for o in await operations.list_operations(session)] == ["op-test"]
        assert [o.name for o in await operations.list_operations(session, "archived")] == ["op-old"]
        assert {o.name for o in await operations.list_operations(session, "all")} == {
            "op-test",
            "op-old",
        }


async def _get_by_id(sessions: SessionFactory, op_id: uuid.UUID) -> Operation:
    async with sessions() as session:
        return await operations.get_operation(session, op_id)


# ------------------------------------------------------------------ every write choke point


async def test_service_layer_refuses_writes_on_an_archived_operation(
    deps: Deps, sessions: SessionFactory, operation: Operation
) -> None:
    mission_id = await _mission(sessions, operation.id)
    schedule = HuntScheduleRow(
        id=uuid.uuid4(),
        operation_id=operation.id,
        mission_id=mission_id,
        interval_hours=1,
        window_hours=1,
        created_by="human:tester",
    )
    async with sessions() as session, session.begin():
        session.add(schedule)
    assert [s.id for s in await recurring.due_schedules(deps)] == [schedule.id]
    node = await deps.hunt.add_note(mission_id, text="before", actor=ANALYST)
    assert node is not None
    archived = await _archive(sessions, operation)
    assert await recurring.due_schedules(deps) == []  # scheduled hunts do not fire

    actuator = Actuator(sessions, deps.settings)
    actuator.register("noop", _noop)
    deps.actuator = actuator
    ctx = QueryContext(operation=archived, actor=ANALYST)
    calls: dict[str, Any] = {
        "create_mission": lambda: deps.hunt.create_mission(
            archived, title="t", input_text="look", actor=ANALYST
        ),
        "run_mission": lambda: run_mission(deps, archived, mission_id),
        "note": lambda: deps.hunt.add_note(mission_id, text="x", actor=ANALYST),
        "lead": lambda: deps.hunt.update_lead(
            mission_id, "abc", status="accepted", assignee=None, actor=ANALYST
        ),
        "action_request": lambda: actuator.request(
            archived, kind="noop", summary="s", params={}, actor=ANALYST
        ),
        "action_decision": lambda: actuator.decide(
            archived, uuid.uuid4(), approve=False, actor=ANALYST
        ),
        "query": lambda: deps.query.run(ctx, language=QueryLanguage.KQL, text="*", target="logs-*"),
        "alert_sync": lambda: alert_queue.sync(deps, archived, ANALYST),
        "alert_triage_next": lambda: alert_queue.triage_next(deps, archived, ANALYST),
        "schedule_add": lambda: recurring.add_schedule(
            deps, archived, mission_id, interval_hours=1, window_hours=1, actor=ANALYST
        ),
    }
    for name, call in calls.items():
        with pytest.raises(OperationArchivedError) as refused:
            await call()
        assert refused.value.code == "operation_archived", name
    async with sessions() as session, session.begin():
        with pytest.raises(OperationArchivedError):
            await operations.update_scope(
                session, archived.id, scope=make_scope(), reason="widen", actor=LEAD
            )
        with pytest.raises(OperationArchivedError):
            await import_inventory_text(session, archived, "ws-01\n", source="x", actor=LEAD)
        with pytest.raises(OperationArchivedError):
            await phases.advance(session, archived, actor=LEAD)
    await deps.hunt.snapshot(mission_id)  # reading keeps working

    async with sessions() as session, session.begin():
        active = await operations.unarchive_operation(session, archived.id, actor=LEAD)
    assert (await deps.hunt.create_mission(active, title="t", input_text="look", actor=ANALYST)).id


async def test_api_refuses_writes_on_an_archived_operation_and_still_reads(
    client: httpx.AsyncClient, deps: Deps, sessions: SessionFactory, operation: Operation
) -> None:
    mission_id = await _mission(sessions, operation.id)
    deps.actuator = Actuator(sessions, deps.settings)
    base = f"/api/operations/{operation.id}"
    archived = await client.post(f"{base}/archive", json={"reason": "engagement over"})
    assert archived.status_code == 200
    body = archived.json()
    assert body["archive_reason"] == "engagement over" and body["archived_at"]
    assert body["archived_by"] == "human:ui"

    writes = [
        ("post", f"{base}/missions", {"input_text": "Look for C2 beaconing", "start": False}),
        ("post", f"{base}/jobs", {"kind": "discovery"}),
        ("post", f"{base}/jobs", {"kind": "alert_sync"}),
        ("put", f"{base}/focus", {"actor_ids": [], "technique_ids": [], "report_ids": []}),
        ("post", f"/api/missions/{mission_id}/notes", {"text": "a note"}),
        ("post", f"/api/missions/{mission_id}/chat", {"message": "what now?"}),
        ("post", f"{base}/inventory", None),
        ("post", f"{base}/findings/abcd/review", {"verdict": "benign", "reason": "known"}),
    ]
    for method, url, payload in writes:
        sent = await client.request(
            method.upper(),
            url,
            **({"json": payload} if payload is not None else {"content": b"ws-01"}),
        )
        assert sent.status_code == 409, (url, sent.text)
        assert sent.json()["code"] == "operation_archived", url
    scope = {"sources": {"default": ["logs-*"]}, "window": {"days": 7}, "reason": "widen it"}
    changed = await client.put(f"{base}/scope", json=scope)
    assert changed.status_code == 409 and changed.json()["code"] == "operation_archived"
    decision = await client.post(f"{base}/actions/{uuid.uuid4()}/decision", json={"approve": False})
    assert decision.status_code == 409 and decision.json()["code"] == "operation_archived"

    for read in (
        f"{base}/missions",
        f"{base}/summary",
        f"{base}/ledger",
        f"{base}/actions",
        f"{base}/findings",
        f"{base}/inventory",
        f"{base}/focus",
        f"/api/missions/{mission_id}",
        f"/api/missions/{mission_id}/ledger",
    ):
        assert (await client.get(read)).status_code == 200, read

    shown = (await client.get(base.replace(f"/{operation.id}", "") + "?archived=all")).json()
    assert shown[0]["archived_at"]
    assert (await client.post(f"{base}/unarchive")).status_code == 200
    created = await client.post(
        f"{base}/missions", json={"input_text": "Look for C2 beaconing", "start": False}
    )
    assert created.status_code == 201


async def test_api_list_filter_archive_busy_and_roles(
    client: httpx.AsyncClient, deps: Deps, sessions: SessionFactory, operation: Operation
) -> None:
    other = await _new_operation(sessions, "op-two")
    await _mission(sessions, operation.id, "running")
    busy = await client.post(f"/api/operations/{operation.id}/archive", json={"reason": "wrap up"})
    assert busy.status_code == 409
    assert busy.json()["code"] == "operation_busy"
    assert len(busy.json()["blockers"]["missions"]) == 1
    short = await client.post(f"/api/operations/{other}/archive", json={"reason": "no"})
    assert short.status_code == 422
    assert (
        await client.post(f"/api/operations/{other}/archive", json={"reason": "wrap up"})
    ).status_code == 200
    again = await client.post(f"/api/operations/{other}/archive", json={"reason": "wrap up"})
    assert again.status_code == 409 and again.json()["code"] == "already_archived"
    assert (await client.post(f"/api/operations/{operation.id}/unarchive")).json()["code"] == (
        "not_archived"
    )

    names = lambda r: sorted(o["name"] for o in r.json())  # noqa: E731
    assert names(await client.get("/api/operations")) == ["op-test"]
    assert names(await client.get("/api/operations?archived=false")) == ["op-test"]
    assert names(await client.get("/api/operations?archived=true")) == ["op-two"]
    assert names(await client.get("/api/operations?archived=all")) == ["op-test", "op-two"]
    assert (await client.get("/api/operations?archived=maybe")).status_code == 422

    # a running job blocks too (the registry is the API's own memory)
    deps.settings.api.auth = "token"
    denied = await client.post(f"/api/operations/{operation.id}/archive", json={"reason": "abc"})
    assert denied.status_code == 401
    deps.settings.api.auth = "none"


async def test_overview_counts_and_last_activity(
    client: httpx.AsyncClient, sessions: SessionFactory, operation: Operation
) -> None:
    quiet = await _new_operation(sessions, "op-quiet")
    await _mission(sessions, operation.id, "running")
    await _mission(sessions, operation.id, "closed")
    rows = {r["id"]: r for r in (await client.get("/api/operations/overview")).json()}
    busy = rows[str(operation.id)]
    assert busy["missions"] == 2 and busy["missions_running"] == 1
    assert busy["pending_actions"] == 0 and busy["findings"] == 0 and busy["gaps"] == 0
    assert rows[str(quiet)]["missions"] == 0
    assert datetime.fromisoformat(busy["last_activity"]) > datetime.now(UTC) - timedelta(minutes=5)


# ------------------------------------------------------------------ delete


async def test_an_empty_operation_is_deleted_with_its_own_graph_rows_and_keeps_audit(
    client: httpx.AsyncClient, sessions: SessionFactory
) -> None:
    op_id = await _new_operation(sessions, "op-empty", environment="default")
    async with sessions() as session, session.begin():
        await store.upsert_node(
            session,
            graph=Graph.ENV,
            scope=str(op_id),
            kind="alert_group",
            props=AlertGroup(
                signature="s",
                kind="log_rule",
                entity="h",
                entity_kind="host",
                first_seen="2026-11-01T00:00:00+00:00",
                last_seen="2026-11-01T00:00:00+00:00",
            ),
            classification="JAWNE",
            actor=ANALYST,
        )
        session.add(
            AuditLogRow(
                actor_type="human",
                actor_id="x",
                action="operation.create",
                operation_id=op_id,
                outcome="ok",
                detail={},
            )
        )
    wrong = await client.delete(f"/api/operations/{op_id}", params={"confirm": "op-emptyy"})
    assert wrong.status_code == 422 and wrong.json()["code"] == "confirmation_mismatch"
    missing = await client.delete(f"/api/operations/{op_id}")
    assert missing.status_code == 422

    done = await client.delete(f"/api/operations/{op_id}", params={"confirm": "op-empty"})
    assert done.status_code == 200, done.text
    assert done.json()["removed"]["graph_nodes"] == {"alert_group": 1}
    async with sessions() as session:
        assert await session.get(OperationRow, op_id) is None
        assert (
            await session.execute(select(GraphNodeRow).where(GraphNodeRow.scope == str(op_id)))
        ).first() is None
    kept = [r for r in await _audit(sessions, "operation.create") if r.operation_id == op_id]
    assert kept, "the audit rows of the deleted operation stay"
    deleted = (await _audit(sessions, "operation.deleted"))[0]
    assert deleted.operation_id == op_id
    assert deleted.detail["name"] == "op-empty" and deleted.detail["environment"] == "default"
    assert deleted.detail["removed"]["graph_nodes"] == {"alert_group": 1}
    assert (
        await client.delete(f"/api/operations/{op_id}", params={"confirm": "op-empty"})
    ).status_code == 404


async def test_a_non_empty_operation_is_not_deleted(
    client: httpx.AsyncClient, deps: Deps, sessions: SessionFactory, operation: Operation
) -> None:
    await _mission(sessions, operation.id)
    async with sessions() as session, session.begin():
        await store.upsert_node(
            session,
            graph=Graph.ENV,
            scope=str(operation.id),
            kind="alert_group",
            props=AlertGroup(
                signature="s",
                kind="log_rule",
                entity="h",
                entity_kind="host",
                first_seen="2026-11-01T00:00:00+00:00",
                last_seen="2026-11-01T00:00:00+00:00",
                verdict="false_positive",
            ),
            classification="JAWNE",
            actor=ANALYST,
        )
    refused = await client.delete(f"/api/operations/{operation.id}", params={"confirm": "op-test"})
    assert refused.status_code == 409
    assert refused.json()["code"] == "operation_not_empty"
    assert refused.json()["counts"] == {
        "missions": 1,
        "ledger_rows": 1,  # the discovery of the fixture is a ledger row too
        "judged_alert_groups": 1,
    }
    assert "archive it instead" in refused.json()["detail"]
    async with sessions() as session:
        assert await session.get(OperationRow, operation.id) is not None
    assert await _audit(sessions, "operation.deleted") == []


async def test_delete_needs_the_highest_role(
    client: httpx.AsyncClient, deps: Deps, sessions: SessionFactory
) -> None:
    op_id = await _new_operation(sessions, "op-role")
    from ogar.services import auth

    async with sessions() as session, session.begin():
        token = await auth.create_token(session, name="lead-token", role="lead", actor=LEAD)
    deps.settings.api.auth = "token"
    try:
        no = await client.delete(
            f"/api/operations/{op_id}",
            params={"confirm": "op-role"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert no.status_code == 403
        ok = await client.post(
            f"/api/operations/{op_id}/archive",
            json={"reason": "lead may archive"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert ok.status_code == 200
    finally:
        deps.settings.api.auth = "none"
