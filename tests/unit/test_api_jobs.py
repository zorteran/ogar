"""Jobs API: IOC sweep, baseline and detection engineering started from the UI, publication
requests and the findings listing."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from ogar.actuator import detections as actions
from ogar.actuator.service import Actuator
from ogar.agents.deps import Deps
from ogar.api import jobs
from ogar.api.app import app
from ogar.db.models import ActionRequestRow, AuditLogRow, MissionEventRow, OperationRow
from ogar.domain.models import Operation
from ogar.graphs import store
from ogar.graphs.kinds import GLOBAL_SCOPE, Graph, Ioc
from ogar.llm.client import ScriptedLLM, call
from ogar.services import auth
from ogar.services.query import SourceError
from tests.conftest import ANALYST, T0, make_scope
from tests.helpers import C2
from tests.unit.test_detection import _finding, _spec


@pytest.fixture
async def client(deps: Deps) -> AsyncIterator[httpx.AsyncClient]:
    app.state.deps = deps
    app.state.tasks = set()
    app.state.jobs = jobs.JobRegistry()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        yield http


async def _wait(
    client: httpx.AsyncClient, job_id: str, headers: dict[str, str] | None = None
) -> dict[str, Any]:
    for _ in range(400):
        job = (await client.get(f"/api/jobs/{job_id}", headers=headers)).json()
        if job["status"] != "running":
            return job  # type: ignore[no-any-return]
        await asyncio.sleep(0.01)
    raise AssertionError("job did not finish")


async def _start(
    client: httpx.AsyncClient, op: Operation, body: dict[str, Any], **kw: Any
) -> httpx.Response:
    return await client.post(f"/api/operations/{op.id}/jobs", json=body, **kw)


async def _audit(deps: Deps, action: str) -> list[AuditLogRow]:
    async with deps.sessions() as session:
        rows = await session.execute(select(AuditLogRow).where(AuditLogRow.action == action))
        return list(rows.scalars())


async def test_ioc_sweep_job_runs_end_to_end(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    async with deps.sessions() as session, session.begin():
        await store.upsert_nodes(
            session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="ioc",
            items=[Ioc(ioc_type="ipv4", value=C2)],
            classification="JAWNE", actor=ANALYST,
        )  # fmt: skip
    deps.llm = ScriptedLLM([])
    created = await _start(client, operation, {"kind": "ioc_sweep"}, headers={"X-Ogar-User": "ewa"})
    assert created.status_code == 201
    job = created.json()
    assert job["kind"] == "ioc_sweep" and job["actor"] == "human:ewa"
    assert job["params"] == {"kind": "ioc_sweep", "sources": None}
    done = await _wait(client, job["id"])
    assert done["status"] == "done" and done["error"] is None and done["finished_at"]
    result = done["result"]
    assert result["swept"] == 1 and result["queries"] >= 1
    assert result["sightings"][0]["value"] == C2 and result["sightings"][0]["count"] == 30
    assert result["mission_id"] and isinstance(result["notes"], list)

    listed = (await client.get(f"/api/operations/{operation.id}/jobs")).json()
    assert [j["id"] for j in listed] == [job["id"]]
    (start,) = await _audit(deps, "job.start")
    (finish,) = await _audit(deps, "job.finish")
    assert start.object_ref == finish.object_ref == job["id"] and start.actor_id == "ewa"
    assert finish.outcome == "ok" and finish.detail["kind"] == "ioc_sweep"
    async with deps.sessions() as session:
        stmt = select(MissionEventRow.kind).where(MissionEventRow.operation_id == operation.id)
        kinds = set((await session.execute(stmt)).scalars())
    assert {"job.started", "job.finished"} <= kinds


async def test_baseline_job_summarises_sections(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    body = {
        "kind": "baseline",
        "label": "reference",
        "time_from": T0.isoformat(),
        "time_to": (T0 + timedelta(minutes=5)).isoformat(),
    }
    job = (await _start(client, operation, body)).json()
    done = await _wait(client, job["id"])
    assert done["status"] == "done", done["error"]
    assert done["result"]["label"] == "reference"
    (source,) = done["result"]["sources"].values()
    assert set(source) == {"sections", "skipped"}
    assert source["sections"]
    for section in source["sections"].values():
        assert section["keys"] >= 1 and len(section["top"]) <= 3
        assert all(len(pair) == 2 for pair in section["top"])
    assert isinstance(source["skipped"], dict)
    # a half-open window is refused up front
    bad = await _start(client, operation, {"kind": "baseline", "time_from": "2026-11-01T00:00:00Z"})
    assert bad.status_code == 422


async def test_detection_job_and_publication_only_requests(
    client: httpx.AsyncClient, deps: Deps, operation: Operation, tmp_path: Path
) -> None:
    mission_id, finding = await _finding(deps, operation)
    deps.llm = ScriptedLLM([call("propose_elastic_rule", **_spec().model_dump())])
    body = {"kind": "detection", "mission_id": str(mission_id), "finding": finding}
    job = (await _start(client, operation, body)).json()
    done = await _wait(client, job["id"])
    assert done["status"] == "done", done["error"]
    result = done["result"]
    assert result["kind"] == "elastic" and result["slug"] and result["candidate"]
    assert result["validation"]["checks"] and "total_hits" in result["backtest"]
    assert result["backtest"]["fires_on_attack"] is True and result["source"]

    # the mission must belong to the operation
    other = await _start(client, operation, body | {"mission_id": str(uuid.uuid4())})
    assert other.status_code == 404
    # publication: refused while the action kind is not allowed in the operation
    url = f"/api/operations/{operation.id}/detections/{result['ref']}/publish"
    deps.settings.detection.repo_path = tmp_path / "rules-repo"
    deps.actuator = Actuator(deps.sessions, deps.settings)
    deps.actuator.register(actions.REPO_COMMIT, actions.repo_commit)
    refused = await client.post(url, json={"mission_id": str(mission_id)})
    assert refused.status_code == 409 and "not allowed in operation" in refused.json()["detail"]

    async with deps.sessions() as session, session.begin():
        row = await session.get(OperationRow, operation.id)
        assert row is not None
        row.scope = make_scope(allowed_actions=[actions.REPO_COMMIT]).model_dump(mode="json")
    space = await client.post(url, json={"mission_id": str(mission_id), "kibana_space": "dev"})
    assert space.status_code == 422  # not on the allowlist
    unknown = await client.post(
        f"/api/operations/{operation.id}/detections/deadbeef/publish",
        json={"mission_id": str(mission_id)},
    )
    assert unknown.status_code == 404

    created = await client.post(url, json={"mission_id": str(mission_id)})
    assert created.status_code == 201
    (req,) = created.json()
    assert req["kind"] == actions.REPO_COMMIT and req["status"] == "pending"
    async with deps.sessions() as session:
        stored = (await session.execute(select(ActionRequestRow))).scalars().all()
    assert [(r.status, r.result) for r in stored] == [("pending", None)]
    assert not deps.settings.detection.repo_path.exists()  # nothing executed


async def test_failing_jobs_end_failed_with_a_short_message_and_audit_row(
    client: httpx.AsyncClient, deps: Deps, operation: Operation, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def domain(*_: Any) -> dict[str, Any]:
        raise SourceError("source 'nope' is not in the operation scope")

    async def other(*_: Any) -> dict[str, Any]:
        raise RuntimeError("boom")

    monkeypatch.setitem(jobs.RUNNERS, "ioc_sweep", domain)
    monkeypatch.setitem(jobs.RUNNERS, "baseline", other)
    started = await _start(client, operation, {"kind": "ioc_sweep"})
    first = await _wait(client, started.json()["id"])
    assert first["status"] == "failed" and first["result"] is None
    assert first["error"] == "source 'nope' is not in the operation scope"
    started = await _start(client, operation, {"kind": "baseline"})
    second = await _wait(client, started.json()["id"])
    assert second["error"] == "RuntimeError: boom" and "Traceback" not in second["error"]
    finishes = {r.object_ref: r for r in await _audit(deps, "job.finish")}
    assert finishes[first["id"]].outcome == "failed"
    assert finishes[second["id"]].detail["error"] == "RuntimeError: boom"


async def test_at_most_two_running_jobs_per_operation(
    client: httpx.AsyncClient, deps: Deps, operation: Operation, monkeypatch: pytest.MonkeyPatch
) -> None:
    gate = asyncio.Event()

    async def slow(*_: Any) -> dict[str, Any]:
        await gate.wait()
        return {}

    monkeypatch.setitem(jobs.RUNNERS, "ioc_sweep", slow)
    ids = [(await _start(client, operation, {"kind": "ioc_sweep"})).json()["id"] for _ in range(2)]
    third = await _start(client, operation, {"kind": "ioc_sweep"})
    assert third.status_code == 409 and "at most 2" in third.json()["detail"]
    gate.set()
    for job_id in ids:
        assert (await _wait(client, job_id))["status"] == "done"
    assert (await _start(client, operation, {"kind": "ioc_sweep"})).status_code == 201


async def test_registry_keeps_the_newest_fifty_finished_jobs() -> None:
    registry = jobs.JobRegistry()
    op = uuid.uuid4()
    for _ in range(60):
        job = jobs.Job(
            id=uuid.uuid4(), kind="baseline", operation_id=op, actor="human:x", params={}
        )
        job.status = "done"
        registry.add(job)
    assert len(registry.for_operation(op)) == jobs.KEEP_PER_OPERATION


async def test_job_bodies_are_strict_and_roles_are_enforced(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    assert (await _start(client, operation, {"kind": "ioc_sweep", "x": 1})).status_code == 422
    assert (await _start(client, operation, {"kind": "nope"})).status_code == 422
    assert (await client.get(f"/api/jobs/{uuid.uuid4()}")).status_code == 404
    deps.settings.api.auth = "token"
    try:
        async with deps.sessions() as session, session.begin():
            viewer = await auth.create_token(session, name="v", role="viewer", actor=ANALYST)
            analyst = await auth.create_token(session, name="a", role="analyst", actor=ANALYST)
        v = {"Authorization": f"Bearer {viewer}"}
        a = {"Authorization": f"Bearer {analyst}"}
        denied = await _start(client, operation, {"kind": "ioc_sweep"}, headers=v)
        assert denied.status_code == 403
        publish = f"/api/operations/{operation.id}/detections/abcd1234/publish"
        body = {"mission_id": str(uuid.uuid4())}
        assert (await client.post(publish, json=body, headers=v)).status_code == 403
        listed = await client.get(f"/api/operations/{operation.id}/jobs", headers=v)
        assert listed.status_code == 200 and listed.json() == []
        found = await client.get(f"/api/operations/{operation.id}/findings", headers=v)
        assert found.status_code == 200
        created = await _start(client, operation, {"kind": "ioc_sweep"}, headers=a)
        assert created.status_code == 201
        job_id = created.json()["id"]
        assert (await client.get(f"/api/jobs/{job_id}", headers=v)).status_code == 200
        await _wait(client, job_id, a)
    finally:
        deps.settings.api.auth = "none"


async def test_findings_listing_filters_by_review(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    url = f"/api/operations/{operation.id}/findings"
    assert (await client.get(url)).json() == []
    mission_id, finding = await _finding(deps, operation)
    everything = (await client.get(url)).json()
    assert len(everything) == 1 and everything[0]["review"] is None
    assert everything[0]["mission_id"] == str(mission_id) and everything[0]["ref"] == finding
    assert len((await client.get(url, params={"review": "none"})).json()) == 1
    assert (await client.get(url, params={"review": "confirmed"})).json() == []

    posted = await client.post(
        f"{url}/{finding}/review",
        json={"verdict": "false_positive", "reason": "scanner"},
        headers={"X-Ogar-User": "ewa"},
    )
    assert posted.status_code == 201
    assert (await client.get(url, params={"review": "none"})).json() == []
    (fp,) = (await client.get(url, params={"review": "false_positive"})).json()
    assert fp["review"]["verdict"] == "false_positive" and fp["review"]["reviewer"] == "human:ewa"
    assert fp["review"]["created_at"]
    assert len((await client.get(url, params={"review": "any", "limit": 1})).json()) == 1
    assert (await client.get(url, params={"review": "bogus"})).status_code == 422


async def test_metrics_exposition(client: httpx.AsyncClient, operation: Operation) -> None:
    response = await client.get("/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain; version=0.0.4")
    text = response.text
    assert "# TYPE ogar_missions gauge" in text and "# TYPE ogar_queries_total counter" in text
    assert "ogar_operations 1" in text and "ogar_build_info{version=" in text
    # aggregates only: no operation name, host or query text may leak into a label
    assert operation.name not in text
    for line in text.splitlines():
        assert line.startswith("#") or line.rsplit(" ", 1)[1].replace(".", "", 1).isdigit(), line


async def test_inventory_sync_job_runs_for_lead_only(
    client: httpx.AsyncClient,
    deps: Deps,
    operation: Operation,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ogar.backends.directory import ComputerListing, DirectoryComputer
    from ogar.config import DirectoryInventoryConfig, InventoryConfig
    from ogar.dco import directory_sync

    def fake_reader(cfg: DirectoryInventoryConfig) -> ComputerListing:
        now = datetime.now(UTC)
        return ComputerListing(
            [
                DirectoryComputer("dc01", "dc01.x", "Windows Server 2022", True, True, now),
                DirectoryComputer("ws-01", None, None, True, False, now),
                DirectoryComputer("old-1", None, None, True, False, now - timedelta(days=400)),
            ]
        )

    monkeypatch.setattr(directory_sync, "default_reader", fake_reader)
    deps.settings.inventory = InventoryConfig(
        directories=[
            DirectoryInventoryConfig(
                name="corp",
                url="ldaps://dc01.example.internal",
                bind_dn="CN=svc,DC=example,DC=internal",
                bind_password="x",  # type: ignore[arg-type]
                base_dn="DC=example,DC=internal",
            )
        ]
    )
    deps.settings.api.auth = "token"
    try:
        async with deps.sessions() as session, session.begin():
            analyst = await auth.create_token(session, name="a", role="analyst", actor=ANALYST)
            lead = await auth.create_token(session, name="l", role="lead", actor=ANALYST)
        a = {"Authorization": f"Bearer {analyst}"}
        lead_h = {"Authorization": f"Bearer {lead}"}
        body = {"kind": "inventory_sync"}
        assert (await _start(client, operation, body, headers=a)).status_code == 403
        assert (
            await _start(client, operation, {**body, "x": 1}, headers=lead_h)
        ).status_code == 422

        created = await _start(client, operation, body, headers=lead_h)
        assert created.status_code == 201
        job = await _wait(client, created.json()["id"], lead_h)
        assert job["status"] == "done", job
        result = job["result"]
        assert result["expected_hosts"] == ["dc01", "ws-01"]
        assert result["directories"][0]["stale"] == 1 and result["dc_facts_proposed"] == 1
        assert [e["host"] for e in result["excluded"]] == ["old-1"]
        assert len(await _audit(deps, "inventory.sync")) == 1

        bad = await _start(client, operation, {**body, "directories": ["nope"]}, headers=lead_h)
        failed = await _wait(client, bad.json()["id"], lead_h)
        assert failed["status"] == "failed" and "unknown directory: nope" in failed["error"]
    finally:
        deps.settings.api.auth = "none"
