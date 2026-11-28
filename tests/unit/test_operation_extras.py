"""Inventory per environment, IOC hits per environment, discovery job, inventory upload, threat
focus API, actor picker and the alert indices the source probe offers."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from ogar.agents.deps import Deps
from ogar.api import jobs
from ogar.api.app import app
from ogar.backends.base import BackendError
from ogar.backends.memory import MemorySiemBackend
from ogar.config import SiemConfig, SourceConfig
from ogar.cti.hits import environment_props
from ogar.cti.sweep import sweep
from ogar.db.models import AuditLogRow, OperationRow
from ogar.db.session import SessionFactory
from ogar.dco import inventory as inventory_mod
from ogar.domain.models import Operation
from ogar.graphs import store
from ogar.graphs.kinds import GLOBAL_SCOPE, Graph, HostInventory, Ioc, IocEnvSightings
from ogar.hunt.service import HuntError
from ogar.llm.client import ScriptedLLM
from ogar.services import sources
from tests.conftest import ANALYST, T0, ts
from tests.helpers import C2
from tests.unit.test_host_visibility import ENDPOINT, _hypothesis

# ------------------------------------------------------------------ helpers


async def _sibling(
    sessions: SessionFactory, operation: Operation, name: str, env: str = "default"
) -> Operation:
    op = operation.model_copy(update={"id": uuid.uuid4(), "name": name, "environment": env})
    async with sessions() as session, session.begin():
        session.add(
            OperationRow(
                id=op.id,
                name=op.name,
                phase=op.phase.value,
                classification=op.classification,
                scope=op.scope.model_dump(mode="json"),
                environment=env,
            )
        )
    return op


async def _put_inventory(
    deps: Deps, op: Operation, hosts: list[str], imported_at: str = "2026-11-01T10:00:00+00:00"
) -> None:
    async with deps.sessions() as session, session.begin():
        await store.upsert_node(
            session,
            graph=Graph.ENV,
            scope=str(op.id),
            kind="host_inventory",
            props=HostInventory(hosts=hosts, source="t", imported_at=imported_at),
            classification="JAWNE",
            actor=ANALYST,
        )


@pytest.fixture
async def client(deps: Deps) -> AsyncIterator[httpx.AsyncClient]:
    app.state.deps = deps
    app.state.tasks = set()
    app.state.jobs = jobs.JobRegistry()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        yield http


# ------------------------------------------------------------------ 2. inventory per environment


async def test_an_operation_without_inventory_uses_the_latest_of_its_environment(
    deps: Deps, operation: Operation
) -> None:
    older = await _sibling(deps.sessions, operation, "op-older")
    newer = await _sibling(deps.sessions, operation, "op-newer")
    other_env = await _sibling(deps.sessions, operation, "op-elsewhere", env="other")
    await _put_inventory(deps, older, ["ws-01", "ws-02"], "2026-10-01T00:00:00+00:00")
    await _put_inventory(deps, newer, ["ws-01"], "2026-11-01T00:00:00+00:00")
    await _put_inventory(deps, other_env, ["x-1"], "2026-11-20T00:00:00+00:00")

    async with deps.sessions() as session:
        found = await inventory_mod.find_inventory(session, str(operation.id))
    assert found is not None
    assert found.node.props["hosts"] == ["ws-01"]
    assert found.source == {"operation": "op-newer", "imported_at": "2026-11-01T00:00:00+00:00"}

    # the operation's own import always wins, however old
    await _put_inventory(deps, operation, ["srv-9"], "2000-01-01T00:00:00+00:00")
    async with deps.sessions() as session:
        own = await inventory_mod.find_inventory(session, str(operation.id))
        lonely = await inventory_mod.find_inventory(session, str(other_env.id))
    assert own is not None and own.source is None and own.node.props["hosts"] == ["srv-9"]
    assert lonely is not None and lonely.source is None  # its own, in its own environment


async def test_no_inventory_anywhere_in_the_environment_stays_unknown(
    deps: Deps, operation: Operation
) -> None:
    other_env = await _sibling(deps.sessions, operation, "op-elsewhere", env="other")
    await _put_inventory(deps, other_env, ["x-1"])
    async with deps.sessions() as session:
        assert await inventory_mod.find_inventory(session, str(operation.id)) is None
    mission_id, ref = await _hypothesis(deps, operation, data_sources=[ENDPOINT])
    with pytest.raises(HuntError, match="host inventory is unknown"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)


async def test_the_visibility_check_uses_the_inherited_inventory(
    deps: Deps, operation: Operation
) -> None:
    sibling = await _sibling(deps.sessions, operation, "op-first")
    await _put_inventory(deps, sibling, ["ws-01", "ws-02"])  # ws-02 sends no endpoint events
    mission_id, ref = await _hypothesis(deps, operation, data_sources=[ENDPOINT])
    with pytest.raises(HuntError, match=r"1 of 2 inventoried hosts.*ws-02"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)
    overview = await deps.hunt.env_overview(operation)
    assert overview.inventory == ["ws-01", "ws-02"]


async def test_api_marks_the_inherited_inventory_and_the_own_one_wins(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    base = f"/api/operations/{operation.id}"
    none = (await client.get(f"{base}/inventory")).json()
    assert none["inventory"] is None and none["inventory_source"] is None
    sibling = await _sibling(deps.sessions, operation, "op-first")
    await _put_inventory(deps, sibling, ["ws-01", "ws-02"], "2026-11-01T00:00:00+00:00")

    inherited = (await client.get(f"{base}/inventory")).json()
    assert inherited["inventory"]["hosts"] == 2
    assert inherited["inventory_source"] == {
        "operation": "op-first",
        "imported_at": "2026-11-01T00:00:00+00:00",
    }
    env = (await client.get(f"{base}/environment")).json()
    assert env["inventory_source"]["operation"] == "op-first"
    (marked,) = [n for n in env["nodes"] if n["kind"] == "host_inventory"]
    assert marked["inventory_source"]["operation"] == "op-first"

    await _put_inventory(deps, operation, ["a"], "2026-11-02T00:00:00+00:00")
    own = (await client.get(f"{base}/inventory")).json()
    assert own["inventory"]["hosts"] == 1 and own["inventory_source"] is None
    env = (await client.get(f"{base}/environment")).json()
    assert env["inventory_source"] is None
    assert len([n for n in env["nodes"] if n["kind"] == "host_inventory"]) == 1


async def test_upload_inventory_parses_like_the_cli_is_capped_and_audited(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    url = f"/api/operations/{operation.id}/inventory"
    ok = await client.post(
        url + "?name=hosts.csv",
        content=b"host,owner\nWS-07.corp.local,a\nws-08,b\n",
        headers={"Content-Type": "text/csv"},
    )
    assert ok.status_code == 201, ok.text
    assert ok.json() == {"hosts": 2, "source": "hosts.csv", "operation_id": str(operation.id)}
    async with deps.sessions() as session:
        found = await inventory_mod.find_inventory(session, str(operation.id))
        audit = (
            (
                await session.execute(
                    select(AuditLogRow).where(AuditLogRow.action == "inventory.import")
                )
            )
            .scalars()
            .all()
        )
    assert found is not None and found.node.props["hosts"] == ["ws-07", "ws-08"]
    assert found.node.props["source"] == "hosts.csv"
    assert len(audit) == 1 and audit[0].detail == {"hosts": 2}

    assert (await client.post(url, content=b"# only a comment\n")).status_code == 422
    assert (await client.post(url, content=b"\xff\xfe\x00")).status_code == 422
    too_big = await client.post(url, content=b"h\n" * 600_000)
    assert too_big.status_code == 413


# ------------------------------------------------------------------ 3. IOC hits per environment


async def _add_ioc(deps: Deps, ioc: Ioc) -> None:
    async with deps.sessions() as session, session.begin():
        await store.upsert_nodes(
            session,
            graph=Graph.THREAT,
            scope=GLOBAL_SCOPE,
            kind="ioc",
            items=[ioc],
            classification="JAWNE",
            actor=ANALYST,
        )


async def _intel_ioc(client: httpx.AsyncClient, op: Operation, value: str) -> dict[str, Any]:
    body = (await client.get(f"/api/operations/{op.id}/intel")).json()
    (found,) = [n for n in body["iocs"] if n["props"]["value"] == value]
    props: dict[str, Any] = found["props"]
    return props


async def test_a_sweep_in_one_environment_is_not_a_hit_in_another(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    await _add_ioc(deps, Ioc(ioc_type="ipv4", value=C2))
    elsewhere = await _sibling(deps.sessions, operation, "op-b", env="other")
    deps.llm = ScriptedLLM([])
    result = await sweep(deps, operation)
    assert result.sightings and result.sightings[0].count == 30

    mine = await _intel_ioc(client, operation, C2)
    assert mine["sightings"] == 30 and mine["last_sighting"] and mine["last_swept_at"]
    assert mine["sightings_by_instance"] == {"siem": 30}
    assert "by_environment" not in mine
    theirs = await _intel_ioc(client, elsewhere, C2)
    assert theirs["sightings"] == 0 and theirs["sightings_by_instance"] == {}
    assert theirs["last_sighting"] is None and theirs["last_swept_at"] is None


async def test_a_sweep_without_hits_still_records_when_the_environment_was_swept(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    await _add_ioc(deps, Ioc(ioc_type="ipv4", value="198.51.100.200"))
    deps.llm = ScriptedLLM([])
    await sweep(deps, operation)
    props = await _intel_ioc(client, operation, "198.51.100.200")
    assert props["sightings"] == 0 and props["last_sighting"] is None
    assert props["last_swept_at"] is not None  # swept here, nothing found


async def test_old_rows_are_attributed_through_the_sweep_mission_that_hit_them(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    # a row as the old code wrote it: one global count, no environment
    await _add_ioc(
        deps,
        Ioc(
            ioc_type="ipv4",
            value=C2,
            sightings=1432,
            sightings_by_instance={"siem": 1432},
            last_sighting=ts(5),
        ),
    )
    other = await _sibling(deps.sessions, operation, "op-b", env="other")
    # without any record of which sweep produced the count, it is not shown as a hit
    assert (await _intel_ioc(client, other, C2))["sightings"] == 0
    assert (await _intel_ioc(client, operation, C2))["sightings"] == 0

    mission = await deps.hunt.create_mission(
        operation, title="IOC sweep", input_text="s", input_kind="ioc_sweep", actor=ANALYST
    )
    await deps.hunt.record_lead(
        mission.id, text=f"IOC ipv4 {C2} seen 1432x in siem:destination.ip", actor=ANALYST
    )
    mine = await _intel_ioc(client, operation, C2)
    assert mine["sightings"] == 1432 and mine["last_swept_at"] is not None
    assert (await _intel_ioc(client, other, C2))["sightings"] == 0

    # a later sweep replaces this environment's entry, the other one stays empty
    deps.llm = ScriptedLLM([])
    await sweep(deps, operation)
    assert (await _intel_ioc(client, operation, C2))["sightings"] == 30
    assert (await _intel_ioc(client, other, C2))["sightings"] == 0


def test_environment_props_of_a_row_that_was_never_swept() -> None:
    props = Ioc(ioc_type="domain", value="c2.example.test").model_dump(mode="json")
    out = environment_props(props, "default")
    assert (out["sightings"], out["last_sighting"], out["last_swept_at"]) == (0, None, None)
    props = Ioc(
        ioc_type="domain",
        value="c2.example.test",
        by_environment={"a": IocEnvSightings(sightings=3, last_swept_at=ts(1))},
    ).model_dump(mode="json")
    assert environment_props(props, "a")["sightings"] == 3
    assert environment_props(props, "b")["sightings"] == 0


# ------------------------------------------------------------------ 4. jobs and endpoints


async def _wait(client: httpx.AsyncClient, job_id: str) -> dict[str, Any]:
    for _ in range(400):
        job = (await client.get(f"/api/jobs/{job_id}")).json()
        if job["status"] != "running":
            return job  # type: ignore[no-any-return]
        await asyncio.sleep(0.01)
    raise AssertionError("job did not finish")


async def test_discovery_job_returns_the_summary_and_the_asset_counts(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    created = await client.post(f"/api/operations/{operation.id}/jobs", json={"kind": "discovery"})
    assert created.status_code == 201, created.text
    job = await _wait(client, created.json()["id"])
    assert job["status"] == "done", job["error"]
    result = job["result"]
    assert set(result) == {"sources", "assets"} and set(result["assets"]) == {"created", "updated"}
    (summary,) = result["sources"].values()
    assert summary["data_sources"] >= 1 and summary["streams"] >= 1
    assert isinstance(summary["warnings"], list)
    async with deps.sessions() as session:
        audits = (
            (await session.execute(select(AuditLogRow).where(AuditLogRow.action == "job.finish")))
            .scalars()
            .all()
        )
    assert [a.detail["kind"] for a in audits] == ["discovery"]
    bad = await client.post(
        f"/api/operations/{operation.id}/jobs", json={"kind": "discovery", "x": 1}
    )
    assert bad.status_code == 422


async def test_focus_get_put_validates_against_the_local_bundle_and_threat_graph(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    url = f"/api/operations/{operation.id}/focus"
    empty = (await client.get(url)).json()
    assert empty == {"actor_ids": [], "technique_ids": [], "report_ids": [], "actors": []}

    ok = await client.put(
        url, json={"actor_ids": ["g0001"], "technique_ids": ["t1059", "T1059.001"]}
    )
    assert ok.status_code == 200, ok.text
    assert ok.json() == {
        "actor_ids": ["G0001"],
        "technique_ids": ["T1059", "T1059.001"],
        "report_ids": [],
        "actors": [{"id": "G0001", "name": "APT Test"}],
    }
    assert (await client.get(url)).json() == ok.json()

    bad = await client.put(
        url, json={"actor_ids": ["G9999"], "technique_ids": ["T0000"], "report_ids": ["ab" * 32]}
    )
    assert bad.status_code == 422
    for needle in ("T0000", "G9999: unknown actor id", "unknown CTI report id"):
        assert needle in bad.json()["detail"]
    assert (await client.get(url)).json() == ok.json()  # nothing was stored

    async with deps.sessions() as session, session.begin():
        await store.upsert_nodes(
            session,
            graph=Graph.THREAT,
            scope=GLOBAL_SCOPE,
            kind="cti_report",
            items=[_report("cd" * 32)],
            classification="JAWNE",
            actor=ANALYST,
        )
    replaced = await client.put(url, json={"report_ids": ["CD" * 32]})
    assert replaced.json()["report_ids"] == ["cd" * 32] and replaced.json()["actor_ids"] == []
    async with deps.sessions() as session:
        audits = (
            (await session.execute(select(AuditLogRow).where(AuditLogRow.action == "focus.set")))
            .scalars()
            .all()
        )
    assert len(audits) == 2  # the rejected request stored and audited nothing


def _report(sha: str) -> Any:
    from ogar.graphs.kinds import CtiReport

    return CtiReport(title="r", sha256=sha)


async def test_actor_picker_matches_name_alias_and_id_and_is_capped(
    client: httpx.AsyncClient,
) -> None:
    everything = (await client.get("/api/attack/actors")).json()
    assert {"id": "G0001", "name": "APT Test"} in everything
    assert [a["id"] for a in (await client.get("/api/attack/actors?q=fancy")).json()] == ["G0001"]
    assert [a["id"] for a in (await client.get("/api/attack/actors?q=g0001")).json()] == ["G0001"]
    assert (await client.get("/api/attack/actors?q=nope")).json() == []
    assert len((await client.get("/api/attack/actors?limit=1")).json()) <= 1
    assert (await client.get("/api/attack/actors?limit=500")).status_code == 422


# ------------------------------------------------------------------ 5. source probe


def _probe_backend(indices: dict[str, list[dict[str, Any]]]) -> MemorySiemBackend:
    return MemorySiemBackend(indices)


async def test_probe_offers_alert_indices_apart_from_the_scope_patterns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    alerts = [
        {"@timestamp": (datetime.now(UTC) - timedelta(days=1)).isoformat(), "kibana.alert.uuid": i}
        for i in range(3)
    ]
    logs = [
        {"@timestamp": (datetime.now(UTC) - timedelta(days=1)).isoformat(), "event.dataset": "x"}
    ]
    backend = _probe_backend(
        {".alerts-security.alerts-default": alerts, "logs-endpoint.events.process-default": logs}
    )
    monkeypatch.setattr(sources, "create_siem_backend", lambda cfg: backend)
    result = await sources.probe(SourceConfig(siem=SiemConfig(backend="memory")))
    assert result.ok
    assert result.alert_patterns == [
        sources.AlertPattern(pattern=".alerts-security.alerts-default", doc_count=3)
    ]
    assert all(not p.startswith(".alerts") for p in result.patterns)
    dumped = result.model_dump(mode="json")
    assert dumped["alert_patterns"] == [
        {"pattern": ".alerts-security.alerts-default", "doc_count": 3}
    ]
    assert all(set(w) == {"code", "text"} for w in dumped["warnings"])


async def test_probe_without_alert_indices_warns_with_a_code_never_an_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = _probe_backend({"logs-x-default": [{"@timestamp": ts(1), "event.dataset": "x"}]})
    monkeypatch.setattr(sources, "create_siem_backend", lambda cfg: backend)
    result = await sources.probe(SourceConfig(siem=SiemConfig(backend="memory")))
    assert result.ok and result.alert_patterns == [] and result.error is None
    assert "alert_indices_not_found" in {w.code for w in result.warnings}
    # the text of every warning stays in `notes` for older clients
    assert [w.text for w in result.warnings] == result.notes

    real = backend.discover

    async def refuse(patterns: list[str], window: Any) -> Any:
        if patterns[0].startswith("."):
            raise BackendError("security_exception: unauthorized")
        return await real(patterns, window)

    monkeypatch.setattr(backend, "discover", refuse)
    refused = await sources.probe(SourceConfig(siem=SiemConfig(backend="memory")))
    assert refused.ok and refused.alert_patterns == []
    assert "alert_discovery_failed" in {w.code for w in refused.warnings}


async def test_probe_warnings_carry_stable_codes() -> None:
    result = sources.ProbeResult(ok=True)
    result.warn("remote_clusters_not_visible", "remote clusters are not visible to this key")
    assert result.warnings[0].code == "remote_clusters_not_visible"
    assert result.notes == ["remote clusters are not visible to this key"]
    assert T0 is not None  # keep the shared fixtures import honest
