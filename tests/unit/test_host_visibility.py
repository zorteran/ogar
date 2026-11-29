"""ADR-011: host coverage and sensor visibility decide whether a hypothesis may be refuted."""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.worker_tools import FindFieldsArgs, WorkerContext, build_worker_tools
from ogar.backends.base import DatasetInfo
from ogar.dco import inventory as inventory_mod
from ogar.domain.models import SYSTEM, Operation
from ogar.graphs import store
from ogar.graphs.kinds import Graph, HostInventory, Sensor, Traffic, normalise_host
from ogar.hunt.service import EnvOverview, HuntError, short
from ogar.services.query import QueryOutcome, QueryStatus
from tests.conftest import ANALYST

ENDPOINT = "endpoint.events.process"
ZEEK = "zeek.connection"


def test_normalise_host() -> None:
    assert normalise_host("  WS-07.corp.local ") == "ws-07"
    assert normalise_host("ws-07") == "ws-07"
    assert normalise_host("10.0.0.5") == "10.0.0.5"
    assert normalise_host("FE80::1") == "fe80::1"


async def _set_inventory(deps: Deps, operation: Operation, hosts: list[str]) -> None:
    async with deps.sessions() as session, session.begin():
        await store.upsert_node(
            session, graph=Graph.ENV, scope=str(operation.id), kind="host_inventory",
            props=HostInventory(hosts=hosts, source="t", imported_at="2026-01-01T00:00:00+00:00"),
            classification="JAWNE", actor=ANALYST,
        )  # fmt: skip


async def _set_sensor(deps: Deps, operation: Operation, direction: str) -> None:
    async with deps.sessions() as session, session.begin():
        await store.upsert_node(
            session, graph=Graph.ENV, scope=str(operation.id), kind="sensor",
            props=Sensor(name="sonda-dmz", sensor_kind="zeek", direction=direction),  # type: ignore[arg-type]
            classification="JAWNE", actor=ANALYST,
        )  # fmt: skip


async def _hypothesis(
    deps: Deps,
    operation: Operation,
    *,
    data_sources: list[str],
    hosts: list[str] | None = None,
    traffic: Traffic | None = None,
    request: str = "Check hosts ws-01 and ws-99 for X.",
    query: str = "FROM logs-* | STATS n = COUNT(*)",
) -> tuple[uuid.UUID, str]:
    """A hypothesis with one finished intent and one evidence-backed observation."""
    hunt = deps.hunt
    mission = await hunt.create_mission(operation, title="t", input_text=request, actor=ANALYST)
    hyp_id, _ = await hunt.add_hypothesis(
        mission.id, statement="If X then Y", technique_ids=[], data_sources=data_sources,
        hosts=hosts, traffic=traffic, actor=ANALYST,
    )  # fmt: skip
    intent_id = await hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="d", profile="host", actor=ANALYST
    )
    ctx = WorkerContext(deps, operation, mission.id, intent_id)
    out = await ctx.esql(query)
    await hunt.record_observation(
        mission.id, intent_id=intent_id, text="nothing", ledger_ref=short(out.ledger_id),
        stance="refutes", actor=ANALYST,
    )  # fmt: skip
    await hunt.finish_intent(mission.id, intent_id, "nothing", failed=False, actor=ANALYST)
    return mission.id, short(hyp_id)


async def _gaps(deps: Deps, mission_id: uuid.UUID) -> list[dict[str, object]]:
    return [g.props for g in (await deps.hunt.snapshot(mission_id)).of("gap")]


async def test_endpoint_without_inventory_cannot_be_refuted(
    deps: Deps, operation: Operation
) -> None:
    mission_id, ref = await _hypothesis(deps, operation, data_sources=[ENDPOINT])
    with pytest.raises(HuntError, match="host inventory is unknown"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)
    msg = await deps.hunt.conclude_hypothesis(mission_id, ref, "inconclusive", "no view", ANALYST)
    assert "host_coverage gap" in msg
    (gap,) = await _gaps(deps, mission_id)
    assert gap["missing"] == "host_coverage"


async def test_inventory_fully_reporting_allows_refuting(deps: Deps, operation: Operation) -> None:
    await _set_inventory(deps, operation, ["ws-01"])
    mission_id, ref = await _hypothesis(deps, operation, data_sources=[ENDPOINT])
    assert "refuted" in await deps.hunt.conclude_hypothesis(
        mission_id, ref, "refuted", "nothing", ANALYST
    )


async def test_inventory_with_missing_hosts_blocks_and_names_them(
    deps: Deps, operation: Operation
) -> None:
    await _set_inventory(deps, operation, ["ws-01", "ws-02", "srv-09"])
    mission_id, ref = await _hypothesis(deps, operation, data_sources=[ENDPOINT])
    with pytest.raises(HuntError, match=r"2 of 3 inventoried hosts.*srv-09, ws-02"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)
    await deps.hunt.conclude_hypothesis(mission_id, ref, "inconclusive", "gaps", ANALYST)
    (gap,) = await _gaps(deps, mission_id)
    assert gap["missing"] == "host_coverage" and gap["subject"] == "srv-09, ws-02"


async def test_hypothesis_hosts_need_no_inventory_but_must_report(
    deps: Deps, operation: Operation
) -> None:
    mission_id, ref = await _hypothesis(
        deps, operation, data_sources=[ENDPOINT], hosts=["WS-01.corp.local"]
    )
    snap = await deps.hunt.snapshot(mission_id)
    assert snap.of("hypothesis")[0].props["hosts"] == ["ws-01"]  # normalised
    assert "refuted" in await deps.hunt.conclude_hypothesis(
        mission_id, ref, "refuted", "nothing", ANALYST
    )

    mission_id, ref = await _hypothesis(
        deps, operation, data_sources=[ENDPOINT], hosts=["ws-01", "ws-99"]
    )
    with pytest.raises(HuntError, match="no endpoint telemetry from: ws-99"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)


async def test_truncated_host_list_only_passes_explicit_positive_match(
    deps: Deps, operation: Operation
) -> None:
    async with deps.sessions() as session, session.begin():
        (src,) = [
            n
            for n in await store.nodes(
                session, graph=Graph.ENV, scope=str(operation.id), kind="data_source"
            )
            if n.dedup_key == ENDPOINT
        ]
        props = dict(src.props, reporting_host_count=5000)
        src.props = props
    await _set_inventory(deps, operation, ["ws-01"])
    mission_id, ref = await _hypothesis(deps, operation, data_sources=[ENDPOINT])
    with pytest.raises(HuntError, match="too many hosts to verify coverage"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)
    mission_id, ref = await _hypothesis(deps, operation, data_sources=[ENDPOINT], hosts=["ws-01"])
    assert "refuted" in await deps.hunt.conclude_hypothesis(
        mission_id, ref, "refuted", "nothing", ANALYST
    )


async def test_network_traffic_omitted_means_any_and_sensor_must_see(
    deps: Deps, operation: Operation
) -> None:
    mission_id, ref = await _hypothesis(deps, operation, data_sources=[ZEEK], traffic=None)
    with pytest.raises(HuntError, match="no sensor is known to see"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)
    await _set_sensor(deps, operation, "both")
    assert "refuted" in await deps.hunt.conclude_hypothesis(
        mission_id, ref, "refuted", "nothing", ANALYST
    )


async def test_mixed_families_need_every_side_visible(deps: Deps, operation: Operation) -> None:
    sources = [ZEEK, ENDPOINT]
    await _set_sensor(deps, operation, "both")  # network fine, no inventory
    mission_id, ref = await _hypothesis(deps, operation, data_sources=sources)
    with pytest.raises(HuntError, match="host inventory is unknown"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)

    await _set_sensor(deps, operation, "unknown")  # endpoint fine, network blind
    await _set_inventory(deps, operation, ["ws-01"])
    with pytest.raises(HuntError, match="no sensor is known to see"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)

    await _set_inventory(deps, operation, ["ws-01", "ws-02"])  # both fail
    with pytest.raises(HuntError, match=r"no sensor.*; 1 of 2 inventoried"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)
    await deps.hunt.conclude_hypothesis(mission_id, ref, "inconclusive", "blind", ANALYST)
    (gap,) = await _gaps(deps, mission_id)
    assert gap["missing"] == "sensor_visibility"  # the first failing kind

    await _set_sensor(deps, operation, "both")
    await _set_inventory(deps, operation, ["ws-01"])
    mission_id, ref = await _hypothesis(deps, operation, data_sources=sources)
    assert "refuted" in await deps.hunt.conclude_hypothesis(
        mission_id, ref, "refuted", "nothing", ANALYST
    )


# ------------------------------------------------------------------ discovery / inventory


async def test_discovery_stores_reporting_hosts_for_endpoint_only(
    deps: Deps, operation: Operation
) -> None:
    async with deps.sessions() as session:
        nodes = {
            n.dedup_key: n.props
            for n in await store.nodes(
                session, graph=Graph.ENV, scope=str(operation.id), kind="data_source"
            )
        }
    assert nodes[ENDPOINT]["reporting_hosts"] == ["ws-01"]
    assert nodes[ENDPOINT]["reporting_host_count"] == 1
    assert nodes[ZEEK]["reporting_hosts"] == [] and nodes[ZEEK]["reporting_host_count"] == 0
    assert DatasetInfo(dataset="x").host_names == []


async def test_dataset_fields_returns_sampled_fields_case_insensitively(
    deps: Deps, operation: Operation
) -> None:
    got = await deps.hunt.dataset_fields(operation, ["ZEEK.Connection", "no.such", ENDPOINT])
    assert set(got) == {"ZEEK.Connection", ENDPOINT}
    assert "destination.port" in got["ZEEK.Connection"]
    assert "process.name" in got[ENDPOINT] and "process.name" not in got["ZEEK.Connection"]
    assert await deps.hunt.dataset_fields(operation, []) == {}


def test_parse_inventory_txt_and_csv() -> None:
    txt = "# fleet\nWS-01.corp.local\nws-02  # lab\n\nWS-01\n10.0.0.9\n"
    assert inventory_mod.parse_hosts(txt) == ["10.0.0.9", "ws-01", "ws-02"]
    csv_text = "owner,Host\nann,WS-03.corp\nbob,srv-1\n"
    assert inventory_mod.parse_hosts(csv_text) == ["srv-1", "ws-03"]
    assert inventory_mod.parse_hosts("name\nA\nb\n") == ["a", "b"]
    with pytest.raises(inventory_mod.InventoryError):
        inventory_mod.parse_hosts("# nothing\n\n")


async def test_inventory_import_replaces_audits_and_reports_coverage(
    deps: Deps, operation: Operation, tmp_path: Path
) -> None:
    path = tmp_path / "inv.txt"
    path.write_text("ws-01\nws-02\nws-03\n")
    async with deps.sessions() as session, session.begin():
        assert await inventory_mod.import_inventory(session, operation, path, actor=ANALYST) == 3
    path.write_text("ws-01\nws-05\n")
    async with deps.sessions() as session, session.begin():
        await inventory_mod.import_inventory(session, operation, path, actor=ANALYST)
    async with deps.sessions() as session:
        nodes = await store.nodes(
            session, graph=Graph.ENV, scope=str(operation.id), kind="host_inventory"
        )
        assert len(nodes) == 1 and nodes[0].props["hosts"] == ["ws-01", "ws-05"]
        (cov,) = await inventory_mod.coverage(session, operation)
    assert (cov.dataset, cov.covered, cov.inventoried, cov.missing) == (ENDPOINT, 1, 2, ["ws-05"])


async def test_env_overview_shows_host_coverage(deps: Deps, operation: Operation) -> None:
    assert (
        f"HOST COVERAGE: {ENDPOINT} 1 hosts reporting, inventory unknown"
        in (await deps.hunt.env_overview(operation)).render()
    )
    await _set_inventory(deps, operation, ["ws-01", "ws-02", "ws-03"])
    text = (await deps.hunt.env_overview(operation)).render()
    assert f"HOST COVERAGE: {ENDPOINT} 1/3 inventoried hosts (missing: ws-02, ws-03)" in text
    many = EnvOverview(
        sources=[{"dataset": "d", "family": "endpoint", "doc_count": 1, "community_id": False,
                  "reporting_hosts": [], "reporting_host_count": 0}],
        sensors=[],
        inventory=[f"h{i:02}" for i in range(15)],
    ).render()  # fmt: skip
    assert (
        "0/15 inventoried hosts (missing: h00, h01, h02, h03, h04, h05, h06, h07, h08, h09...)"
        in many
    )


# ------------------------------------------------------------------ find_fields


async def _find_fields_tool(deps: Deps, operation: Operation) -> tuple[WorkerContext, object]:
    mission = await deps.hunt.create_mission(operation, title="t", input_text="x", actor=SYSTEM)
    hyp_id, _ = await deps.hunt.add_hypothesis(
        mission.id, statement="s", technique_ids=[], data_sources=[ENDPOINT], actor=SYSTEM
    )
    intent_id = await deps.hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="d", profile="host", actor=SYSTEM
    )
    ctx = WorkerContext(deps, operation, mission.id, intent_id)
    tool = next(t for t in build_worker_tools(ctx, "host") if t.name == "find_fields")
    return ctx, tool


async def test_find_fields_reports_population_and_marks_empty(
    deps: Deps, operation: Operation
) -> None:
    _, tool = await _find_fields_tool(deps, operation)
    handler = tool.handler  # type: ignore[attr-defined]
    # discovery sampled the dataset: the answer comes from its field card, without a query
    out = await handler(FindFieldsArgs(contains="host", dataset=ENDPOINT))
    assert "fields WITH data" in out and "host.name" in out and "EMPTY" not in out
    out = await handler(FindFieldsArgs(contains="community", dataset=ENDPOINT))
    assert "(none)" in out and "EMPTY" in out and "network.community_id" in out
    # a dataset discovery never saw: population is counted with a query
    out = await handler(FindFieldsArgs(contains="host", dataset="never.sampled"))
    assert "0 documents" in out and "EMPTY" in out
    plain = await handler(FindFieldsArgs(contains="community"))
    assert "network.community_id" in plain and "EMPTY" not in plain


async def test_find_fields_falls_back_when_the_query_is_rejected(
    deps: Deps, operation: Operation, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx, tool = await _find_fields_tool(deps, operation)

    async def rejected(text: str, **_: object) -> QueryOutcome:
        return QueryOutcome(
            status=next(s for s in QueryStatus if s is not QueryStatus.OK),
            ledger_id=uuid.uuid4(),
            reason="nope",
        )

    monkeypatch.setattr(ctx, "esql", rejected)
    out = await tool.handler(FindFieldsArgs(contains="host", dataset="never.sampled"))  # type: ignore[attr-defined]
    assert "host.name" in out and "population unknown" in out


def test_propose_hypothesis_accepts_hosts() -> None:
    assert roles.ProposeHypothesisArgs(statement="s", hosts=["a"]).hosts == ["a"]


async def test_hosts_not_named_in_the_request_do_not_narrow_the_question(
    deps: Deps, operation: Operation
) -> None:
    """Hosts the request does not name are not stored, so the question stays environment-wide."""
    await _set_inventory(deps, operation, ["ws-01", "ws-15"])
    mission_id, ref = await _hypothesis(
        deps,
        operation,
        data_sources=[ENDPOINT],
        hosts=["ws-01"],
        request="Is there lateral movement between workstations? (not about aws-01x)",
    )
    assert (await deps.hunt.snapshot(mission_id)).of("hypothesis")[0].props["hosts"] == []
    with pytest.raises(HuntError, match=r"1 of 2 inventoried hosts.*ws-15"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)
    assert "host_coverage" in await deps.hunt.conclude_hypothesis(
        mission_id, ref, "inconclusive", "cannot tell", ANALYST
    )


async def test_any_direction_needs_both_directions_covered(
    deps: Deps, operation: Operation
) -> None:
    await _set_sensor(deps, operation, "north-south")
    mission_id, ref = await _hypothesis(
        deps, operation, data_sources=[ZEEK], traffic=Traffic(direction="any")
    )
    with pytest.raises(HuntError, match="north-south and east-west"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)
    mission_id, ref = await _hypothesis(
        deps, operation, data_sources=[ZEEK], traffic=Traffic(direction="north-south")
    )
    assert "refuted" in await deps.hunt.conclude_hypothesis(
        mission_id, ref, "refuted", "nothing", ANALYST
    )


async def _reporting(deps: Deps, operation: Operation, hosts: list[str]) -> None:
    async with deps.sessions() as session, session.begin():
        (src,) = [
            n
            for n in await store.nodes(
                session, graph=Graph.ENV, scope=str(operation.id), kind="data_source"
            )
            if n.dedup_key == ENDPOINT
        ]
        src.props = dict(src.props, reporting_hosts=hosts, reporting_host_count=len(hosts))


async def test_request_population_is_not_replaced_by_a_subset(
    deps: Deps, operation: Operation
) -> None:
    await _set_inventory(deps, operation, ["ws-01", "ws-02"])
    mission = await deps.hunt.create_mission(
        operation, title="t", input_text="Check ws-01 and ws-02 for kerberoasting.", actor=ANALYST
    )
    _, note = await deps.hunt.add_hypothesis(
        mission.id,
        statement="If SPN enumeration happens we see setspn",
        technique_ids=[],
        data_sources=[ENDPOINT],
        hosts=["ws-01"],
        actor=ANALYST,
    )
    assert "added ws-02" in note
    assert (await deps.hunt.snapshot(mission.id)).of("hypothesis")[0].props["hosts"] == [
        "ws-01",
        "ws-02",
    ]


async def test_a_host_filter_does_not_refute_the_whole_population(
    deps: Deps, operation: Operation
) -> None:
    await _set_inventory(deps, operation, ["ws-01", "ws-02"])
    await _reporting(deps, operation, ["ws-01", "ws-02"])
    mission_id, ref = await _hypothesis(
        deps,
        operation,
        data_sources=[ENDPOINT],
        request="Look for kerberoasting.",
        query='FROM logs-* | WHERE host.name == "ws-01" | STATS n = COUNT(*)',
    )
    with pytest.raises(
        HuntError, match=r"only constrained host.name to ws-01.*Not searched: ws-02"
    ):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing there", ANALYST)
    msg = await deps.hunt.conclude_hypothesis(
        mission_id, ref, "inconclusive", "only one host was queried", ANALYST
    )
    assert "Searched hosts: ws-01." in msg
    reason = (await deps.hunt.snapshot(mission_id)).of("hypothesis")[0].props["conclusion_reason"]
    assert reason is not None and "Searched hosts: ws-01." in reason


async def test_an_unconstrained_query_states_that_the_scope_was_searched(
    deps: Deps, operation: Operation
) -> None:
    await _set_inventory(deps, operation, ["ws-01"])
    mission_id, ref = await _hypothesis(deps, operation, data_sources=[ENDPOINT])
    msg = await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)
    assert "no host.name constraint" in msg


async def test_a_sensor_gap_cannot_rename_an_endpoint_dataset(
    deps: Deps, operation: Operation
) -> None:
    mission = await deps.hunt.create_mission(
        operation, title="t", input_text="Check ws-01", actor=ANALYST
    )
    with pytest.raises(HuntError, match="endpoint telemetry"):
        await deps.hunt.record_gap(
            mission.id,
            description="no sensor sees endpoint.events.process",
            missing="sensor_visibility",
            technique_ids=[],
            subject="endpoint.events.process",
            actor=ANALYST,
        )


async def test_an_endpoint_hypothesis_cannot_be_closed_as_a_missing_sensor(
    deps: Deps, operation: Operation
) -> None:
    """H3: the dataset is endpoint and every inventoried host reports. The first inconclusive
    is sent back, and a sensor gap on that hypothesis is refused (ADR-031)."""
    from ogar.hunt.service import ConclusionChallenge

    await _set_inventory(deps, operation, ["ws-01"])
    mission_id, ref = await _hypothesis(deps, operation, data_sources=[ENDPOINT])
    intent = (await deps.hunt.snapshot(mission_id)).of("intent")[0]
    with pytest.raises(HuntError, match="only endpoint telemetry"):
        await deps.hunt.record_gap(
            mission_id,
            description="no sensor can see this",
            missing="sensor_visibility",
            technique_ids=[],
            subject="sonda-north",
            actor=ANALYST,
            intent_id=intent.id,
        )
    with pytest.raises(ConclusionChallenge, match="visibility is complete"):
        await deps.hunt.conclude_hypothesis(
            mission_id, ref, "inconclusive", "no sensor", ANALYST, challenge=True
        )
    msg = await deps.hunt.conclude_hypothesis(
        mission_id, ref, "inconclusive", "the observation does not settle it", ANALYST
    )
    assert "gap" not in msg
    assert await _gaps(deps, mission_id) == []


async def test_a_sensor_gap_still_stands_for_a_network_hypothesis(
    deps: Deps, operation: Operation
) -> None:
    mission_id, _ref = await _hypothesis(deps, operation, data_sources=[ZEEK])
    intent = (await deps.hunt.snapshot(mission_id)).of("intent")[0]
    await deps.hunt.record_gap(
        mission_id,
        description="no sensor can see this flow",
        missing="sensor_visibility",
        technique_ids=[],
        subject="sonda-north",
        actor=ANALYST,
        intent_id=intent.id,
    )
    (gap,) = await _gaps(deps, mission_id)
    assert gap["missing"] == "sensor_visibility"

    mixed_id, _mixed = await _hypothesis(deps, operation, data_sources=[ENDPOINT, ZEEK])
    mixed_intent = (await deps.hunt.snapshot(mixed_id)).of("intent")[0]
    await deps.hunt.record_gap(
        mixed_id,
        description="the network sensor does not see this flow",
        missing="sensor_visibility",
        technique_ids=[],
        subject="sonda-north",
        actor=ANALYST,
        intent_id=mixed_intent.id,
    )
    assert any(g["missing"] == "sensor_visibility" for g in await _gaps(deps, mixed_id))
