from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import func, select

from ogar.attack.stix_loader import TechniqueStatus, load_bundle, validate_technique_id
from ogar.backends.base import (
    MAX_DATASET_FIELDS,
    DatasetInfo,
    flatten_source_paths,
    select_dataset_fields,
)
from ogar.backends.memory import MemorySiemBackend
from ogar.db.models import AuditLogRow, GraphEdgeRow, GraphNodeRow, QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.discovery.job import classify, run_discovery
from ogar.domain.models import SYSTEM, Operation
from ogar.graphs import store
from ogar.graphs.kinds import GLOBAL_SCOPE, DataStream, Graph, Sensor, Technique
from ogar.graphs.store import GraphSchemaError

BUNDLE = Path(__file__).parent.parent / "fixtures" / "attack_mini.json"


async def _load(sessions: SessionFactory) -> None:
    async with sessions() as session, session.begin():
        await load_bundle(session, BUNDLE, classification="JAWNE", actor=SYSTEM)


async def _edges(sessions: SessionFactory) -> set[tuple[str, str, str]]:
    async with sessions() as session:
        nodes = {n.id: n.dedup_key for n in (await session.execute(select(GraphNodeRow))).scalars()}
        rows = (await session.execute(select(GraphEdgeRow))).scalars()
        return {(nodes[e.src_id], e.kind, nodes[e.dst_id]) for e in rows}


async def test_stix_loader_builds_threat_graph_and_is_idempotent(sessions: SessionFactory) -> None:
    async with sessions() as session, session.begin():
        stats = await load_bundle(session, BUNDLE, classification="JAWNE", actor=SYSTEM)
    assert (stats.techniques, stats.actors, stats.malware, stats.campaigns) == (4, 1, 2, 1)
    assert stats.edges == 5 and stats.skipped_relationships == 1
    assert await _edges(sessions) == {
        ("T1059.001", "subtechnique_of", "T1059"),
        ("G0001", "uses", "T1059.001"),
        ("G0001", "uses", "S0001"),
        ("S0001", "uses", "T1059"),
        ("C0001", "attributed_to", "G0001"),
    }
    async with sessions() as session, session.begin():
        again = await load_bundle(session, BUNDLE, classification="JAWNE", actor=SYSTEM)
    assert again.edges == 0
    async with sessions() as session:
        assert await session.scalar(select(func.count()).select_from(GraphNodeRow)) == 9
        tool = await store.find_node(
            session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="malware", dedup_key="S0002"
        )
        assert tool is not None and tool.props["is_tool"] is True


@pytest.mark.parametrize(
    ("tid", "expected"),
    [
        ("T1059", TechniqueStatus.VALID),
        ("t1059.001", TechniqueStatus.VALID),
        ("T1086", TechniqueStatus.REVOKED),
        ("T1064", TechniqueStatus.DEPRECATED),
        ("T9999", TechniqueStatus.UNKNOWN),
        ("T1059.01", TechniqueStatus.MALFORMED),
        ("PowerShell", TechniqueStatus.MALFORMED),
    ],
)
async def test_validate_technique_id(
    sessions: SessionFactory, tid: str, expected: TechniqueStatus
) -> None:
    await _load(sessions)
    async with sessions() as session:
        assert await validate_technique_id(session, tid) is expected


async def test_store_rejects_wrong_kind_and_unknown_edge(sessions: SessionFactory) -> None:
    async with sessions() as session:
        with pytest.raises(GraphSchemaError):
            await store.upsert_node(
                session,
                graph=Graph.ENV,
                scope="x",
                kind="technique",
                props=Technique(technique_id="T1", name="n", stix_id="s"),
                classification="JAWNE",
                actor=SYSTEM,
            )
        with pytest.raises(GraphSchemaError):
            await store.upsert_node(
                session,
                graph=Graph.ENV,
                scope="x",
                kind="sensor",
                props=DataStream(name="a"),
                classification="JAWNE",
                actor=SYSTEM,
            )
        a = await store.upsert_node(
            session, graph=Graph.ENV, scope="x", kind="data_stream", props=DataStream(name="A"),
            classification="JAWNE", actor=SYSTEM,
        )  # fmt: skip
        b = await store.upsert_node(
            session, graph=Graph.ENV, scope="x", kind="data_stream", props=DataStream(name="a"),
            classification="JAWNE", actor=SYSTEM,
        )  # fmt: skip
        assert a == b  # dedup key is computed (case-folded), not supplied
        with pytest.raises(GraphSchemaError):
            await store.upsert_edges(session, [(a, b, "made_up")], actor=SYSTEM)


def test_classify_uses_data_not_index_names() -> None:
    assert classify(DatasetInfo(dataset="zeek.dns", module="zeek")) == "zeek"
    assert classify(DatasetInfo(dataset="custom.netflow", namespaces=["suricata"])) == "suricata"
    assert classify(DatasetInfo(dataset="nsm", observer_vendors=["Zeek"])) == "zeek"
    assert classify(DatasetInfo(dataset="endpoint.events.process", module="endpoint")) == "endpoint"
    assert classify(DatasetInfo(dataset="x.y", host_os_types=["linux"])) == "endpoint"
    assert classify(DatasetInfo(dataset="nginx.access", module="nginx")) == "other"


async def test_discovery_builds_environment_graph(
    sessions: SessionFactory, backend: MemorySiemBackend, operation: Operation
) -> None:
    await _load(sessions)
    summary = await run_discovery(sessions, backend, operation, actor=SYSTEM)
    assert summary.zeek_datasets == ["zeek.connection"]
    assert summary.suricata_datasets == ["suricata.eve"]
    assert summary.community_id_sources == ["suricata.eve", "zeek.connection"]
    assert (summary.streams, summary.data_sources, summary.sensors, summary.rules) == (3, 3, 2, 2)
    assert summary.rule_technique_links == 1 and len(summary.warnings) == 1

    scope = str(operation.id)
    async with sessions() as session:
        sources = {
            n.dedup_key: n.props
            for n in await store.nodes(session, graph=Graph.ENV, scope=scope, kind="data_source")
        }
        assert sources["zeek.connection"]["community_id"] is True
        assert sources["endpoint.events.process"]["community_id"] is False
        assert sources["endpoint.events.process"]["family"] == "endpoint"
        fields = await store.nodes(session, graph=Graph.ENV, scope=scope, kind="ecs_field")
        names = {f.dedup_key for f in fields}
        assert "network.community_id" in names and "employee.salary" not in names
        sensors = {
            n.dedup_key: n.props
            for n in await store.nodes(session, graph=Graph.ENV, scope=scope, kind="sensor")
        }
        # visibility is a model, not an assumption: nothing is claimed until someone fills it in
        assert sensors["zeek:sonda-dmz"]["direction"] == "unknown"
        assert sensors["zeek:sonda-dmz"]["tls_visibility"] == "unknown"
        ledger = (await session.execute(select(QueryLedgerRow))).scalars().all()
        assert [r.language for r in ledger] == ["discovery"]
        actions = [a.action for a in (await session.execute(select(AuditLogRow))).scalars()]
        assert "discovery.run" in actions

    edges = await _edges(sessions)
    assert ("zeek.connection", "observed_on", "zeek:sonda-dmz") in edges
    assert ("logs-zeek.connection-default", "provides", "zeek.connection") in edges
    assert ("r-1", "covers_technique", "T1059.001") in edges


async def test_rediscovery_keeps_analyst_supplied_sensor_attributes(
    sessions: SessionFactory, backend: MemorySiemBackend, operation: Operation
) -> None:
    await run_discovery(sessions, backend, operation, actor=SYSTEM)
    scope = str(operation.id)
    async with sessions() as session, session.begin():
        await store.upsert_node(
            session,
            graph=Graph.ENV,
            scope=scope,
            kind="sensor",
            props=Sensor(
                name="sonda-dmz", sensor_kind="zeek", direction="north-south", segment="DMZ"
            ),
            classification="JAWNE",
            actor=SYSTEM,
        )
    await run_discovery(sessions, backend, operation, actor=SYSTEM)
    async with sessions() as session:
        node = await store.find_node(
            session, graph=Graph.ENV, scope=scope, kind="sensor", dedup_key="zeek:sonda-dmz"
        )
        assert node is not None
        assert node.props["direction"] == "north-south" and node.props["segment"] == "DMZ"
        assert node.props["community_id"] is True
        total = await session.scalar(
            select(func.count()).select_from(GraphNodeRow).where(GraphNodeRow.kind == "sensor")
        )
        assert total == 2


def test_flatten_source_paths_handles_nesting_lists_and_empties() -> None:
    doc = {
        "a": {"b": 1, "c": {"d": "x"}, "e": None, "f": ""},
        "items": [{"name": "n", "extra": None}, {"name": "m", "port": 80}],
        "tags": [],
        "empty": {},
        "flat.dotted": True,
        "zero": 0,
        "scalars": ["u", "v"],
    }
    assert flatten_source_paths(doc) == {
        "a.b", "a.c.d", "items.name", "items.port", "flat.dotted", "zero", "scalars",
    }  # fmt: skip


def test_select_dataset_fields_filters_to_known_and_caps_dropping_boilerplate() -> None:
    known = {"a.b", "geo", "agent.name", "tags", "ecs.version"}
    assert select_dataset_fields({"a.b", "geo.lat", "nope", "agent.name"}, known) == [
        "a.b",
        "agent.name",
        "geo",
    ]
    capped = select_dataset_fields({"a.b", "geo", "agent.name", "tags", "ecs.version"}, known, 2)
    assert capped == ["a.b", "geo"]
    assert len(
        select_dataset_fields({f"f{i}" for i in range(300)}, {f"f{i}" for i in range(300)})
    ) == (MAX_DATASET_FIELDS)


async def test_discovery_copies_populated_fields_into_data_source(
    sessions: SessionFactory, backend: MemorySiemBackend, operation: Operation
) -> None:
    await run_discovery(sessions, backend, operation, actor=SYSTEM)
    async with sessions() as session:
        sources = {
            n.dedup_key: n.props
            for n in await store.nodes(
                session, graph=Graph.ENV, scope=str(operation.id), kind="data_source"
            )
        }
    zeek = sources["zeek.connection"]["fields"]
    assert "destination.port" in zeek and "process.name" not in zeek
    assert "process.name" in sources["endpoint.events.process"]["fields"]
