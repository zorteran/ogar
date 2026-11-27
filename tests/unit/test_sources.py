"""Several named sources and environments in one instance (ADR-013, step b)."""

from __future__ import annotations

import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from ogar.agents.deps import Deps
from ogar.agents.loop import ToolError
from ogar.agents.worker_tools import WorkerContext, build_worker_tools
from ogar.attack.stix_loader import load_bundle
from ogar.backends.base import BackendError, QueryLanguage, RemoteClusterInfo
from ogar.backends.memory import MemoryNetworkBackend, MemorySiemBackend
from ogar.backends.registry import create_siem_backend
from ogar.config import Settings, load_settings
from ogar.db.models import OperationRow, QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.discovery.job import run_discovery_sources
from ogar.domain.models import SYSTEM, Limits, Operation, QueryContext, Scope
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.graphs import store
from ogar.graphs.kinds import DataSource, Graph, RemoteCluster, Sensor
from ogar.guard.scope import ScopeViolation, check_targets
from ogar.hunt.service import HuntService
from ogar.llm.client import ScriptedLLM
from ogar.services import operations
from ogar.services.network import NetworkService
from ogar.services.query import QueryService, QueryStatus, SourceError
from tests.conftest import (
    ANALYST,
    T0,
    add_operation,
    make_scope,
    ts,
    two_source_environments,
)
from tests.helpers import BUNDLE

CENTRAL_FROM = "FROM logs-zeek.connection-default"
SONDA_FROM = "FROM filebeat-sonda-conn"


def _qctx(op: Operation) -> QueryContext:
    return QueryContext(operation=op, actor=ANALYST)


# ------------------------------------------------------------------ configuration


def _write(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(body, encoding="utf-8")
    return path


TWO_SOURCES_YAML = """
sources:
  central: {siem: {backend: elastic, elastic: {url: "http://central:9200"}}}
  sonda07: {siem: {backend: elastic, elastic: {url: "http://sonda07:9200"}}}
environments:
  prod: {sources: [central, sonda07], primary: central}
environment: prod
"""


def test_config_without_sources_is_one_default_source_from_siem_and_network() -> None:
    settings = Settings(
        siem={"backend": "memory"}, network={"backend": "memory"}, environment="lab"
    )
    assert settings.source_names() == ["default"]
    assert settings.source("default").siem.backend == "memory"
    assert settings.source("default").network.backend == "memory"
    env = settings.environment_def()
    assert (env.name, env.sources, env.primary) == ("lab", ("default",), "default")
    assert settings.primary_source() == "default"
    with pytest.raises(KeyError):
        settings.source("sonda")
    with pytest.raises(KeyError):
        settings.environment_def("prod")


def test_legacy_env_var_still_reaches_the_default_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write(tmp_path, "siem: {backend: elastic, elastic: {url: 'http://es:9200'}}\n")
    monkeypatch.setenv("OGAR_SIEM__ELASTIC__API_KEY", "legacy-key")
    settings = load_settings(path)
    cfg = settings.source("default").siem.elastic
    assert cfg.url == "http://es:9200"
    assert cfg.api_key is not None and cfg.api_key.get_secret_value() == "legacy-key"


def test_several_sources_environments_and_per_source_secret_env_vars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # the name in the variable is case-insensitive; the source name itself is lower case
    monkeypatch.setenv("OGAR_SOURCES__SONDA07__SIEM__ELASTIC__API_KEY", "key-07")
    monkeypatch.setenv("OGAR_SOURCES__central__SIEM__ELASTIC__API_KEY", "key-central")
    settings = load_settings(_write(tmp_path, TWO_SOURCES_YAML))
    assert settings.source_names() == ["central", "sonda07"]
    keys = {
        n: (k.get_secret_value() if (k := settings.source(n).siem.elastic.api_key) else None)
        for n in settings.source_names()
    }
    assert keys == {"central": "key-central", "sonda07": "key-07"}
    assert settings.source("sonda07").siem.elastic.url == "http://sonda07:9200"
    env = settings.environment_def("prod")
    assert env.sources == ("central", "sonda07") and env.primary == "central"
    assert settings.environment == "prod"


def test_env_var_for_an_undeclared_source_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OGAR_SOURCES__SONDA70__SIEM__ELASTIC__API_KEY", "typo")
    with pytest.raises(ValueError, match="unknown source"):
        load_settings(_write(tmp_path, TWO_SOURCES_YAML))


@pytest.mark.parametrize(
    ("yaml_text", "message"),
    [
        (
            "sources: {Bad_Name: {}}\n",
            "must match",
        ),
        (
            "sources: {a: {}}\nenvironments: {prod: {sources: [a, ghost]}}\nenvironment: prod\n",
            "unknown source",
        ),
        (
            "sources: {a: {}, b: {}}\nenvironments: {prod: {sources: [a], primary: b}}\n"
            "environment: prod\n",
            "not one of its sources",
        ),
        (
            "sources: {default: {}}\nsiem: {backend: memory}\n",
            "already define the source 'default'",
        ),
        (
            "sources: {a: {}}\nenvironments: {prod: {sources: [a]}}\nenvironment: lab\n",
            "not defined under",
        ),
    ],
)
def test_invalid_source_configuration_is_refused_at_load(
    tmp_path: Path, yaml_text: str, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        load_settings(_write(tmp_path, yaml_text))


def test_environments_default_to_all_sources_with_primary_default_or_first() -> None:
    settings = Settings(sources={"default": {}, "x": {}})
    assert settings.environment_def().primary == "default"
    settings = Settings(sources={"x": {}, "y": {}}, environment="e")
    assert settings.environment_def().sources == ("x", "y")
    assert settings.environment_def().primary == "x"
    # defined environments without an explicit `environment`: the first one is the default
    settings = Settings(
        sources={"x": {}, "y": {}},
        environments={"one": {"sources": ["y"]}, "two": {"sources": ["x"]}},
    )
    assert settings.environment == "one" and settings.primary_source() == "y"


def test_top_level_siem_next_to_sources_is_the_default_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Old config + one added source: the old file and its env var keep working unchanged."""
    monkeypatch.setenv("OGAR_SIEM__ELASTIC__API_KEY", "main-key")
    monkeypatch.setenv("OGAR_SOURCES__SONDA__SIEM__ELASTIC__API_KEY", "sonda-key")
    path = _write(
        tmp_path,
        "siem: {backend: elastic, elastic: {url: 'http://main:9200'}}\n"
        "sources: {sonda: {siem: {backend: elastic, elastic: {url: 'http://sonda:9201'}}}}\n"
        "environments: {default: {sources: [default, sonda], primary: default}}\n"
        "environment: default\n",
    )
    settings = load_settings(path)
    assert settings.source_names() == ["default", "sonda"]
    main = settings.source("default").siem.elastic
    assert main.url == "http://main:9200" and main.api_key is not None
    assert main.api_key.get_secret_value() == "main-key"
    sonda = settings.source("sonda").siem.elastic
    assert sonda.api_key is not None and sonda.api_key.get_secret_value() == "sonda-key"
    assert settings.primary_source() == "default"
    # without any environments every source is in the one environment; primary = default
    bare = Settings(sources={"sonda": {}}, siem={"backend": "memory"})
    assert bare.environment_def().sources == ("default", "sonda")
    assert bare.primary_source() == "default"


def test_backend_factories_take_the_config_of_one_source() -> None:
    settings = Settings(
        sources={"a": {"siem": {"backend": "memory"}}, "b": {"siem": {"backend": "memory"}}}
    )
    assert isinstance(create_siem_backend(settings.source("b")), MemorySiemBackend)


# ------------------------------------------------------------------ scope


def test_scope_patterns_per_source_and_old_scopes() -> None:
    scope = make_scope(sources={"sonda": ["filebeat-*"]})
    assert scope.patterns_for(None) == ["logs-*"]
    assert scope.patterns_for("central", primary="central") == ["logs-*"]
    assert scope.patterns_for("sonda", primary="central") == ["filebeat-*"]
    assert scope.patterns_for("nowhere", primary="central") == []  # not listed = out of scope
    assert scope.source_names("central") == ["central", "sonda"]
    # a scope stored before multi-source support
    old = Scope.model_validate(
        {
            "index_patterns": ["logs-*"],
            "time_from": T0.isoformat(),
            "time_to": (T0.replace(year=2027)).isoformat(),
        }
    )
    assert old.sources == {} and old.source_names("central") == ["central"]
    with pytest.raises(ValidationError):
        make_scope(sources={"Bad Name": ["x-*"]})
    with pytest.raises(ValidationError):
        make_scope(sources={"sonda": ["*"]})  # same per-pattern validation as the primary
    with pytest.raises(ValidationError):
        make_scope(sources={"sonda": []})


def test_check_targets_takes_the_source() -> None:
    scope = make_scope(sources={"sonda": ["filebeat-*"]})
    check_targets(["logs-zeek-x"], scope)  # primary
    check_targets(["filebeat-1"], scope, "sonda", "central")
    with pytest.raises(ScopeViolation, match="source 'sonda'"):
        check_targets(["logs-zeek-x"], scope, "sonda", "central")
    with pytest.raises(ScopeViolation, match="no index patterns for source 'lab'"):
        check_targets(["filebeat-1"], scope, "lab", "central")


async def test_old_stored_operation_loads_and_behaves_as_primary_only(
    sessions: SessionFactory, multi_service: QueryService
) -> None:
    raw = {
        "index_patterns": ["logs-*"],
        "time_from": (T0 - timedelta(days=1)).isoformat(),
        "time_to": (T0 + timedelta(days=7)).isoformat(),
    }  # exactly what an old row holds: no `sources`
    op = await add_operation(sessions, "old-op", scope=raw)
    async with sessions() as session:
        loaded = await operations.get_operation(session, "old-op")
    assert loaded.scope.sources == {} and loaded.environment == "prod"
    ok = await multi_service.run(
        _qctx(loaded), language=QueryLanguage.ESQL, text=f"{CENTRAL_FROM} | LIMIT 1"
    )
    assert ok.ok
    # the sonda source is not in an old scope
    refused = await multi_service.run(
        _qctx(loaded), language=QueryLanguage.ESQL, text=f"{SONDA_FROM} | LIMIT 1", source="sonda"
    )
    assert refused.status is QueryStatus.REJECTED_SCOPE
    assert "no index patterns for source 'sonda'" in (refused.reason or "")
    assert op.id == loaded.id


# ------------------------------------------------------------------ guard and ledger


async def test_a_query_goes_to_exactly_one_source_and_the_ledger_records_it(
    sessions: SessionFactory,
    multi_service: QueryService,
    source_backends: dict[str, MemorySiemBackend],
) -> None:
    op = await add_operation(sessions, "op-two")
    central = await multi_service.run(
        _qctx(op), language=QueryLanguage.ESQL, text=f"{CENTRAL_FROM} | STATS n = COUNT(*)"
    )
    sonda = await multi_service.run(
        _qctx(op),
        language=QueryLanguage.ESQL,
        text=f"{SONDA_FROM} | STATS n = COUNT(*)",
        source="sonda",
    )
    assert central.ok and sonda.ok
    assert central.summary is not None and sonda.summary is not None
    assert central.summary.samples[0]["n"] == 10 + 30 and sonda.summary.samples[0]["n"] == 12
    assert len(source_backends["central"].executed) == 1  # nothing leaked to the other source
    assert len(source_backends["sonda"].executed) == 1
    async with sessions() as session:
        rows = (
            await session.execute(
                select(QueryLedgerRow)
                .where(QueryLedgerRow.operation_id == op.id)
                .order_by(QueryLedgerRow.created_at)
            )
        ).scalars()
        recorded = {r.id: (r.source, r.backend) for r in rows}
    assert recorded[central.ledger_id] == ("central", "memory")
    assert recorded[sonda.ledger_id] == ("sonda", "memory")


async def test_a_target_allowed_on_one_source_is_rejected_on_the_other(
    sessions: SessionFactory, multi_service: QueryService
) -> None:
    op = await add_operation(sessions, "op-two")
    # logs-* is the primary's pattern: refused when sent to sonda, whose scope says filebeat-*
    wrong = await multi_service.run(
        _qctx(op),
        language=QueryLanguage.ESQL,
        text=f"{CENTRAL_FROM} | LIMIT 1",
        source="sonda",
    )
    assert wrong.status is QueryStatus.REJECTED_SCOPE and "source 'sonda'" in (wrong.reason or "")
    other = await multi_service.run(
        _qctx(op), language=QueryLanguage.ESQL, text=f"{SONDA_FROM} | LIMIT 1"
    )
    assert other.status is QueryStatus.REJECTED_SCOPE  # and filebeat-* is not the primary's
    async with sessions() as session:
        rows = {
            r.id: r.source
            for r in (
                await session.execute(
                    select(QueryLedgerRow).where(QueryLedgerRow.operation_id == op.id)
                )
            ).scalars()
        }
    assert rows[wrong.ledger_id] == "sonda" and rows[other.ledger_id] == "central"


async def test_unknown_source_and_unconfigured_environment_are_rejected(
    sessions: SessionFactory, multi_service: QueryService
) -> None:
    op = await add_operation(sessions, "op-two")
    ghost = await multi_service.run(
        _qctx(op), language=QueryLanguage.ESQL, text="FROM x-* | LIMIT 1", source="ghost"
    )
    assert ghost.status is QueryStatus.REJECTED_SCOPE
    assert "not a member of environment 'prod'" in (ghost.reason or "")

    # a configured source that is not a member of the operation's environment
    lab_op = await add_operation(
        sessions, "op-lab", environment="lab", scope=make_scope(index_patterns=["filebeat-*"])
    )
    nonmember = await multi_service.run(
        _qctx(lab_op),
        language=QueryLanguage.ESQL,
        text=f"{CENTRAL_FROM} | LIMIT 1",
        source="central",
    )
    assert nonmember.status is QueryStatus.REJECTED_SCOPE
    assert "not a member of environment 'lab'" in (nonmember.reason or "")

    foreign = await add_operation(sessions, "op-foreign", environment="elsewhere")
    refused = await multi_service.run(
        _qctx(foreign), language=QueryLanguage.ESQL, text=f"{CENTRAL_FROM} | LIMIT 1"
    )
    assert refused.status is QueryStatus.REJECTED_SCOPE
    assert "'elsewhere'" in (refused.reason or "") and "not configured" in (refused.reason or "")
    with pytest.raises(SourceError):
        multi_service.resolve(foreign)
    async with sessions() as session:
        ledger = (
            await session.execute(
                select(QueryLedgerRow).where(QueryLedgerRow.id == ghost.ledger_id)
            )
        ).scalar_one()
    assert (ledger.source, ledger.backend, ledger.status) == ("ghost", "none", "rejected_scope")


async def test_a_second_environment_uses_its_own_primary(
    sessions: SessionFactory, multi_service: QueryService
) -> None:
    lab_op = await add_operation(
        sessions,
        "op-lab",
        environment="lab",
        scope=make_scope(index_patterns=["filebeat-sonda-conn"]),
    )
    assert multi_service.resolve(lab_op) == "sonda"
    outcome = await multi_service.run(
        _qctx(lab_op), language=QueryLanguage.ESQL, text=f"{SONDA_FROM} | STATS n = COUNT(*)"
    )
    assert outcome.ok and outcome.summary is not None and outcome.summary.samples[0]["n"] == 12
    fields = await multi_service.fields_for(lab_op)
    assert "dns.question.name" not in fields and "destination.port" in fields  # sonda's fields


async def test_field_cache_is_per_source(
    sessions: SessionFactory, multi_service: QueryService
) -> None:
    op = await add_operation(sessions, "op-two")
    # dns.question.name exists only on sonda: the same field name must not be "known" via the
    # other source's cache entry
    sonda = await multi_service.fields_for(op, "sonda")
    central = await multi_service.fields_for(op, "central")
    assert "dns.question.name" in sonda and "dns.question.name" not in central
    unknown = await multi_service.run(
        _qctx(op),
        language=QueryLanguage.ESQL,
        text=f"{CENTRAL_FROM} | WHERE dns.question.name IS NOT NULL | LIMIT 1",
    )
    assert unknown.status is QueryStatus.REJECTED_VALIDATION


async def test_remote_cluster_state_is_cached_per_source(
    sessions: SessionFactory, source_backends: dict[str, MemorySiemBackend]
) -> None:
    source_backends["central"].remotes = [RemoteClusterInfo(alias="sonda01", connected=True)]
    source_backends["sonda"].remotes = [RemoteClusterInfo(alias="other", connected=False)]
    service = QueryService(
        sessions,
        source_backends,
        FilesystemEvidenceStore(Path("/nonexistent-never-written")),
        "prod",
        environments=two_source_environments(),
    )
    assert [r.alias for r in await service.remote_clusters("central")] == ["sonda01"]
    assert [r.alias for r in await service.remote_clusters("sonda")] == ["other"]


async def test_source_infos_name_kind_and_primary_only(
    sessions: SessionFactory, multi_service: QueryService
) -> None:
    op = await add_operation(sessions, "op-two")
    assert await multi_service.source_infos(op) == [
        {"name": "central", "kind": "memory", "primary": True},
        {"name": "sonda", "kind": "memory", "primary": False},
    ]


# ------------------------------------------------------------------ network evidence


async def test_network_backend_per_source(
    sessions: SessionFactory, evidence_store: FilesystemEvidenceStore
) -> None:
    def session_doc(node: str) -> dict[str, Any]:
        return {
            "node": node,
            "id": f"id-{node}",
            "firstPacket": T0,
            "source.ip": "10.0.0.1",
            "destination.ip": "203.0.113.9",
        }

    net = NetworkService(
        sessions,
        {"sonda": MemoryNetworkBackend([session_doc("sonda-node")])},  # central has no Arkime
        evidence_store,
        two_source_environments(),
    )
    op = await add_operation(sessions, "op-net")
    on_sonda = await net.sessions(_qctx(op), "", source="sonda")
    assert on_sonda.ok and [s.node for s in on_sonda.sessions] == ["sonda-node"]
    # the default is the primary (central), which has no network backend
    on_primary = await net.sessions(_qctx(op), "")
    assert on_primary.status is QueryStatus.REJECTED_SCOPE
    assert "no network-evidence backend" in (on_primary.reason or "")
    assert "'central'" in (on_primary.reason or "")
    assert net.sources_with_network(op) == ["sonda"]
    assert net.source_names() == ["sonda"]
    # a source outside the operation scope is refused even though it has a backend
    old = await add_operation(
        sessions, "op-old", scope=make_scope().model_dump(mode="json") | {"sources": {}}
    )
    outside = await net.sessions(_qctx(old), "", source="sonda")
    assert outside.status is QueryStatus.REJECTED_SCOPE and "not in the operation scope" in (
        outside.reason or ""
    )
    async with sessions() as session:
        rows = {
            r.id: (r.source, r.backend)
            for r in (
                await session.execute(
                    select(QueryLedgerRow).where(QueryLedgerRow.language == "arkime")
                )
            ).scalars()
        }
    assert rows[on_sonda.ledger_id] == ("sonda", "memory-net")
    assert rows[on_primary.ledger_id] == ("central", "none")


# ------------------------------------------------------------------ discovery


async def _env(sessions: SessionFactory, op: Operation, kind: str) -> dict[str, dict[str, Any]]:
    async with sessions() as session:
        nodes = await store.nodes(session, graph=Graph.ENV, scope=str(op.id), kind=kind)
    return {n.dedup_key: n.props for n in nodes}


async def test_discovery_over_two_sources_merges_datasets_and_keeps_sensors_apart(
    sessions: SessionFactory, source_backends: dict[str, MemorySiemBackend]
) -> None:
    source_backends["central"].remotes = [RemoteClusterInfo(alias="sonda01", connected=True)]
    source_backends["sonda"].remotes = [RemoteClusterInfo(alias="sonda01", connected=False)]
    source_backends["central"].indices["sonda01:filebeat-x"] = [
        {
            "@timestamp": ts(1),
            "event.dataset": "zeek.connection",
            "event.module": "zeek",
            "observer.name": "x1",
        }
    ]
    scope = make_scope(
        index_patterns=["logs-*", "sonda01:filebeat-*"],
        sources={"sonda": ["filebeat-*", "sonda01:filebeat-*"]},
    )
    op = await add_operation(sessions, "op-disc", scope=scope)
    summaries = await run_discovery_sources(
        sessions, source_backends, op, actor=SYSTEM, primary="central"
    )
    assert list(summaries) == ["central", "sonda"]
    assert summaries["sonda"].source == "sonda" and summaries["sonda"].data_sources == 2

    sources = await _env(sessions, op, "data_source")
    # ONE node per dataset, listing every source that holds it
    conn = DataSource.model_validate(sources["zeek.connection"])
    assert conn.sources == ["central", "sonda"]
    assert conn.source_docs == {"central": 41, "sonda": 12}
    assert conn.doc_count == 53
    assert set(conn.fields) >= {"destination.port", "source.ip"}  # union
    dns = DataSource.model_validate(sources["zeek.dns"])
    assert dns.sources == ["sonda"] and dns.source_docs == {"sonda": 5}
    assert DataSource.model_validate(sources["endpoint.events.process"]).sources == ["central"]
    # cluster counts of non-primary sources are prefixed: no collision with the primary's
    assert conn.clusters["sonda01"] == 1 and conn.clusters["(local)"] == 40
    assert conn.clusters["sonda/(local)"] == 12

    # the remote cluster alias sonda01 on two sources = two nodes
    clusters = await _env(sessions, op, "remote_cluster")
    assert set(clusters) == {"sonda01", "sonda@sonda01"}
    assert RemoteCluster.model_validate(clusters["sonda01"]).source is None  # primary
    assert RemoteCluster.model_validate(clusters["sonda@sonda01"]).connected is False
    assert RemoteCluster.model_validate(clusters["sonda@sonda01"]).source == "sonda"
    assert summaries["sonda"].disconnected_clusters == ["sonda01"]

    # a probe with the same name on two sources would be two sensors
    sensors = await _env(sessions, op, "sensor")
    assert "zeek:sonda-dmz" in sensors and "zeek:sonda@sonda07" in sensors
    assert Sensor.model_validate(sensors["zeek:sonda@sonda07"]).source == "sonda"
    assert Sensor.model_validate(sensors["zeek:sonda-dmz"]).source is None

    # one ledger row per source for the discovery itself
    async with sessions() as session:
        rows = (
            await session.execute(
                select(QueryLedgerRow).where(
                    QueryLedgerRow.operation_id == op.id, QueryLedgerRow.language == "discovery"
                )
            )
        ).scalars()
        assert sorted(r.source or "" for r in rows) == ["central", "sonda"]

    # re-running one source does not drop what the other contributed
    again = await run_discovery_sources(
        sessions, {"sonda": source_backends["sonda"]}, op, actor=SYSTEM, primary="central"
    )
    assert list(again) == ["sonda"]
    conn2 = DataSource.model_validate((await _env(sessions, op, "data_source"))["zeek.connection"])
    assert conn2.source_docs == {"central": 41, "sonda": 12}


async def test_old_data_source_nodes_without_source_props_still_load(
    sessions: SessionFactory,
) -> None:
    legacy = {
        "dataset": "zeek.connection",
        "family": "zeek",
        "doc_count": 7,
        "community_id": True,
    }
    node = DataSource.model_validate(legacy)
    assert node.sources == [] and node.source_docs == {}
    assert Sensor.model_validate({"name": "s", "sensor_kind": "zeek"}).source is None
    assert Sensor(name="Probe", sensor_kind="zeek").dedup_key() == "zeek:probe"  # unchanged key


# ------------------------------------------------------------------ agents


@pytest.fixture
async def multi_deps(
    sessions: SessionFactory,
    source_backends: dict[str, MemorySiemBackend],
    evidence_store: FilesystemEvidenceStore,
) -> tuple[Deps, Operation]:
    async with sessions() as session, session.begin():
        await load_bundle(session, BUNDLE, classification="JAWNE", actor=SYSTEM)
    op = await add_operation(
        sessions,
        "op-agents",
        scope=make_scope(
            sources={"sonda": ["filebeat-*"]}, limits=Limits(max_queries_per_intent=40)
        ),
    )
    await run_discovery_sources(sessions, source_backends, op, actor=SYSTEM, primary="central")
    deps = Deps(
        settings=Settings(language="en", api={"auth": "none"}),
        sessions=sessions,
        llm=ScriptedLLM([]),
        hunt=HuntService(sessions),
        query=QueryService(
            sessions,
            source_backends,
            evidence_store,
            "prod",
            environments=two_source_environments(),
        ),
    )
    return deps, op


async def _worker_ctx(deps: Deps, op: Operation) -> WorkerContext:
    mission = await deps.hunt.create_mission(op, title="t", input_text="x", actor=ANALYST)
    return WorkerContext(deps, op, mission.id, uuid.uuid4())


async def test_dataset_resolves_to_its_only_holder_else_fails_with_candidates(
    multi_deps: tuple[Deps, Operation],
) -> None:
    deps, op = multi_deps
    ctx = await _worker_ctx(deps, op)
    assert ctx.multi and ctx.sources == ["central", "sonda"] and ctx.primary == "central"
    assert await ctx.pick_source("zeek.dns", None) == "sonda"  # unique holder
    assert await ctx.pick_source("endpoint.events.process", None) == "central"
    assert await ctx.pick_source("zeek.connection", "sonda") == "sonda"  # explicit wins
    with pytest.raises(ToolError, match=r"several sources: central, sonda.*source=<name>"):
        await ctx.pick_source("zeek.connection", None)
    with pytest.raises(ToolError, match="not in the discovered data sources"):
        await ctx.pick_source("zeek.nonexistent", None)
    with pytest.raises(ToolError, match="unknown source 'ghost'; in scope: central, sonda"):
        await ctx.pick_source("zeek.dns", "ghost")
    assert await ctx.pick_source(None, None) == "central"  # no dataset: the primary


def _tool(deps: Deps, ctx: WorkerContext, name: str) -> Any:
    return next(t for t in build_worker_tools(ctx, "network") if t.name == name)


async def test_worker_tools_route_each_call_to_the_resolved_source(
    multi_deps: tuple[Deps, Operation], source_backends: dict[str, MemorySiemBackend]
) -> None:
    deps, op = multi_deps
    ctx = await _worker_ctx(deps, op)
    find_events = _tool(deps, ctx, "find_events")
    dns = await find_events.handler(find_events.args(dataset="zeek.dns", group_by=["source.ip"]))
    assert "source: sonda" in dns.splitlines()[0] and "10.7.0.9" in dns
    with pytest.raises(ToolError, match="several sources"):
        await find_events.handler(find_events.args(dataset="zeek.connection"))
    explicit = await find_events.handler(
        find_events.args(dataset="zeek.connection", source="sonda", group_by=["destination.ip"])
    )
    assert "source: sonda" in explicit.splitlines()[0] and "198.51.100.50" in explicit
    primary = await find_events.handler(
        find_events.args(dataset="zeek.connection", source="central", group_by=["destination.ip"])
    )
    assert "source:" not in primary.splitlines()[0]  # primary results carry no extra marker
    assert "203.0.113.99" in primary and "198.51.100.50" not in primary
    # beacon_stats on the sonda copy of the dataset: only its own 12 connections
    beacon = _tool(deps, ctx, "beacon_stats")
    out = await beacon.handler(beacon.args(dataset="zeek.connection", source="sonda"))
    assert "source: sonda" in out and "connections analysed: 12" in out
    assert len(source_backends["central"].executed) >= 1
    # every call left a ledger row naming its source (so any ledger id can be cited)
    ledger = out.split("ledger_id: ")[1][:8]
    async with deps.sessions() as session:
        rows = (await session.execute(select(QueryLedgerRow))).scalars().all()
    assert next(r.source for r in rows if r.id.hex.startswith(ledger)) == "sonda"


async def test_the_source_argument_exists_only_for_multi_source_operations(
    multi_deps: tuple[Deps, Operation], sessions: SessionFactory, tmp_path: Path
) -> None:
    deps, op = multi_deps
    multi_tools = {t.name: t for t in build_worker_tools(await _worker_ctx(deps, op), "network")}
    for name in ("esql_query", "find_events", "find_fields", "beacon_stats", "dns_stats"):
        assert "source" in multi_tools[name].schema()["function"]["parameters"]["properties"]
    assert (
        "source"
        not in multi_tools["record_finding"].schema()["function"]["parameters"]["properties"]
    )

    single_op = await add_operation(sessions, "op-single", scope=make_scope())  # primary only
    single_tools = {
        t.name: t for t in build_worker_tools(await _worker_ctx(deps, single_op), "network")
    }
    for tool in single_tools.values():
        assert "source" not in tool.schema()["function"]["parameters"].get("properties", {})
    schema = single_tools["find_events"].schema()["function"]["parameters"]["properties"]
    assert set(schema) == {"dataset", "filters", "group_by", "show", "rare", "clusters"}


async def test_env_overview_lists_sources_only_for_multi_source_operations(
    multi_deps: tuple[Deps, Operation], sessions: SessionFactory
) -> None:
    deps, op = multi_deps
    text = (await deps.env_overview(op)).render()
    assert text.splitlines()[0].startswith("SOURCES: central (memory, primary), sonda (memory)")
    assert "docs per source" in text
    assert "- zeek.connection | zeek | 52 | yes | central=40, sonda=12" in text
    assert "per cluster" not in text  # no remote clusters here: the column would be noise
    assert "- zeek.dns | zeek | 5 | no | sonda=5" in text
    assert "| source" in text and "sonda07 | zeek" in text
    single_op = await add_operation(sessions, "op-single2", scope=make_scope())
    plain = (await deps.env_overview(single_op)).render()
    assert "SOURCES:" not in plain.replace("DATA SOURCES (", "") and "per source" not in plain


async def test_worker_prompt_template_has_one_from_line_per_source(
    multi_deps: tuple[Deps, Operation],
) -> None:
    from ogar.agents import roles

    deps, op = multi_deps
    captured: dict[str, str] = {}

    async def fake_run_agent(*args: Any, **kwargs: Any) -> Any:
        captured["user"] = kwargs["user"]
        raise RuntimeError("stop")

    mission = await deps.hunt.create_mission(op, title="t", input_text="x", actor=ANALYST)
    hyp_id, _ = await deps.hunt.add_hypothesis(
        mission.id,
        statement="If C2 then beacons",
        technique_ids=[],
        data_sources=["zeek.connection"],
        actor=ANALYST,
    )
    from ogar.hunt.service import short

    intent_id = await deps.hunt.add_intent(
        mission.id,
        hypothesis_ref=short(hyp_id),
        description="d",
        profile="network",
        actor=ANALYST,
    )
    snapshot = await deps.hunt.snapshot(mission.id)
    intent_node = next(n for n in snapshot.of("intent") if n.id == intent_id)
    from ogar.graphs.kinds import Intent

    original = roles.run_agent
    roles.run_agent = fake_run_agent  # type: ignore[assignment]
    try:
        with pytest.raises(RuntimeError, match="stop"):
            await roles.run_worker(
                deps, op, mission.id, intent_id, Intent.model_validate(intent_node.props)
            )
    finally:
        roles.run_agent = original
    user = captured["user"]
    assert "source central (primary, default): FROM logs-*" in user
    assert "source sonda: FROM filebeat-*" in user


# ------------------------------------------------------------------ API


async def test_environments_endpoint_never_exposes_connection_details(
    multi_deps: tuple[Deps, Operation], monkeypatch: pytest.MonkeyPatch
) -> None:
    import httpx

    from ogar.api.app import app

    deps, _ = multi_deps

    async def down() -> None:
        raise BackendError("authentication failed")

    # a source that is down or has no key must not break the listing
    monkeypatch.setattr(deps.query._backends["sonda"], "capabilities", down)
    app.state.deps = deps
    app.state.tasks = set()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        response = await http.get("/api/environments")
        listing = await http.get("/api/operations")
    assert response.status_code == 200
    body = response.json()
    assert [e["name"] for e in body] == ["prod", "lab"]
    prod = body[0]
    assert prod["primary"] == "central"
    assert prod["sources"] == [
        {
            "name": "central",
            "kind": "memory",
            "primary": True,
            "network": False,
            "network_clusters": [],
        },
        {
            "name": "sonda",
            "kind": "memory",
            "primary": False,
            "network": False,
            "network_clusters": [],
        },
    ]
    assert "url" not in response.text and "key" not in response.text.lower()
    ops = listing.json()
    assert ops[0]["environment"] == "prod" and ops[0]["scope"]["sources"] == {
        "sonda": ["filebeat-*"]
    }


def test_operation_row_scope_round_trip_keeps_sources() -> None:
    scope = make_scope(sources={"sonda": ["filebeat-*"]})
    row = OperationRow(
        id=uuid.uuid4(), name="x", phase="prepare", classification="JAWNE",
        scope=scope.model_dump(mode="json"),
    )  # fmt: skip
    assert Scope.model_validate(row.scope).sources == {"sonda": ["filebeat-*"]}


# ------------------------------------------------------------------ CLI


def test_cli_operation_create_show_and_list_print_sources(tmp_path: Path) -> None:
    import asyncio

    from sqlalchemy.ext.asyncio import create_async_engine
    from typer.testing import CliRunner

    from ogar.cli.main import app
    from ogar.db.models import Base

    db = tmp_path / "ogar.db"

    async def create_schema() -> None:
        engine = create_async_engine(f"sqlite+aiosqlite:///{db}")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        await engine.dispose()

    asyncio.run(create_schema())
    config = _write(
        tmp_path,
        TWO_SOURCES_YAML + f"database: {{url: 'sqlite+aiosqlite:///{db}'}}\n",
    )
    run = CliRunner().invoke
    window = [
        "--from",
        "2026-11-01T00:00:00Z",
        "--to",
        "2026-11-20T00:00:00Z",
        "--config",
        str(config),
    ]
    created = run(
        app,
        ["operation", "create", "--name", "op-cli", "-i", "logs-*",
         "--source-index", "sonda07=filebeat-*", "--source-index", "sonda07=extra-*", *window],
    )  # fmt: skip
    assert created.exit_code == 0, created.output
    assert "operation op-cli created" in created.output and "environment prod" in created.output
    shown = run(app, ["operation", "show", "-o", "op-cli", "--config", str(config)])
    assert shown.exit_code == 0, shown.output
    assert "central (primary), sonda07" in shown.output
    assert "central[primary]=logs-* sonda07=filebeat-*,extra-*" in shown.output
    listed = run(app, ["operation", "list", "--config", str(config)])
    assert "op-cli" in listed.output and "sonda07=filebeat-*,extra-*" in listed.output
    # the primary is set with -i only; unknown sources and environments are refused
    for extra, message in (
        (["--source-index", "central=x-*"], "primary source"),
        (["--source-index", "ghost=x-*"], "not in environment"),
        (["--source-index", "nopattern"], "NAME=PATTERN"),
        (["--env", "nope"], "not configured"),
    ):
        bad = run(app, ["operation", "create", "--name", "bad", "-i", "x-*", *extra, *window])
        assert bad.exit_code == 1 and message in bad.output, (extra, bad.output)

    async def stored() -> tuple[str, dict[str, Any]]:
        engine = create_async_engine(f"sqlite+aiosqlite:///{db}")
        try:
            async with engine.connect() as conn:
                row = (
                    await conn.execute(
                        select(OperationRow.environment, OperationRow.scope).where(
                            OperationRow.name == "op-cli"
                        )
                    )
                ).one()
        finally:
            await engine.dispose()
        return row[0], row[1]

    env, scope = asyncio.run(stored())
    assert env == "prod" and scope["sources"] == {"sonda07": ["filebeat-*", "extra-*"]}
