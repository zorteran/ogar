"""ADR-015 section 3: one Arkime per sensor (remote cluster), chosen by where the flow was seen.

The network backends are in-memory doubles that record what reached them, so every claim of the
form "nothing was sent to the other instance" is an assertion on the double, not on a string.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Awaitable, Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import select

from ogar.agents.deps import Deps
from ogar.agents.loop import Tool, ToolError
from ogar.agents.worker_tools import (
    PIVOT_FIELDS,
    ArkimePayloadArgs,
    ArkimeSessionArgs,
    ArkimeSessionsArgs,
    ArkimeUniqueArgs,
    PivotArgs,
    WorkerContext,
    build_worker_tools,
)
from ogar.analytics.query_builder import BuildError, EventQuery, render_dsl, render_esql
from ogar.attack.stix_loader import load_bundle
from ogar.backends.arkime import ArkimeBackend
from ogar.backends.base import (
    FieldInfo,
    QueryLanguage,
    QueryRequest,
    cluster_of,
)
from ogar.backends.memory import MemoryNetworkBackend, MemorySiemBackend
from ogar.backends.registry import create_network_backends
from ogar.config import CLUSTER_ALIAS, Settings, load_settings
from ogar.db.models import OperationRow, QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.discovery.job import run_discovery
from ogar.domain.models import SYSTEM, Limits, Operation, QueryContext, TimeRange
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.guard import dsl_inspect, esql_inspect
from ogar.guard.policy import PolicyViolation
from ogar.hunt.service import HuntService, short
from ogar.llm.client import ScriptedLLM
from ogar.services.network import NetworkService, instance_label
from ogar.services.query import QueryService, QueryStatus
from tests.conftest import ANALYST, T0, make_scope, ts
from tests.helpers import BUNDLE
from tests.unit.test_query_builder import FIELDS
from tests.unit.test_query_dsl import Es
from tests.unit.test_query_dsl import backend as elastic_backend
from tests.unit.test_query_dsl import req as dsl_request
from tests.unit.test_search_path import ZEEK, SearchBackend, search_indices, sonda

Doc = dict[str, Any]
SENSORS = ("sonda01", "sonda02", "sonda03")
PATTERNS = ("logs-*", *(f"{s}:logs-*" for s in SENSORS))
CONN = "logs-zeek.connection-default"


# ------------------------------------------------------------------ data


def flow(cid: str, src: str, dst: str, i: int) -> Doc:
    return {
        "@timestamp": ts(i),
        "event.dataset": ZEEK,
        "event.module": "zeek",
        "source.ip": src,
        "source.port": 40000 + i,
        "destination.ip": dst,
        "destination.port": 80,
        "network.community_id": cid,
    }


FULL: Doc = {  # every field the pivot shows, so the show list is as long as it can get
    "@timestamp": ts(30),
    "event.dataset": ZEEK,
    "event.action": "connection",
    "source.ip": "10.10.1.23",
    "source.port": 40000,
    "destination.ip": "203.0.113.7",
    "destination.port": 80,
    "network.transport": "tcp",
    "network.bytes": 1234,
    "network.community_id": "1:full",
    "rule.name": "ET TEST",
    "url.original": "http://203.0.113.7/x",
    "dns.question.name": "c2.example.test",
    "tls.server.name": "c2.example.test",
    "host.name": "ws-01",
    "process.name": "updater.exe",
    "process.pid": 4242,
    "process.entity_id": "ws-01-abc",
    "process.executable": "C:/updater.exe",
    "user.name": "p.zielinski",
}


def indices() -> dict[str, list[Doc]]:
    idx = search_indices()
    idx[CONN] += [
        flow("1:loc", "10.0.0.5", "203.0.113.7", 20),
        flow("1:lsa", "10.0.0.6", "203.0.113.8", 21),
    ]
    idx["sonda01:logs-zeek.connection-default"] += [
        flow("1:lsa", "10.0.0.6", "203.0.113.8", 21),
        flow("1:two", "10.0.0.7", "203.0.113.9", 22),
        dict(FULL),
    ]
    idx["sonda02:logs-zeek.connection-default"] = [flow("1:s2only", "192.0.2.10", "10.10.1.25", 23)]
    idx["sonda03:logs-zeek.connection-default"] = [flow("1:two", "10.0.0.7", "203.0.113.9", 22)]
    return idx


class RecordingNet(MemoryNetworkBackend):
    """Memory Arkime that remembers every call, so a test can prove it was (not) asked."""

    def __init__(self, name: str, cids: list[str]) -> None:
        super().__init__(
            [
                {
                    "node": name,
                    "id": f"{name}-{n}",
                    "firstPacket": T0 + timedelta(minutes=20 + n),
                    "communityId": cid,
                    "payload": f"pcap of {cid} on {name}".encode(),
                }
                for n, cid in enumerate(cids)
            ]
        )
        self.arkime_name = name
        self.calls: list[str] = []

    async def sessions(self, *a: Any, **kw: Any) -> Any:
        self.calls.append("sessions")
        return await super().sessions(*a, **kw)

    async def unique(self, *a: Any, **kw: Any) -> Any:
        self.calls.append("unique")
        return await super().unique(*a, **kw)

    async def export_pcap(self, *a: Any, **kw: Any) -> Any:
        self.calls.append("export_pcap")
        return await super().export_pcap(*a, **kw)

    async def session_detail(self, *a: Any, **kw: Any) -> Any:
        self.calls.append("session_detail")
        return await super().session_detail(*a, **kw)


def default_nets() -> dict[tuple[str, str | None], RecordingNet]:
    return {
        ("default", None): RecordingNet("arkime-central", ["1:loc", "1:lsa"]),
        ("default", "sonda01"): RecordingNet("arkime-s1", ["1:rem3", "1:lsa", "1:two", "1:full"]),
        ("default", "sonda03"): RecordingNet("arkime-s3", ["1:two"]),
    }


# ------------------------------------------------------------------ environment


class Env:
    def __init__(
        self,
        deps: Deps,
        backend: SearchBackend,
        operation: Operation,
        nets: dict[tuple[str, str | None], RecordingNet],
        sessions: SessionFactory,
    ) -> None:
        self.deps, self.backend, self.operation = deps, backend, operation
        self.nets, self.sessions = nets, sessions

    @property
    def net(self) -> NetworkService:
        assert self.deps.net is not None
        return self.deps.net

    @property
    def central(self) -> RecordingNet:
        return self.nets[("default", None)]

    @property
    def s1(self) -> RecordingNet:
        return self.nets[("default", "sonda01")]

    @property
    def s3(self) -> RecordingNet:
        return self.nets[("default", "sonda03")]

    def qctx(self) -> QueryContext:
        return QueryContext(operation=self.operation, actor=ANALYST)

    async def worker(self, profile: str = "network") -> tuple[WorkerContext, dict[str, Tool]]:
        deps = self.deps
        mission = await deps.hunt.create_mission(
            self.operation, title="t", input_text="x", actor=SYSTEM
        )
        hyp_id, _ = await deps.hunt.add_hypothesis(
            mission.id, statement="s", technique_ids=[], data_sources=[ZEEK], actor=SYSTEM
        )
        intent_id = await deps.hunt.add_intent(
            mission.id,
            hypothesis_ref=short(hyp_id),
            description="d",
            profile="network",
            actor=SYSTEM,
        )
        ctx = WorkerContext(deps, self.operation, mission.id, intent_id)
        return ctx, {t.name: t for t in build_worker_tools(ctx, profile)}

    async def ledger(self, language: str | None = None) -> list[QueryLedgerRow]:
        async with self.sessions() as session:
            rows = (
                (
                    await session.execute(
                        select(QueryLedgerRow)
                        .where(QueryLedgerRow.operation_id == self.operation.id)
                        .order_by(QueryLedgerRow.created_at)
                    )
                )
                .scalars()
                .all()
            )
        return [r for r in rows if language is None or r.language == language]

    async def arkime_rows(self) -> list[tuple[str | None, str, str]]:
        """(target, kind of call, status) of every network ledger row, in order."""
        return [
            (r.target, r.query_text.split(":")[0], r.status) for r in await self.ledger("arkime")
        ]


@pytest.fixture
def make_env(sessions: SessionFactory, tmp_path: Path) -> Callable[..., Awaitable[Env]]:
    async def make(
        *,
        blocked: bool = False,
        patterns: tuple[str, ...] = PATTERNS,
        nets: dict[tuple[str, str | None], RecordingNet] | None = None,
        remotes: list[str] | None = None,
        backend_indices: dict[str, list[Doc]] | None = None,
    ) -> Env:
        op = Operation(
            id=uuid.uuid4(),
            name=f"op-sensors-{uuid.uuid4().hex[:6]}",
            classification="JAWNE",
            scope=make_scope(
                index_patterns=list(patterns), limits=Limits(max_queries_per_intent=60)
            ),
        )
        async with sessions() as session, session.begin():
            session.add(
                OperationRow(
                    id=op.id,
                    name=op.name,
                    phase=op.phase.value,
                    classification=op.classification,
                    scope=op.scope.model_dump(mode="json"),
                )
            )
        backend = SearchBackend(
            backend_indices or indices(), remotes=[sonda(a) for a in remotes or SENSORS]
        )
        if blocked:
            backend.esql_blocked_remotes = set(SENSORS)
        async with sessions() as session, session.begin():
            await load_bundle(session, BUNDLE, classification="JAWNE", actor=SYSTEM)
        await run_discovery(sessions, backend, op, actor=SYSTEM)
        backend.reset()
        used = default_nets() if nets is None else nets
        store = FilesystemEvidenceStore(tmp_path / f"ev-{uuid.uuid4().hex[:6]}")
        deps = Deps(
            settings=Settings(language="en", api={"auth": "none"}),
            sessions=sessions,
            llm=ScriptedLLM([]),
            hunt=HuntService(sessions),
            query=QueryService(sessions, backend, store),
            net=NetworkService(sessions, used, store) if used else None,  # type: ignore[arg-type]
        )
        return Env(deps, backend, op, used, sessions)

    return make


# ------------------------------------------------------------------ 1. configuration


YAML = """
sources:
  central:
    siem: {backend: memory}
    network:
      sensors:
        sonda01: {url: "http://arkime-s1:8005", username: ogar}
"""


def test_sensors_parse_from_yaml_and_env_sets_the_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(YAML)
    monkeypatch.setenv("OGAR_SOURCES__CENTRAL__NETWORK__SENSORS__SONDA01__PASSWORD", "pw1")
    cfg = load_settings(path).source("central").network
    sensor = cfg.sensors["sonda01"]
    assert sensor.url == "http://arkime-s1:8005" and sensor.username == "ogar"
    assert sensor.password is not None and sensor.password.get_secret_value() == "pw1"
    assert cfg.backend is None  # sensors need no source-level Arkime


def test_legacy_top_level_source_takes_sensors_and_env_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(
        "network:\n  backend: arkime\n  sensors:\n    sonda01: {url: 'http://s1:8005'}\n"
    )
    monkeypatch.setenv("OGAR_NETWORK__SENSORS__SONDA01__PASSWORD", "pw2")
    source = load_settings(path).source("default").network
    assert source.backend == "arkime"
    assert source.sensors["sonda01"].password.get_secret_value() == "pw2"  # type: ignore[union-attr]


def test_env_for_a_sensor_the_file_does_not_define_is_refused_unless_it_names_a_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(YAML)
    monkeypatch.setenv("OGAR_SOURCES__CENTRAL__NETWORK__SENSORS__SONDA09__PASSWORD", "x")
    with pytest.raises(ValueError, match="unknown sensor"):
        load_settings(path)
    monkeypatch.setenv("OGAR_SOURCES__CENTRAL__NETWORK__SENSORS__SONDA09__URL", "http://s9:8005")
    assert "sonda09" in load_settings(path).source("central").network.sensors


@pytest.mark.parametrize("alias", ["bad alias", "a:b", "", "x" * 65, "-lead", "a/b"])
def test_sensor_alias_is_validated(alias: str) -> None:
    with pytest.raises(ValidationError):
        Settings(sources={"a": {"network": {"sensors": {alias: {}}}}})  # type: ignore[arg-type]
    assert CLUSTER_ALIAS.match("sonda-01_x")


async def test_registry_builds_one_backend_per_sensor_and_none_for_a_missing_local() -> None:
    settings = Settings.model_validate(
        {
            "sources": {
                "central": {
                    "siem": {"backend": "memory"},
                    "network": {"sensors": {"sonda01": {"url": "http://s1:8005"}}},
                }
            }
        }
    )
    built = create_network_backends(settings.source("central"))
    assert list(built) == ["sonda01"] and isinstance(built["sonda01"], ArkimeBackend)
    for backend in built.values():
        await backend.aclose()


# ------------------------------------------------------------------ 2. resolution rules


async def test_cluster_none_uses_the_source_backend_and_cluster_uses_its_sensor(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env()
    local = await env.net.sessions(env.qctx(), 'communityId == "1:loc"')
    assert local.ok and len(local.sessions) == 1
    sensor = await env.net.sessions(env.qctx(), 'communityId == "1:rem3"', cluster="sonda01")
    assert sensor.ok and sensor.sessions[0].node == "arkime-s1"
    assert env.central.calls == ["sessions"] and env.s1.calls == ["sessions"]
    assert env.s3.calls == []


async def test_out_of_scope_cluster_is_a_scope_rejection_and_nothing_is_sent(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    # sonda03 has an Arkime but the scope names only sonda01
    env = await make_env(patterns=("logs-*", "sonda01:logs-*"))
    out = await env.net.sessions(env.qctx(), "", cluster="sonda03")
    assert out.status is QueryStatus.REJECTED_SCOPE
    assert "sonda03" in (out.reason or "") and "not in the operation scope" in (out.reason or "")
    assert env.s3.calls == [] and env.central.calls == [] and env.s1.calls == []
    assert await env.arkime_rows() == [("arkime@sonda03", "sessions", "rejected_scope")]


async def test_cluster_without_an_instance_is_rejected_by_name_and_never_falls_back(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env()
    for call in (
        env.net.sessions(env.qctx(), "", cluster="sonda02"),
        env.net.unique(env.qctx(), "ip.dst", "", cluster="sonda02"),
        env.net.session_detail(env.qctx(), "n", "i", cluster="sonda02"),
        env.net.payload_preview(env.qctx(), "n", "i", cluster="sonda02"),
        env.net.export_pcap(env.qctx(), "n", ["i"], cluster="sonda02"),
        env.net.hunt_status(env.qctx(), cluster="sonda02"),
    ):
        out = await call
        assert out.status is QueryStatus.REJECTED_SCOPE
        assert "sonda02" in (out.reason or "") and "no other Arkime" in (out.reason or "")
    assert all(not n.calls for n in env.nets.values())  # the OTHER instances saw nothing
    rows = await env.arkime_rows()
    assert len(rows) == 6 and {t for t, _, _ in rows} == {"arkime@sonda02"}


async def test_source_without_its_own_arkime_does_not_borrow_a_sensors(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    sensors_only = {k: v for k, v in default_nets().items() if k[1] is not None}
    env = await make_env(nets=sensors_only)
    out = await env.net.sessions(env.qctx(), "")  # cluster=None: the source's own data
    assert out.status is QueryStatus.REJECTED_SCOPE and "source 'default'" in (out.reason or "")
    assert all(not n.calls for n in env.nets.values())
    assert env.net.source_names() == [] and env.net.sensor_clusters("default") == [
        "sonda01",
        "sonda03",
    ]


async def test_ledger_records_which_instance_was_asked(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env()
    q = env.qctx()
    await env.net.sessions(q, 'communityId == "1:loc"')
    await env.net.sessions(q, 'communityId == "1:rem3"', cluster="sonda01")
    await env.net.export_pcap(q, "arkime-s1", ["arkime-s1-0"], cluster="sonda01")
    rows = await env.ledger("arkime")
    assert [(r.target, r.source, r.backend, r.status) for r in rows] == [
        ("arkime", "default", "memory-net", "ok"),
        ("arkime@sonda01", "default", "memory-net", "ok"),
        ("arkime@sonda01", "default", "memory-net", "ok"),
    ]
    assert instance_label(None) == "arkime" and instance_label("s") == "arkime@s"


async def test_clusters_with_network_lists_sensors_that_are_in_scope(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env()
    assert env.net.clusters_with_network(env.operation, "default") == ["sonda01", "sonda03"]
    assert env.net.clusters_with_network(env.operation) == ["sonda01", "sonda03"]
    narrow = await make_env(patterns=("logs-*", "sonda03:logs-*"))
    assert narrow.net.clusters_with_network(narrow.operation) == ["sonda03"]
    local_only = await make_env(patterns=("logs-*",))
    assert local_only.net.clusters_with_network(local_only.operation) == []
    assert local_only.net.sources_with_network(local_only.operation) == ["default"]


# ------------------------------------------------------------------ 3. cluster_of and _index


def test_cluster_of_takes_the_text_before_the_first_colon() -> None:
    assert cluster_of("sonda01:logs-zeek-default") == "sonda01"
    assert cluster_of("logs-zeek-default") is None
    assert cluster_of("a:b:c") == "a" and cluster_of(None) is None and cluster_of(":x") is None


def test_esql_inspect_reads_metadata_index_as_neither_target_nor_field() -> None:
    info = esql_inspect.inspect(
        'FROM logs-*, sonda01:logs-* METADATA _index | WHERE host.name == "a" '
        "| KEEP @timestamp, host.name, _index | SORT @timestamp ASC | LIMIT 5"
    )
    assert info.targets == ["logs-*", "sonda01:logs-*"]
    assert info.referenced_fields == {"host.name", "@timestamp"}


async def test_memory_backend_esql_returns_the_stored_index_key() -> None:
    backend = MemorySiemBackend(
        {
            "logs-a": [{"@timestamp": ts(1), "host.name": "x"}],
            "sonda01:logs-a": [{"@timestamp": ts(2), "host.name": "y"}],
        }
    )
    window = TimeRange(start=T0, end=T0 + timedelta(hours=1))

    async def run(text: str) -> Any:
        return await backend.execute(
            QueryRequest(language=QueryLanguage.ESQL, text=text, time_range=window)
        )

    out = await run(
        "FROM logs-a, sonda01:logs-a METADATA _index | KEEP @timestamp, host.name, _index "
        "| SORT @timestamp ASC | LIMIT 10"
    )
    assert [c.name for c in out.columns] == ["@timestamp", "host.name", "_index"]
    assert [r[2] for r in out.rows] == ["logs-a", "sonda01:logs-a"]
    assert {cluster_of(r[2]) for r in out.rows} == {None, "sonda01"}
    plain = await run("FROM logs-a, sonda01:logs-a | KEEP host.name | LIMIT 10")  # control
    assert [c.name for c in plain.columns] == ["host.name"]


def test_builder_with_index_in_both_languages() -> None:
    q = EventQuery(dataset="x.y", show=["host.name"], with_index=True)
    esql = render_esql(q, source="logs-*, s:logs-*", fields=FIELDS)
    assert esql.startswith("FROM logs-*, s:logs-* METADATA _index | WHERE")
    assert "| KEEP @timestamp, host.name, _index |" in esql
    envelope = json.loads(render_dsl(q, fields=FIELDS))
    assert envelope["search"]["fields"][-1] == "_index"
    plain = EventQuery(dataset="x.y", show=["host.name"])
    assert "_index" not in render_esql(plain, source="logs-*", fields=FIELDS)
    assert "_index" not in render_dsl(plain, fields=FIELDS)
    grouped = EventQuery(dataset="x.y", group_by=["host.name"], with_index=True)
    assert "_index" not in render_esql(grouped, source="logs-*", fields=FIELDS)  # rows only


def test_max_show_caps_model_lists_but_not_internal_ones() -> None:
    names = [f"f{i}" for i in range(14)]
    fields = {n: FieldInfo(name=n, types=("keyword",)) for n in names}
    fields["@timestamp"] = FieldInfo(name="@timestamp", types=("date",))
    q = EventQuery(dataset="x.y", show=names)
    with pytest.raises(BuildError, match="At most 12 show fields"):
        render_dsl(q, fields=fields)
    with pytest.raises(BuildError, match="At most 12 show fields"):
        render_esql(q, source="logs-*", fields=fields)
    assert json.loads(render_dsl(q, fields=fields, max_show=len(names)))
    assert render_esql(q, source="logs-*", fields=fields, max_show=len(names))


def dsl_text(**search: Any) -> str:
    body: Doc = {"query": {"match_all": {}}, "size": 5, "_source": False} | search
    return json.dumps({"search": body})


def test_dsl_guard_allows_index_only_in_fields_and_does_not_report_it() -> None:
    info = dsl_inspect.inspect(
        dsl_text(fields=["host.name", "_index"], sort=[{"host.name": "asc"}])
    )
    assert info.referenced_fields == {"host.name"}
    refused = [
        dsl_text(query={"term": {"_index": {"value": "x"}}}),
        dsl_text(query={"exists": {"field": "_index"}}),
        dsl_text(query={"terms": {"_index": ["a"]}}),
        dsl_text(sort=[{"_index": "asc"}]),
        dsl_text(
            size=0,
            aggs={
                "groups": {
                    "composite": {"size": 10, "sources": [{"i": {"terms": {"field": "_index"}}}]}
                }
            },
        ),
    ]
    for text in refused:
        extra = (
            {"buckets": {"by": ["i"], "order": "desc", "limit": 3}} if "composite" in text else {}
        )
        envelope = json.loads(text) | extra
        with pytest.raises(PolicyViolation, match="_index"):
            dsl_inspect.inspect(json.dumps(envelope))
    with pytest.raises(dsl_inspect.DslSyntaxError):  # a wildcard could name metadata fields
        dsl_inspect.inspect(dsl_text(fields=["_ind*"]))


async def test_elastic_backend_fills_index_from_the_hit_not_from_fields() -> None:
    es = Es(
        {
            "hits": {
                "total": {"value": 2},
                "hits": [
                    {
                        "_index": "sonda01:logs-zeek-default",
                        "fields": {"@timestamp": ["t1"], "host.name": ["a"]},
                    },
                    {"_index": "logs-zeek-default", "fields": {"@timestamp": ["t2"]}},
                ],
            }
        }
    )
    q = EventQuery(dataset="x.y", show=["host.name"], with_index=True)
    result = await elastic_backend(es).execute(dsl_request(q.model_copy(), max_rows=10))
    names = [c.name for c in result.columns]
    idx = names.index("_index")
    assert [r[idx] for r in result.rows] == ["sonda01:logs-zeek-default", "logs-zeek-default"]
    assert [cluster_of(r[idx]) for r in result.rows] == ["sonda01", None]
    assert "_index" not in json.dumps(es.bodies[0].get("fields", []))  # not asked as a field


# ------------------------------------------------------------------ 4. the pivot


def arkime_lines(out: str) -> list[str]:
    return [line for line in out.splitlines() if "Arkime" in line]


@pytest.mark.parametrize("blocked", [False, True], ids=["esql", "search"])
async def test_pivot_flow_seen_on_the_central_cluster_only_asks_its_own_arkime(
    make_env: Callable[..., Awaitable[Env]], blocked: bool
) -> None:
    env = await make_env(blocked=blocked)
    ctx, tools = await env.worker()
    out = await tools["pivot_community_id"].handler(PivotArgs(community_id="1:loc"))
    assert "flow seen on: (local)\n" in out + "\n"
    assert "[(local)] Arkime sessions: 1" in out
    assert env.central.calls == ["sessions", "export_pcap"] and env.s1.calls == env.s3.calls == []
    assert await env.arkime_rows() == [
        ("arkime", "sessions", "ok"),
        ("arkime", "pcap", "ok"),
    ]
    assert [r.language for r in await env.ledger() if r.language in ("esql", "dsl")] == [
        "dsl" if blocked else "esql"
    ]
    refs = ctx.net_refs[out.split("ledger_id: ")[1][:8]]
    assert len(refs) == 1 and "cluster" not in refs[0]


@pytest.mark.parametrize("blocked", [False, True], ids=["esql", "search"])
async def test_pivot_flow_seen_on_one_sensor_with_arkime_asks_that_arkime(
    make_env: Callable[..., Awaitable[Env]], blocked: bool
) -> None:
    env = await make_env(blocked=blocked)
    ctx, tools = await env.worker()
    out = await tools["pivot_community_id"].handler(PivotArgs(community_id="1:rem3"))
    assert "flow seen on: sonda01" in out
    assert "[sonda01] Arkime sessions: 1" in out and "PCAP stored sha256" in out
    assert env.s1.calls == ["sessions", "export_pcap"]
    assert env.central.calls == [] and env.s3.calls == []  # the other Arkimes were not asked
    assert await env.arkime_rows() == [
        ("arkime@sonda01", "sessions", "ok"),
        ("arkime@sonda01", "pcap", "ok"),
    ]
    (ref,) = ctx.net_refs[out.split("ledger_id: ")[1][:8]]
    assert ref["cluster"] == "sonda01" and ref["arkime_node"] == "arkime-s1"


@pytest.mark.parametrize("blocked", [False, True], ids=["esql", "search"])
async def test_pivot_flow_seen_on_a_sensor_without_arkime_says_so_and_asks_nobody(
    make_env: Callable[..., Awaitable[Env]], blocked: bool
) -> None:
    env = await make_env(blocked=blocked)
    ctx, tools = await env.worker()
    out = await tools["pivot_community_id"].handler(PivotArgs(community_id="1:s2only"))
    assert "flow seen on: sonda02" in out
    assert (
        "no Arkime is configured for cluster sonda02: no PCAP-level evidence for the flow "
        "seen there"
    ) in out
    assert all(not n.calls for n in env.nets.values())
    assert await env.arkime_rows() == []
    assert ctx.net_refs[out.split("ledger_id: ")[1][:8]] == []


@pytest.mark.parametrize("blocked", [False, True], ids=["esql", "search"])
async def test_pivot_flow_seen_on_two_sensors_makes_two_lookups_with_two_ledger_rows(
    make_env: Callable[..., Awaitable[Env]], blocked: bool
) -> None:
    env = await make_env(blocked=blocked)
    _, tools = await env.worker()
    out = await tools["pivot_community_id"].handler(PivotArgs(community_id="1:two"))
    assert "flow seen on: sonda01, sonda03" in out
    assert "[sonda01] Arkime sessions: 1" in out and "[sonda03] Arkime sessions: 1" in out
    assert env.s1.calls == ["sessions", "export_pcap"]
    assert env.s3.calls == ["sessions", "export_pcap"]
    assert env.central.calls == []
    assert await env.arkime_rows() == [
        ("arkime@sonda01", "sessions", "ok"),
        ("arkime@sonda01", "pcap", "ok"),
        ("arkime@sonda03", "sessions", "ok"),
        ("arkime@sonda03", "pcap", "ok"),
    ]
    assert out.index("[sonda01]") < out.index("[sonda03]")


async def test_pivot_flow_seen_locally_and_on_a_sensor_asks_both_local_first(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env()
    _, tools = await env.worker()
    out = await tools["pivot_community_id"].handler(PivotArgs(community_id="1:lsa"))
    assert "flow seen on: (local), sonda01" in out
    assert [t for t, _, _ in await env.arkime_rows()] == [
        "arkime",
        "arkime",
        "arkime@sonda01",
        "arkime@sonda01",
    ]


async def test_pivot_looks_up_at_most_three_clusters(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    aliases = [f"s{i}" for i in range(5)]
    idx = indices()
    for a in aliases:
        idx[f"{a}:logs-zeek.connection-default"] = [flow("1:wide", "10.1.1.1", "10.2.2.2", 24)]
    nets = {("default", None): RecordingNet("c", [])} | {
        ("default", a): RecordingNet(a, ["1:wide"]) for a in aliases
    }
    env = await make_env(
        patterns=("logs-*", *(f"{a}:logs-*" for a in aliases)),
        remotes=aliases,
        nets=nets,
        backend_indices=idx,
    )
    _, tools = await env.worker()
    out = await tools["pivot_community_id"].handler(PivotArgs(community_id="1:wide"))
    asked = [n for k, n in nets.items() if n.calls]
    assert [n.arkime_name for n in asked] == ["s0", "s1", "s2"]
    assert "flow also seen on 2 more cluster(s), not looked up: s3, s4" in out


async def test_pivot_without_siem_events_and_remotes_in_scope_queries_no_arkime(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env()
    _, tools = await env.worker()
    out = await tools["pivot_community_id"].handler(PivotArgs(community_id="1:nothing"))
    assert "correlated log events: 0" in out
    assert "sensor that saw it is unknown" in out and "no Arkime was queried" in out
    assert "arkime_sessions with cluster=<alias>" in out and "sonda01, sonda03" in out
    assert all(not n.calls for n in env.nets.values()) and await env.arkime_rows() == []


async def test_pivot_without_remote_clusters_in_scope_behaves_as_before_sensors_existed(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(patterns=("logs-*",))
    _, tools = await env.worker()
    out = await tools["pivot_community_id"].handler(PivotArgs(community_id="1:loc"))
    assert "flow seen on" not in out and "[(local)]" not in out
    assert "\nArkime sessions: 1 (arkime ledger_id " in out
    assert env.central.calls == ["sessions", "export_pcap"] and env.s1.calls == []
    # even with no events: the source's own Arkime is asked, exactly like today
    await tools["pivot_community_id"].handler(PivotArgs(community_id="1:nothing"))
    assert env.central.calls.count("sessions") == 2 and env.s1.calls == env.s3.calls == []
    siem = [r for r in await env.ledger() if r.language in ("esql", "dsl")]
    assert all("METADATA" not in r.query_text and "_index" not in r.query_text for r in siem)


@pytest.mark.parametrize("blocked", [False, True], ids=["esql", "search"])
async def test_pivot_with_every_pivot_field_in_the_index_runs_on_both_paths(
    make_env: Callable[..., Awaitable[Env]], blocked: bool
) -> None:
    assert len(PIVOT_FIELDS) > 12 and set(PIVOT_FIELDS) <= set(FULL)
    env = await make_env(blocked=blocked)
    _, tools = await env.worker()
    out = await tools["pivot_community_id"].handler(PivotArgs(community_id="1:full"))
    assert "correlated log events: 1" in out
    assert "process=updater.exe pid=4242" in out and "user.name=p.zielinski" in out
    assert "[sonda01] Arkime sessions: 1" in out
    sent = env.backend.dsl_executed if blocked else env.backend.executed
    assert len(sent) == 1
    if blocked:
        fields = json.loads(sent[0].text)["search"]["fields"]
        assert len(fields) > 12 and fields[-1] == "_index"


async def test_internal_tools_with_long_show_lists_pass_on_the_search_path(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(blocked=True)
    ctx, _ = await env.worker()
    fields = {n: FieldInfo(name=n, types=("keyword",)) for n in PIVOT_FIELDS}
    text = render_dsl(
        EventQuery(show=[f for f in PIVOT_FIELDS if f != "@timestamp"]),
        fields=fields,
        max_show=len(PIVOT_FIELDS),
    )
    assert dsl_inspect.inspect(text).shape == "rows"
    assert ctx.has_remote("default")


# ------------------------------------------------------------------ 5. the Arkime tools


def props(tool: Tool) -> set[str]:
    return set(tool.schema()["function"]["parameters"]["properties"])


ARKIME_TOOLS = {
    "arkime_sessions": ArkimeSessionsArgs,
    "arkime_unique": ArkimeUniqueArgs,
    "arkime_session_detail": ArkimeSessionArgs,
    "arkime_payload_preview": ArkimePayloadArgs,
}


async def test_tool_schemas_are_unchanged_when_no_sensor_arkime_is_configured(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(nets={("default", None): RecordingNet("c", ["1:loc"])})
    _, tools = await env.worker("pcap")
    for name, model in ARKIME_TOOLS.items():
        expected = Tool(name, tools[name].description, model, tools[name].handler).schema()
        assert tools[name].schema() == expected and "cluster" not in props(tools[name])
    assert "cluster" not in props(tools["pivot_community_id"])
    assert await env.deps.pcap_line(env.operation) is None


async def test_tools_get_an_optional_cluster_only_when_sensor_arkimes_exist(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env()
    _, tools = await env.worker("pcap")
    for name, model in ARKIME_TOOLS.items():
        assert props(tools[name]) == set(model.model_fields) | {"cluster"}
        schema = tools[name].schema()["function"]["parameters"]
        assert "cluster" not in schema.get("required", [])
    assert "cluster" not in props(tools["pivot_community_id"])
    # none of the sensors is in scope: the schema goes back to the single-Arkime one
    local = await make_env(patterns=("logs-*",))
    _, local_tools = await local.worker("pcap")
    assert "cluster" not in props(local_tools["arkime_sessions"])


async def test_arkime_tools_pass_cluster_through_and_label_the_output(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env()
    ctx, tools = await env.worker("pcap")
    out = await tools["arkime_sessions"].handler(
        _args(tools["arkime_sessions"], expression='communityId == "1:rem3"', cluster="sonda01")
    )
    assert "| cluster: sonda01 | sessions: 1" in out and env.s1.calls == ["sessions"]
    (ref,) = ctx.net_refs[out.split("ledger_id: ")[1][:8]]
    assert ref["cluster"] == "sonda01"
    out = await tools["arkime_unique"].handler(_args(tools["arkime_unique"], field="communityId"))
    assert "cluster:" not in out and env.central.calls == ["unique"]  # omitted: the source's own
    await tools["arkime_session_detail"].handler(
        _args(
            tools["arkime_session_detail"],
            node="arkime-s3",
            session_id="arkime-s3-0",
            cluster="sonda03",
        )
    )
    await tools["arkime_payload_preview"].handler(
        _args(
            tools["arkime_payload_preview"],
            node="arkime-s3",
            session_id="arkime-s3-0",
            cluster="sonda03",
        )
    )
    assert env.s3.calls == ["session_detail"]  # payload_preview is not recorded by the double
    assert [t for t, _, _ in await env.arkime_rows()] == [
        "arkime@sonda01",
        "arkime",
        "arkime@sonda03",
        "arkime@sonda03",
    ]


def _args(tool: Tool, **values: Any) -> Any:
    return tool.args.model_validate(values)


async def test_arkime_tool_without_cluster_and_without_a_source_arkime_lists_the_clusters(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    sensors_only = {k: v for k, v in default_nets().items() if k[1] is not None}
    env = await make_env(nets=sensors_only)
    _, tools = await env.worker("pcap")
    with pytest.raises(ToolError, match="give cluster= one of: sonda01, sonda03"):
        await tools["arkime_sessions"].handler(_args(tools["arkime_sessions"], expression=""))
    assert all(not n.calls for n in env.nets.values())
    out = await tools["arkime_sessions"].handler(
        _args(tools["arkime_sessions"], expression="", cluster="sonda03")
    )
    assert "cluster: sonda03" in out and env.s3.calls == ["sessions"]
    with pytest.raises(ToolError, match="sonda02"):  # in scope, no instance
        await tools["arkime_sessions"].handler(
            _args(tools["arkime_sessions"], expression="", cluster="sonda02")
        )
    with pytest.raises(ToolError, match=r"sonda09.*not in the operation scope"):
        await tools["arkime_sessions"].handler(
            _args(tools["arkime_sessions"], expression="", cluster="sonda09")
        )
    assert env.s1.calls == []


# ------------------------------------------------------------------ 6. prompt line and API


async def test_environment_overview_says_which_clusters_have_pcap(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env()
    line = await env.deps.pcap_line(env.operation)
    assert line == "PCAP (Arkime): (local), sonda01, sonda03; none for: sonda02"
    rendered = (await env.deps.env_overview(env.operation)).render()
    assert rendered.count("PCAP (Arkime)") == 1 and line in rendered.splitlines()


async def test_environment_overview_caps_the_pcap_line(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    aliases = [f"p{i:02d}" for i in range(15)]
    nets = {("default", None): RecordingNet("c", [])} | {
        ("default", a): RecordingNet(a, []) for a in aliases
    }
    env = await make_env(
        patterns=("logs-*", "p*:logs-*"),
        remotes=[*aliases, "zz"],
        nets=nets,
        backend_indices={"logs-zeek.connection-default": [flow("1:x", "1.1.1.1", "2.2.2.2", 1)]},
    )
    line = await env.deps.pcap_line(env.operation)
    assert line is not None
    head = line.split("; none for")[0]
    assert head == "PCAP (Arkime): (local), " + ", ".join(aliases[:11]) + " +4 more"
    assert "\n" not in line


async def test_api_environments_lists_sensor_aliases_and_never_urls(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    from ogar.api.app import app

    env = await make_env()
    app.state.deps = env.deps
    app.state.tasks = set()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        response = await http.get("/api/environments")
    assert response.status_code == 200
    (environment,) = response.json()
    (source,) = environment["sources"]
    assert source["network"] is True and source["network_clusters"] == ["sonda01", "sonda03"]
    assert "http" not in response.text.replace("http://ogar.test", "")


async def test_pivot_ignores_endpoint_events_when_choosing_the_arkime(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    """An endpoint event on the central cluster shares the community id with a flow that only
    sensor sonda01 captured: the central Arkime never saw those packets and must not be asked."""
    idx = indices()
    endpoint = flow("1:rem3", "10.0.0.9", "203.0.113.7", 30) | {
        "event.dataset": "endpoint.events.network",
        "event.module": "endpoint",
    }
    idx[CONN] += [endpoint]
    env = await make_env(backend_indices=idx)
    _, tools = await env.worker()
    out = await tools["pivot_community_id"].handler(PivotArgs(community_id="1:rem3"))
    assert "flow seen on: sonda01\n" in out + "\n"
    assert "endpoint.events.network: 1 event(s)" in out  # still correlated, just not a sensor
    assert env.central.calls == [] and env.s1.calls == ["sessions", "export_pcap"]
