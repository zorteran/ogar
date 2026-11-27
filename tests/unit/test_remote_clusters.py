"""ADR-013 step (a): remote clusters on one source - transport, backend, guard, hunt, discovery."""

from __future__ import annotations

import json
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from ogar.agents.deps import Deps
from ogar.agents.loop import ToolError
from ogar.agents.worker_tools import EventsArgs, WorkerContext, build_worker_tools
from ogar.analytics.render import render_outcome
from ogar.attack.stix_loader import load_bundle
from ogar.backends.base import (
    BackendError,
    ClusterResult,
    QueryLanguage,
    QueryRequest,
    RemoteClusterInfo,
    WriteBlockedError,
)
from ogar.backends.elastic import ElasticBackend
from ogar.backends.elastic.backend import parse_clusters
from ogar.backends.elastic.client import ES_ALLOWLIST, check_allowed
from ogar.backends.memory import MemorySiemBackend
from ogar.config import ElasticConfig, Settings
from ogar.db.models import OperationRow, QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.discovery.job import run_discovery
from ogar.domain.models import SYSTEM, Operation, QueryContext, TimeRange
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.graphs import store
from ogar.graphs.kinds import DataSource, Graph, RemoteCluster, Sensor
from ogar.hunt.service import EnvOverview, HuntError, HuntService, short
from ogar.llm.client import ScriptedLLM
from ogar.services.query import QueryService, QueryStatus
from tests.conftest import ANALYST, T0, make_scope, sample_indices, ts
from tests.helpers import BUNDLE
from tests.unit.test_elastic_backend import Recorder, _backend

WINDOW = TimeRange(start=T0, end=T0 + timedelta(hours=1))
ZEEK = "zeek.connection"
FROM_ALL = "FROM logs-*, sonda01:logs-*"


# ------------------------------------------------------------------ transport allowlist


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/_remote/info"),
        ("GET", "/_resolve/cluster"),
        ("GET", "/_resolve/cluster/sonda01:filebeat-*"),
        ("GET", "/_resolve/cluster/*:*"),
        ("GET", "/_resolve/cluster/filebeat-*,sonda01:filebeat-*,so*:logs-*"),
        ("POST", "/sonda01:filebeat-*/_search"),
        ("POST", "/filebeat-*,sonda01:filebeat-*,*:logs-*/_search"),
        ("POST", "/so*:filebeat-*/_eql/search"),
        ("GET", "/sonda01:filebeat-*,filebeat-*/_field_caps"),
        ("GET", "/_resolve/index/sonda01:filebeat-*,filebeat-*"),
        ("POST", "/_query"),
    ],
)
def test_remote_cluster_reads_are_allowed(method: str, path: str) -> None:
    check_allowed(method, path, ES_ALLOWLIST)


@pytest.mark.parametrize(
    ("method", "path"),
    [
        # nothing that writes, whatever the cluster expression looks like
        ("PUT", "/_remote/info"),
        ("POST", "/_remote/info"),
        ("DELETE", "/_resolve/cluster"),
        ("PUT", "/_cluster/settings"),
        ("GET", "/_cluster/settings"),
        ("POST", "/_security/api_key"),
        # a path trying to smuggle another API through the expression
        ("GET", "/_resolve/cluster/_all/../_cluster/settings"),
        ("GET", "/_resolve/cluster/../_cluster/settings"),
        ("GET", "/_resolve/cluster/a/b"),
        ("GET", "/_resolve/cluster/_cluster"),
        ("POST", "/sonda01:x/_delete_by_query"),
        ("POST", "/sonda01:x/_update_by_query"),
        ("POST", "/sonda01:x/_bulk"),
        ("PUT", "/sonda01:x/_doc/1"),
        ("POST", "/sonda01:x/_doc"),
        ("DELETE", "/sonda01:x"),
        ("POST", "/sonda01:x/../_bulk"),
        ("POST", "/sonda01:x/_search/../_bulk"),
        ("POST", "/sonda01:x/_search?x=1"),  # query strings travel as params, never in the path
        ("POST", "/x:_bulk/_search/extra"),
        ("GET", "/_resolve/cluster/%2e%2e"),
        ("GET", "/sonda01:%2e%2e/_field_caps"),
        ("GET", "/sonda01:a b/_field_caps"),
        ("GET", "/_resolve/cluster/a;b"),
    ],
)
def test_remote_cluster_expressions_cannot_smuggle_writes(method: str, path: str) -> None:
    with pytest.raises(WriteBlockedError):
        check_allowed(method, path, ES_ALLOWLIST)


# ------------------------------------------------------------------ elastic backend


RESOLVE = {
    "sonda01": {"connected": True, "skip_unavailable": True, "version": {"number": "9.3.0"}},
    "sonda02": {"connected": False, "skip_unavailable": False, "error": "timed out"},
}
REMOTE_INFO = {
    "sonda01": {"connected": True, "mode": "proxy", "skip_unavailable": True},
    "sonda02": {"connected": False, "mode": "sniff", "skip_unavailable": False},
}


async def test_elastic_remote_clusters_merge_resolve_and_remote_info() -> None:
    es = Recorder({"/_resolve/cluster": RESOLVE, "/_remote/info": REMOTE_INFO})
    backend = _backend(es)
    remotes = await backend.remote_clusters()
    assert remotes == [
        RemoteClusterInfo(alias="sonda01", connected=True, skip_unavailable=True, mode="proxy"),
        RemoteClusterInfo(alias="sonda02", connected=False, skip_unavailable=False, mode="sniff"),
    ]
    assert {r.method for r in es.requests} == {"GET"}
    assert dict(es.requests[0].url.params) == {"timeout": "5s"}


async def test_elastic_remote_clusters_work_without_monitor_privilege() -> None:
    es = Recorder(
        {"/_resolve/cluster": RESOLVE, "/_remote/info": (403, {"error": {"reason": "no monitor"}})}
    )
    remotes = await _backend(es).remote_clusters()
    assert [(r.alias, r.connected, r.mode) for r in remotes] == [
        ("sonda01", True, None),
        ("sonda02", False, None),
    ]


async def test_elastic_remote_clusters_empty_on_a_single_cluster() -> None:
    assert (
        await _backend(Recorder({"/_resolve/cluster": {}, "/_remote/info": {}})).remote_clusters()
        == []
    )


async def test_elastic_remote_clusters_error_when_both_apis_fail() -> None:
    es = Recorder({"/_resolve/cluster": (403, {}), "/_remote/info": (403, {})})
    with pytest.raises(BackendError):
        await _backend(es).remote_clusters()


def _esql(text: str) -> QueryRequest:
    return QueryRequest(language=QueryLanguage.ESQL, text=text, time_range=WINDOW)


CCS_RESPONSE = {
    "took": 5,
    "columns": [{"name": "n", "type": "long"}],
    "values": [[7]],
    "_clusters": {
        "total": 3,
        "details": {
            "(local)": {"status": "successful", "indices": "logs-*"},
            "sonda01": {"status": "partial", "failures": [{"reason": {"reason": "shard lost"}}]},
            "sonda02": {
                "status": "skipped",
                "failures": [{"reason": {"type": "connect_transport_exception"}}],
            },
            "sonda03": {"status": "running"},
        },
    },
}


async def test_esql_requests_ccs_metadata_only_for_remote_targets_and_parses_it() -> None:
    es = Recorder({"/_query": CCS_RESPONSE})
    backend = _backend(es)
    result = await backend.execute(_esql("FROM logs-*, sonda01:logs-* | STATS n = COUNT(*)"))
    body = json.loads(es.requests[-1].content)
    assert body["include_ccs_metadata"] is True
    assert result.clusters == [
        ClusterResult(alias="(local)", status="successful"),
        ClusterResult(alias="sonda01", status="partial", reason="shard lost"),
        ClusterResult(alias="sonda02", status="skipped", reason="connect_transport_exception"),
        ClusterResult(alias="sonda03", status="partial"),  # still running = not complete
    ]
    await backend.validate(_esql("FROM sonda01:logs-* | STATS n = COUNT(*)"))
    assert json.loads(es.requests[-1].content)["include_ccs_metadata"] is True

    local = await backend.execute(_esql("FROM logs-* | STATS n = COUNT(*)"))
    assert "include_ccs_metadata" not in json.loads(es.requests[-1].content)
    assert local.clusters == parse_clusters(CCS_RESPONSE)  # mocked body is the same either way


async def test_local_only_response_has_no_cluster_results() -> None:
    es = Recorder({"/_query": {"columns": [], "values": []}})
    assert (await _backend(es).execute(_esql("FROM logs-* | STATS n = COUNT(*)"))).clusters == []


async def test_field_caps_survives_an_unreachable_remote_by_asking_per_cluster() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if "sonda02" in request.url.path:
            return httpx.Response(502, json={"error": {"reason": "Unable to connect to [sonda02]"}})
        names = {"event.dataset": {"keyword": {"searchable": True, "aggregatable": True}}}
        if "sonda01" in request.url.path:
            names = {"source.ip": {"ip": {"searchable": True, "aggregatable": True}}}
        return httpx.Response(200, json={"fields": names})

    backend = ElasticBackend(
        ElasticConfig(url="http://es.test:9200"), es_transport=httpx.MockTransport(handler)
    )
    fields = await backend.field_caps(["logs-*", "sonda01:logs-*", "sonda02:logs-*"])
    assert set(fields) == {"event.dataset", "source.ip"}
    assert len(calls) == 4  # the combined call, then one per cluster


async def test_field_caps_fails_when_no_cluster_answers_and_for_plain_local_errors() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, json={"error": {"reason": "Unable to connect to [a]"}})

    backend = ElasticBackend(
        ElasticConfig(url="http://es.test:9200"), es_transport=httpx.MockTransport(down)
    )
    with pytest.raises(BackendError, match="Unable to connect"):
        await backend.field_caps(["a:logs-*"])
    with pytest.raises(BackendError):
        await backend.field_caps(["logs-*"])


async def test_discover_reports_documents_per_cluster() -> None:
    search = {
        "_clusters": {"details": {"(local)": {"status": "successful"}}},
        "aggregations": {
            "datasets": {
                "buckets": [
                    {
                        "key": "zeek.connection",
                        "doc_count": 30,
                        "module": {"buckets": [{"key": "zeek"}]},
                        "index": {
                            "buckets": [
                                {
                                    "key": ".ds-filebeat-1",
                                    "doc_count": 10,
                                    "observer": {"buckets": [{"key": "central-zeek"}]},
                                },
                                {
                                    "key": "sonda01:.ds-filebeat-1",
                                    "doc_count": 15,
                                    "observer": {"buckets": []},
                                },
                                {
                                    "key": "sonda01:.ds-filebeat-2",
                                    "doc_count": 5,
                                    "observer": {"buckets": [{"key": "probe-a"}]},
                                },
                            ]
                        },
                    }
                ]
            }
        },
    }
    es = Recorder(
        {
            "/_resolve/index/logs-*,sonda01:logs-*": {"data_streams": []},
            "/logs-*,sonda01:logs-*/_search": search,
            "/logs-*,sonda01:logs-*/_field_caps": {"fields": {}},
        }
    )
    report = await _backend(es).discover(["logs-*", "sonda01:logs-*"], WINDOW)
    (info,) = report.datasets
    assert info.clusters == {"(local)": 10, "sonda01": 20}
    assert info.cluster_observers == {"(local)": ["central-zeek"], "sonda01": ["probe-a"]}
    assert info.indices == [".ds-filebeat-1", "sonda01:.ds-filebeat-1", "sonda01:.ds-filebeat-2"]
    assert [c.alias for c in report.cluster_results] == ["(local)"]


# ------------------------------------------------------------------ memory backend CCS


def ccs_indices() -> dict[str, list[dict[str, Any]]]:
    """The sample data plus a sensor cluster whose documents carry no observer.name."""
    remote = [
        {
            "@timestamp": ts(i),
            "event.dataset": ZEEK,
            "event.module": "zeek",
            "source.ip": "10.9.0.5",
            "destination.ip": "203.0.113.9",
            "destination.port": 443,
            "network.community_id": f"1:rem{i}",
        }
        for i in range(6)
    ]
    return sample_indices() | {"sonda01:logs-zeek.connection-default": remote}


def remote(connected: bool = True, skip: bool | None = True) -> RemoteClusterInfo:
    return RemoteClusterInfo(
        alias="sonda01", connected=connected, skip_unavailable=skip, mode="proxy"
    )


async def test_memory_backend_reports_cluster_status() -> None:
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote()])
    result = await backend.execute(_esql(f"{FROM_ALL} | STATS n = COUNT(*)"))
    assert result.rows == [[10 + 3 + 4 + 6]]  # zeek + suricata + endpoint + the remote's zeek
    assert [(c.alias, c.status) for c in result.clusters] == [
        ("(local)", "successful"),
        ("sonda01", "successful"),
    ]
    local = await backend.execute(_esql("FROM logs-* | STATS n = COUNT(*)"))
    assert local.clusters == []
    backend.remotes[0] = remote(connected=False)
    down = await backend.execute(_esql(f"{FROM_ALL} | STATS n = COUNT(*)"))
    assert [(c.alias, c.status) for c in down.clusters] == [
        ("(local)", "successful"),
        ("sonda01", "skipped"),
    ]
    backend.remotes[0] = remote(connected=False, skip=False)
    with pytest.raises(BackendError, match=r"Unable to connect to \[sonda01\]"):
        await backend.execute(_esql(f"{FROM_ALL} | STATS n = COUNT(*)"))


# ------------------------------------------------------------------ query service


async def make_operation(sessions: SessionFactory, patterns: list[str]) -> Operation:
    op = Operation(
        id=uuid.uuid4(),
        name="op-ccs",
        classification="JAWNE",
        scope=make_scope(index_patterns=patterns),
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
    return op


@pytest.fixture
async def ccs_operation(sessions: SessionFactory) -> Operation:
    return await make_operation(sessions, ["logs-*", "sonda01:logs-*"])


def ccs_service(
    sessions: SessionFactory, backend: MemorySiemBackend, tmp_path: Path
) -> QueryService:
    return QueryService(sessions, backend, FilesystemEvidenceStore(tmp_path / "ev"))


async def _ledger(sessions: SessionFactory, ledger_id: uuid.UUID) -> QueryLedgerRow:
    async with sessions() as session:
        row = await session.get(QueryLedgerRow, ledger_id)
        assert row is not None
        return row


async def test_complete_remote_query_has_no_incomplete_clusters(
    sessions: SessionFactory, ccs_operation: Operation, tmp_path: Path
) -> None:
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote()])
    outcome = await ccs_service(sessions, backend, tmp_path).run(
        QueryContext(operation=ccs_operation, actor=ANALYST),
        language=QueryLanguage.ESQL,
        text=f"{FROM_ALL} | STATS n = COUNT(*) BY event.dataset",
    )
    assert outcome.ok and outcome.incomplete == []
    assert (await _ledger(sessions, outcome.ledger_id)).incomplete_clusters is None
    assert "INCOMPLETE" not in render_outcome(outcome)


async def test_skipped_cluster_is_recorded_and_rendered(
    sessions: SessionFactory, ccs_operation: Operation, tmp_path: Path
) -> None:
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote(connected=False)])
    service = ccs_service(sessions, backend, tmp_path)
    outcome = await service.run(
        QueryContext(operation=ccs_operation, actor=ANALYST),
        language=QueryLanguage.ESQL,
        text=f"{FROM_ALL} | STATS n = COUNT(*) BY event.dataset",
    )
    assert outcome.status is QueryStatus.OK  # data did come back
    assert outcome.incomplete == ["sonda01"]
    assert (await _ledger(sessions, outcome.ledger_id)).incomplete_clusters == ["sonda01"]
    lines = render_outcome(outcome).splitlines()
    assert lines[1] == (
        "INCOMPLETE: no (full) answer from cluster(s): sonda01 - "
        "absence of hits proves nothing for them."
    )
    assert lines[0].startswith("ledger_id:")


async def test_partial_cluster_status_counts_as_incomplete(
    sessions: SessionFactory, ccs_operation: Operation, tmp_path: Path
) -> None:
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote()])
    backend.cluster_status["sonda01"] = "partial"
    outcome = await ccs_service(sessions, backend, tmp_path).run(
        QueryContext(operation=ccs_operation, actor=ANALYST),
        language=QueryLanguage.ESQL,
        text=f"{FROM_ALL} | STATS n = COUNT(*)",
    )
    assert outcome.incomplete == ["sonda01"]


async def test_disconnected_remote_missing_from_the_response_is_still_incomplete(
    sessions: SessionFactory, ccs_operation: Operation, tmp_path: Path
) -> None:
    """EQL responses carry no `_clusters`: the cached remote state is what reveals the gap."""
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote(connected=False)])
    service = ccs_service(sessions, backend, tmp_path)
    real = backend.execute

    async def no_metadata(request: QueryRequest) -> Any:
        result = await real(request)
        return result.model_copy(update={"clusters": []})

    backend.execute = no_metadata  # type: ignore[method-assign]
    ctx = QueryContext(operation=ccs_operation, actor=ANALYST)
    outcome = await service.run(
        ctx, language=QueryLanguage.ESQL, text=f"{FROM_ALL} | STATS n = COUNT(*)"
    )
    assert outcome.incomplete == ["sonda01"]
    # a query that never targets the remote is not made incomplete by it
    local = await service.run(
        ctx, language=QueryLanguage.ESQL, text="FROM logs-* | STATS n = COUNT(*)"
    )
    assert local.ok and local.incomplete == []


async def test_remote_state_is_cached_for_a_minute(
    sessions: SessionFactory,
    ccs_operation: Operation,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote()])
    calls = 0
    real = backend.remote_clusters

    async def counting() -> list[RemoteClusterInfo]:
        nonlocal calls
        calls += 1
        return await real()

    backend.remote_clusters = counting  # type: ignore[method-assign]
    service = ccs_service(sessions, backend, tmp_path)
    ctx = QueryContext(operation=ccs_operation, actor=ANALYST)
    for _ in range(3):
        await service.run(ctx, language=QueryLanguage.ESQL, text=f"{FROM_ALL} | STATS n = COUNT(*)")
    assert calls == 1
    clock = {"t": 1_000_000.0}
    monkeypatch.setattr("ogar.services.query.time.monotonic", lambda: clock["t"])
    service._remote_cache.clear()
    await service.run(ctx, language=QueryLanguage.ESQL, text=f"{FROM_ALL} | STATS n = COUNT(*)")
    clock["t"] += 61
    await service.run(ctx, language=QueryLanguage.ESQL, text=f"{FROM_ALL} | STATS n = COUNT(*)")
    assert calls == 3


async def test_hard_failure_names_the_unreachable_cluster(
    sessions: SessionFactory, ccs_operation: Operation, tmp_path: Path
) -> None:
    """skip_unavailable=false: the whole request fails; the reason says which cluster."""
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote(connected=False, skip=False)])
    outcome = await ccs_service(sessions, backend, tmp_path).run(
        QueryContext(operation=ccs_operation, actor=ANALYST),
        language=QueryLanguage.ESQL,
        text=f"{FROM_ALL} | STATS n = COUNT(*)",
    )
    assert outcome.status is QueryStatus.ERROR
    assert outcome.reason and "sonda01" in outcome.reason
    assert "not connected: sonda01" in outcome.reason
    row = await _ledger(sessions, outcome.ledger_id)
    assert row.status == "error" and row.reject_reason and "sonda01" in row.reject_reason


async def test_remote_target_outside_the_scope_is_rejected(
    sessions: SessionFactory, ccs_operation: Operation, tmp_path: Path
) -> None:
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote()])
    outcome = await ccs_service(sessions, backend, tmp_path).run(
        QueryContext(operation=ccs_operation, actor=ANALYST),
        language=QueryLanguage.ESQL,
        text="FROM other:logs-* | STATS n = COUNT(*)",
    )
    assert outcome.status is QueryStatus.REJECTED_SCOPE
    assert backend.executed == []


async def test_remote_cluster_state_failure_never_fails_the_query(
    sessions: SessionFactory, ccs_operation: Operation, tmp_path: Path
) -> None:
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote()])

    async def boom() -> list[RemoteClusterInfo]:
        raise BackendError("no")

    backend.remote_clusters = boom  # type: ignore[method-assign]
    outcome = await ccs_service(sessions, backend, tmp_path).run(
        QueryContext(operation=ccs_operation, actor=ANALYST),
        language=QueryLanguage.ESQL,
        text=f"{FROM_ALL} | STATS n = COUNT(*)",
    )
    assert outcome.ok and outcome.incomplete == []


# ------------------------------------------------------------------ discovery


async def _env(sessions: SessionFactory, operation: Operation, kind: str) -> dict[str, Any]:
    async with sessions() as session:
        return {
            n.dedup_key: n.props
            for n in await store.nodes(session, graph=Graph.ENV, scope=str(operation.id), kind=kind)
        }


async def test_discovery_records_remote_clusters_and_links_sensors(
    sessions: SessionFactory, ccs_operation: Operation
) -> None:
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote(), RemoteClusterInfo(
        alias="elsewhere", connected=True
    )])  # fmt: skip
    summary = await run_discovery(sessions, backend, ccs_operation, actor=SYSTEM)
    assert summary.remote_clusters == 1 and summary.disconnected_clusters == []

    clusters = await _env(sessions, ccs_operation, "remote_cluster")
    assert set(clusters) == {"sonda01"}  # "elsewhere" is not in the operation scope
    assert clusters["sonda01"] == {
        "alias": "sonda01",
        "connected": True,
        "skip_unavailable": True,
        "mode": "proxy",
        "source": None,  # the primary source
        "esql": "ok",
        "esql_reason": None,
        "search": "unknown",
    }
    sources = await _env(sessions, ccs_operation, "data_source")
    assert sources[ZEEK]["clusters"] == {"(local)": 10, "sonda01": 6}
    sensors = await _env(sessions, ccs_operation, "sensor")
    assert set(sensors) == {"zeek:sonda-dmz", "zeek:sonda01/sonda01", "suricata:sonda-dmz"}
    remote_sensor = Sensor.model_validate(sensors["zeek:sonda01/sonda01"])
    assert remote_sensor.name == "sonda01"  # no observer.name on the remote: named after alias
    assert remote_sensor.cluster == "sonda01"
    assert remote_sensor.direction == "unknown" and remote_sensor.tls_visibility == "unknown"
    assert Sensor.model_validate(sensors["zeek:sonda-dmz"]).cluster is None


async def test_remote_sensor_with_observer_name_keeps_it_and_the_cluster(
    sessions: SessionFactory, ccs_operation: Operation
) -> None:
    indices = ccs_indices()
    for doc in indices["sonda01:logs-zeek.connection-default"]:
        doc["observer.name"] = "sonda-dmz"  # same name as the central one
    await run_discovery(
        sessions, MemorySiemBackend(indices, remotes=[remote()]), ccs_operation, actor=SYSTEM
    )
    sensors = await _env(sessions, ccs_operation, "sensor")
    assert {"zeek:sonda-dmz", "zeek:sonda01/sonda-dmz"} <= set(sensors)
    assert Sensor.model_validate(sensors["zeek:sonda01/sonda-dmz"]).cluster == "sonda01"


async def test_disconnected_remote_is_a_node_and_a_warning(
    sessions: SessionFactory, ccs_operation: Operation
) -> None:
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote(connected=False)])
    summary = await run_discovery(sessions, backend, ccs_operation, actor=SYSTEM)
    assert summary.disconnected_clusters == ["sonda01"]
    assert any("sonda01 is DISCONNECTED" in w for w in summary.warnings)
    clusters = await _env(sessions, ccs_operation, "remote_cluster")
    assert clusters["sonda01"]["connected"] is False
    sources = await _env(sessions, ccs_operation, "data_source")
    assert sources[ZEEK]["clusters"] == {"(local)": 10}


async def test_single_cluster_discovery_is_unchanged(
    sessions: SessionFactory, operation: Operation, backend: MemorySiemBackend
) -> None:
    summary = await run_discovery(sessions, backend, operation, actor=SYSTEM)
    assert summary.remote_clusters == 0
    assert await _env(sessions, operation, "remote_cluster") == {}
    assert set(await _env(sessions, operation, "sensor")) == {
        "zeek:sonda-dmz",
        "suricata:sonda-dmz",
    }


# ------------------------------------------------------------------ env overview


def test_env_overview_shows_clusters_and_per_dataset_counts() -> None:
    sources = [
        {
            "dataset": ZEEK,
            "family": "zeek",
            "doc_count": 16,
            "community_id": True,
            "clusters": {"(local)": 10, "sonda01": 6},
        }
    ]
    sensors = [
        {
            "name": "sonda01",
            "sensor_kind": "zeek",
            "direction": "unknown",
            "tls_visibility": "unknown",
            "segment": None,
            "cluster": "sonda01",
        }
    ]
    text = EnvOverview(
        sources=sources,
        sensors=sensors,
        clusters=[
            {"alias": "sonda01", "connected": True},
            {"alias": "sonda02", "connected": False},
        ],
    ).render()
    lines = text.splitlines()
    assert lines[0] == "CLUSTERS: (local) and 2 remote: sonda01, sonda02"
    assert lines[1].startswith("DISCONNECTED: sonda02") and "expect gaps" in lines[1]
    assert f"- {ZEEK} | zeek | 16 | yes | (local)=10, sonda01=6" in text
    assert "- sonda01 | zeek | unknown | unknown | ? | sonda01" in text
    # a single cluster keeps the compact old format
    plain = EnvOverview(
        sources=[{**sources[0], "clusters": {"(local)": 16}}], sensors=sensors[:0]
    ).render()
    assert "CLUSTERS" not in plain and "per cluster" not in plain and "(local)=" not in plain


# ------------------------------------------------------------------ hunt: availability rule


@pytest.fixture
async def ccs(
    sessions: SessionFactory, ccs_operation: Operation, tmp_path: Path
) -> tuple[Deps, MemorySiemBackend, Operation]:
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote()])
    async with sessions() as session, session.begin():
        await load_bundle(session, BUNDLE, classification="JAWNE", actor=SYSTEM)
    await run_discovery(sessions, backend, ccs_operation, actor=SYSTEM)
    # every discovered sensor is known to see both directions: only availability can block
    async with sessions() as session, session.begin():
        for node in await store.nodes(
            session, graph=Graph.ENV, scope=str(ccs_operation.id), kind="sensor"
        ):
            await store.set_props(
                session, node, Sensor.model_validate(node.props | {"direction": "both"})
            )
    deps = Deps(
        settings=Settings(language="en", api={"auth": "none"}),
        sessions=sessions,
        llm=ScriptedLLM([]),
        hunt=HuntService(sessions),
        query=QueryService(sessions, backend, FilesystemEvidenceStore(tmp_path / "ev2")),
    )
    return deps, backend, ccs_operation


async def _hypothesis_with_queries(
    deps: Deps, operation: Operation, texts: list[str], stance: str = "refutes"
) -> tuple[uuid.UUID, str]:
    hunt = deps.hunt
    mission = await hunt.create_mission(operation, title="t", input_text="x", actor=ANALYST)
    hyp_id, _ = await hunt.add_hypothesis(
        mission.id, statement="If X then Y", technique_ids=[], data_sources=[ZEEK], actor=ANALYST
    )
    intent_id = await hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="d", profile="network", actor=ANALYST
    )
    ctx = WorkerContext(deps, operation, mission.id, intent_id)
    outcomes = [await ctx.esql(t) for t in texts]
    await hunt.record_observation(
        mission.id, intent_id=intent_id, text="looked", ledger_ref=short(outcomes[-1].ledger_id),
        stance=stance, actor=ANALYST,
    )  # type: ignore[arg-type]  # fmt: skip
    await hunt.finish_intent(mission.id, intent_id, "done", failed=False, actor=ANALYST)
    return mission.id, short(hyp_id)


STATS = f"{FROM_ALL} | STATS n = COUNT(*)"


async def test_complete_answers_allow_refuting(
    ccs: tuple[Deps, MemorySiemBackend, Operation],
) -> None:
    deps, _, operation = ccs
    mission_id, ref = await _hypothesis_with_queries(deps, operation, [STATS])
    assert "refuted" in await deps.hunt.conclude_hypothesis(
        mission_id, ref, "refuted", "nothing", ANALYST
    )


async def test_incomplete_cluster_blocks_refuted_and_records_a_gap_on_inconclusive(
    ccs: tuple[Deps, MemorySiemBackend, Operation],
) -> None:
    deps, backend, operation = ccs
    backend.remotes[0] = remote(connected=False)
    mission_id, ref = await _hypothesis_with_queries(deps, operation, [STATS])
    with pytest.raises(HuntError, match=r"cannot conclude refuted:.*sonda01"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)
    msg = await deps.hunt.conclude_hypothesis(mission_id, ref, "inconclusive", "blind", ANALYST)
    assert "sensor_visibility gap" in msg
    gaps = [g.props for g in (await deps.hunt.snapshot(mission_id)).of("gap")]
    assert len(gaps) == 1
    assert gaps[0]["missing"] == "sensor_visibility" and gaps[0]["subject"] == "sonda01"
    assert "sonda01" in gaps[0]["description"]


async def test_supported_is_unaffected_by_an_incomplete_cluster(
    ccs: tuple[Deps, MemorySiemBackend, Operation],
) -> None:
    deps, backend, operation = ccs
    backend.remotes[0] = remote(connected=False)
    mission_id, ref = await _hypothesis_with_queries(deps, operation, [STATS], stance="supports")
    assert "supported" in await deps.hunt.conclude_hypothesis(
        mission_id, ref, "supported", "seen", ANALYST
    )


async def test_a_later_complete_query_does_not_erase_the_incomplete_one(
    ccs: tuple[Deps, MemorySiemBackend, Operation],
) -> None:
    """Strict on purpose: any incomplete ledger row of the hypothesis' intents blocks refuted."""
    deps, backend, operation = ccs
    backend.remotes[0] = remote(connected=False)
    hunt = deps.hunt
    mission = await hunt.create_mission(operation, title="t", input_text="x", actor=ANALYST)
    hyp_id, _ = await hunt.add_hypothesis(
        mission.id, statement="If X then Y", technique_ids=[], data_sources=[ZEEK], actor=ANALYST
    )
    first = await hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="a", profile="network", actor=ANALYST
    )
    await WorkerContext(deps, operation, mission.id, first).esql(STATS)
    await hunt.finish_intent(mission.id, first, "partial", failed=False, actor=ANALYST)

    backend.remotes[0] = remote(connected=True)
    deps.query._remote_cache.clear()
    second = await hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="b", profile="network", actor=ANALYST
    )
    ctx = WorkerContext(deps, operation, mission.id, second)
    out = await ctx.esql(STATS)
    assert out.incomplete == []
    await hunt.record_observation(
        mission.id, intent_id=second, text="all clear", ledger_ref=short(out.ledger_id),
        stance="refutes", actor=ANALYST,
    )  # type: ignore[arg-type]  # fmt: skip
    await hunt.finish_intent(mission.id, second, "done", failed=False, actor=ANALYST)
    with pytest.raises(HuntError, match=r"cannot conclude refuted:.*sonda01"):
        await hunt.conclude_hypothesis(mission.id, short(hyp_id), "refuted", "nothing", ANALYST)


async def test_incomplete_rows_of_another_hypothesis_do_not_block(
    ccs: tuple[Deps, MemorySiemBackend, Operation],
) -> None:
    deps, backend, operation = ccs
    backend.remotes[0] = remote(connected=False)
    await _hypothesis_with_queries(deps, operation, [STATS])  # an unrelated, incomplete mission
    backend.remotes[0] = remote(connected=True)
    deps.query._remote_cache.clear()
    mission_id, ref = await _hypothesis_with_queries(deps, operation, [STATS])
    assert "refuted" in await deps.hunt.conclude_hypothesis(
        mission_id, ref, "refuted", "nothing", ANALYST
    )


# ------------------------------------------------------------------ worker tool: clusters


async def _find_events(ccs_env: tuple[Deps, MemorySiemBackend, Operation]) -> tuple[Any, Any]:
    deps, _, operation = ccs_env
    mission = await deps.hunt.create_mission(operation, title="t", input_text="x", actor=SYSTEM)
    hyp_id, _ = await deps.hunt.add_hypothesis(
        mission.id, statement="s", technique_ids=[], data_sources=[ZEEK], actor=SYSTEM
    )
    intent_id = await deps.hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="d", profile="network", actor=SYSTEM
    )
    ctx = WorkerContext(deps, operation, mission.id, intent_id)
    tool = next(t for t in build_worker_tools(ctx, "network") if t.name == "find_events")
    return ctx, tool


async def test_find_events_limits_the_from_clause_to_the_named_clusters(
    ccs: tuple[Deps, MemorySiemBackend, Operation],
) -> None:
    ctx, tool = await _find_events(ccs)
    assert await ctx.source_for([]) == "logs-*, sonda01:logs-*"
    assert await ctx.source_for(["sonda01"]) == "sonda01:logs-*"
    assert await ctx.source_for(["(local)"]) == "logs-*"
    assert await ctx.source_for(["sonda01", "(local)"]) == "logs-*, sonda01:logs-*"
    _, backend, _ = ccs
    out = await tool.handler(EventsArgs(dataset=ZEEK, group_by=["source.ip"], clusters=["sonda01"]))
    assert "REJECTED" not in out and "ledger_id" in out
    assert backend.executed[-1].text.startswith("FROM sonda01:logs-* |")
    await tool.handler(EventsArgs(dataset=ZEEK, group_by=["source.ip"]))
    assert backend.executed[-1].text.startswith("FROM logs-*, sonda01:logs-* |")


async def test_find_events_rejects_unknown_clusters_and_never_takes_free_text(
    ccs: tuple[Deps, MemorySiemBackend, Operation],
) -> None:
    ctx, tool = await _find_events(ccs)
    with pytest.raises(ToolError, match=r"unknown cluster\(s\): other\. Valid: \(local\), sonda01"):
        await tool.handler(EventsArgs(dataset=ZEEK, clusters=["other"]))
    with pytest.raises(ToolError, match="unknown cluster"):
        await ctx.source_for(["sonda01:logs-*"])  # an index pattern is not a cluster name
    with pytest.raises(ToolError, match="unknown cluster"):
        await ctx.source_for(["sonda01 | DROP x"])


async def test_find_events_cluster_without_a_scope_pattern_is_an_error(
    sessions: SessionFactory, tmp_path: Path
) -> None:
    op = await make_operation(sessions, ["logs-*"])  # local only
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote()])
    deps = Deps(
        settings=Settings(language="en", api={"auth": "none"}),
        sessions=sessions,
        llm=ScriptedLLM([]),
        hunt=HuntService(sessions),
        query=QueryService(sessions, backend, FilesystemEvidenceStore(tmp_path / "ev3")),
    )
    ctx = WorkerContext(deps, op, uuid.uuid4(), uuid.uuid4())
    with pytest.raises(ToolError, match="unknown cluster"):
        await ctx.source_for(["sonda01"])
    assert await ctx.source_for(["(local)"]) == "logs-*"


async def test_find_events_wildcard_cluster_scope_expands_to_the_named_cluster(
    sessions: SessionFactory, tmp_path: Path
) -> None:
    op = await make_operation(sessions, ["logs-*", "son*:logs-*"])
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote()])
    deps = Deps(
        settings=Settings(language="en", api={"auth": "none"}),
        sessions=sessions,
        llm=ScriptedLLM([]),
        hunt=HuntService(sessions),
        query=QueryService(sessions, backend, FilesystemEvidenceStore(tmp_path / "ev4")),
    )
    await run_discovery(sessions, backend, op, actor=SYSTEM)  # records sonda01
    ctx = WorkerContext(deps, op, uuid.uuid4(), uuid.uuid4())
    assert await ctx.source_for(["sonda01"]) == "sonda01:logs-*"


# ------------------------------------------------------------------ ES|QL licence probe

LICENCE_ERROR = "A valid Enterprise license is required to run ES|QL cross-cluster searches"
LICENCE_REASON = (
    "ES|QL cross-cluster search needs an Enterprise-level licence on the querying cluster"
)


async def test_discovery_probe_marks_blocked_remote_with_dry_run_only(
    sessions: SessionFactory, ccs_operation: Operation
) -> None:
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote()])
    backend.esql_blocked_remotes = {"sonda01"}
    summary = await run_discovery(sessions, backend, ccs_operation, actor=SYSTEM)
    assert summary.esql_blocked_clusters == ["sonda01"]
    assert any("sonda01" in w and "BLOCKED" in w for w in summary.warnings)
    node = (await _env(sessions, ccs_operation, "remote_cluster"))["sonda01"]
    assert node["esql"] == "blocked" and node["esql_reason"] == LICENCE_REASON
    assert backend.executed == []  # dry-run only: nothing was executed


async def test_discovery_probe_unknown_when_disconnected_or_other_error(
    sessions: SessionFactory, ccs_operation: Operation
) -> None:
    down = MemorySiemBackend(ccs_indices(), remotes=[remote(connected=False)])
    await run_discovery(sessions, down, ccs_operation, actor=SYSTEM)
    node = (await _env(sessions, ccs_operation, "remote_cluster"))["sonda01"]
    assert node["esql"] == "unknown" and node["esql_reason"] is None

    flaky = MemorySiemBackend(ccs_indices(), remotes=[remote()])

    async def boom(request: QueryRequest) -> Any:
        raise BackendError("connection reset")

    flaky.validate = boom  # type: ignore[method-assign]
    summary = await run_discovery(sessions, flaky, ccs_operation, actor=SYSTEM)
    node = (await _env(sessions, ccs_operation, "remote_cluster"))["sonda01"]
    assert node["esql"] == "unknown" and node["esql_reason"] == "connection reset"
    assert summary.esql_blocked_clusters == []


def test_old_remote_cluster_node_without_esql_fields_loads() -> None:
    node = RemoteCluster.model_validate({"alias": "sonda01", "connected": True})
    assert node.esql == "unknown" and node.esql_reason is None


def test_env_overview_marks_blocked_cluster_with_one_extra_line() -> None:
    clusters = [
        {"alias": "sonda01", "connected": True, "esql": "blocked"},
        {"alias": "sonda02", "connected": True, "esql": "ok"},
    ]
    lines = EnvOverview(sources=[], sensors=[], clusters=clusters).render().splitlines()
    assert lines[0] == "CLUSTERS: (local) and 2 remote: sonda01, sonda02"
    # no other query path confirmed: the data cannot be reached
    assert lines[1].startswith("ES|QL BLOCKED (licence) on sonda01 and no other query path")
    assert "record a gap" in lines[1]
    # the search path works there (ADR-015): only esql_query is off
    usable = [{**clusters[0], "search": "ok"}, clusters[1]]
    text = EnvOverview(sources=[], sensors=[], clusters=usable).render()
    assert "find_events and the analytic tools still work there" in text
    assert "record a gap" not in text
    ok = [{"alias": "sonda01", "connected": True, "esql": "ok"}]
    assert len(EnvOverview(sources=[], sensors=[], clusters=ok).render().splitlines()[0:2]) <= 2
    assert "BLOCKED" not in EnvOverview(sources=[], sensors=[], clusters=ok).render()


def test_env_overview_stays_short_with_dozens_of_sensors() -> None:
    aliases = [f"sonda{i:02d}" for i in range(1, 61)]
    clusters = [{"alias": a, "connected": a != "sonda07", "esql": "ok"} for a in aliases]
    sources = [
        {
            "dataset": ds,
            "family": "zeek",
            "doc_count": 60_000,
            "community_id": True,
            "clusters": {a: 1000 + i for i, a in enumerate(aliases)},
        }
        for ds in ("zeek.connection", "zeek.dns", "zeek.http", "zeek.ssl", "suricata.eve")
    ]
    sensors = [
        {
            "name": a,
            "sensor_kind": "zeek",
            "direction": "north-south" if a == "sonda01" else "unknown",
            "tls_visibility": "unknown",
            "segment": None,
            "cluster": a,
        }
        for a in aliases
    ]
    text = EnvOverview(sources=sources, sensors=sensors, clusters=clusters).render()
    lines = text.splitlines()
    assert lines[0].startswith("CLUSTERS: (local) and 60 remote: sonda01, sonda02")
    assert "(+20 more)" in lines[0]
    assert lines[1].startswith("DISCONNECTED: sonda07")
    # the largest clusters of a dataset, then a count - not sixty numbers per dataset
    assert "sonda60=1059, sonda59=1058" in text and "+55 more clusters" in text
    # sensors with the same description share a line; the one that differs keeps its own
    assert "- 59 sensors | zeek | unknown | unknown | ? : sonda02@sonda02" in text
    assert "- 1 sensors | zeek | north-south | unknown | ? : sonda01@sonda01" in text
    assert len(lines) < 20 and len(text) < 3000


async def test_query_rejected_by_licence_gets_a_licence_hint(
    sessions: SessionFactory, ccs_operation: Operation, tmp_path: Path
) -> None:
    backend = MemorySiemBackend(ccs_indices(), remotes=[remote()])
    backend.esql_blocked_remotes = {"sonda01"}
    outcome = await ccs_service(sessions, backend, tmp_path).run(
        QueryContext(operation=ccs_operation, actor=ANALYST),
        language=QueryLanguage.ESQL,
        text=f"{FROM_ALL} | STATS n = COUNT(*)",
    )
    assert outcome.status is QueryStatus.REJECTED_VALIDATION
    assert outcome.hint and "licence limit" in outcome.hint and "will not help" in outcome.hint


async def test_blocked_only_cluster_blocks_refuted_with_sensor_visibility_gap(
    sessions: SessionFactory, ccs: tuple[Deps, MemorySiemBackend, Operation]
) -> None:
    deps, _, operation = ccs
    # the dataset lives ONLY on sonda01 and ES|QL is blocked there
    async with sessions() as session, session.begin():
        for node in await store.nodes(
            session, graph=Graph.ENV, scope=str(operation.id), kind="data_source"
        ):
            if node.dedup_key == ZEEK:
                await store.set_props(
                    session,
                    node,
                    DataSource.model_validate(node.props | {"clusters": {"sonda01": 6}}),
                )
        for node in await store.nodes(
            session, graph=Graph.ENV, scope=str(operation.id), kind="remote_cluster"
        ):
            await store.set_props(
                session, node, RemoteCluster.model_validate(node.props | {"esql": "blocked"})
            )
    mission_id, ref = await _hypothesis_with_queries(deps, operation, [STATS])
    with pytest.raises(HuntError, match=r"cannot conclude refuted:.*sonda01.*ES\|QL"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)
    await deps.hunt.conclude_hypothesis(mission_id, ref, "inconclusive", "blind", ANALYST)
    gaps = [g.props for g in (await deps.hunt.snapshot(mission_id)).of("gap")]
    assert gaps[0]["missing"] == "sensor_visibility" and gaps[0]["subject"] == "sonda01"


async def test_blocked_cluster_does_not_block_refuted_when_data_is_also_local(
    sessions: SessionFactory, ccs: tuple[Deps, MemorySiemBackend, Operation]
) -> None:
    deps, _, operation = ccs
    async with sessions() as session, session.begin():
        for node in await store.nodes(
            session, graph=Graph.ENV, scope=str(operation.id), kind="remote_cluster"
        ):
            await store.set_props(
                session, node, RemoteCluster.model_validate(node.props | {"esql": "blocked"})
            )
    mission_id, ref = await _hypothesis_with_queries(deps, operation, [STATS])
    assert "refuted" in await deps.hunt.conclude_hypothesis(
        mission_id, ref, "refuted", "nothing", ANALYST
    )
