"""ADR-015: structured worker tools choose between ES|QL and the search envelope (DSL).

The memory backend runs no DSL, so ``SearchBackend`` below adds it: it evaluates the envelopes
the builder renders over the in-memory documents and records everything that reaches it. The
assertions look at what reached the backend and at the ledger rows, not at rendered strings.
"""

from __future__ import annotations

import asyncio
import fnmatch
import itertools
import json
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from ogar.agents.deps import Deps
from ogar.agents.loop import Tool, ToolError
from ogar.agents.worker_tools import (
    BeaconArgs,
    DnsArgs,
    EsqlArgs,
    EventsArgs,
    FilterArg,
    FindFieldsArgs,
    FirstSeenArgs,
    LongConnArgs,
    PivotArgs,
    ProcessTreeArgs,
    TimelineArgs,
    WorkerContext,
    build_worker_tools,
)
from ogar.attack.stix_loader import load_bundle
from ogar.backends.base import (
    BackendError,
    Capabilities,
    Column,
    QueryLanguage,
    QueryRequest,
    QueryResult,
    RemoteClusterInfo,
    ValidationResult,
)
from ogar.backends.memory import MemorySiemBackend
from ogar.config import Settings
from ogar.db.models import OperationRow, QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.discovery.job import PROBE_CONCURRENCY, run_discovery
from ogar.domain.models import SYSTEM, Limits, Operation
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.graphs import store
from ogar.graphs.kinds import DataSource, Graph, RemoteCluster, Sensor
from ogar.guard import dsl_inspect
from ogar.hunt.service import HuntError, HuntService, short
from ogar.llm.client import ScriptedLLM
from ogar.services.query import QueryService
from tests.conftest import ANALYST, make_scope, sample_indices, ts
from tests.helpers import BUNDLE, beacon_docs

ZEEK = "zeek.connection"
DNS = "zeek.dns"
LICENCE = (
    "A valid Enterprise license is required to run ES|QL cross-cluster searches. "
    "License found: active basic license"
)
PATTERNS = ("logs-*", "sonda01:logs-*")
Doc = dict[str, Any]


# ------------------------------------------------------------------ the test double


def _eq(cell: Any, value: Any) -> bool:
    return cell is not None and str(cell) == str(value)


def _matches(clause: Doc, doc: Doc) -> bool:
    """Evaluate the clauses ``render_dsl`` can produce against one flat document."""
    kind, body = next(iter(clause.items()))
    if kind == "match_all":
        return True
    if kind == "exists":
        return doc.get(body["field"]) is not None
    if kind == "term":
        name, spec = next(iter(body.items()))
        return _eq(doc.get(name), spec["value"])
    if kind == "terms":
        name, values = next(iter(body.items()))
        return any(_eq(doc.get(name), v) for v in values)
    if kind == "range":
        name, spec = next(iter(body.items()))
        cell = doc.get(name)
        if cell is None:
            return False
        ops = {
            "gt": lambda a, b: a > b,
            "gte": lambda a, b: a >= b,
            "lt": lambda a, b: a < b,
            "lte": lambda a, b: a <= b,
        }
        return all(ops[op](cell, bound) for op, bound in spec.items())
    if kind == "wildcard":
        name, spec = next(iter(body.items()))
        cell = doc.get(name)
        return cell is not None and fnmatch.fnmatchcase(str(cell).lower(), spec["value"].lower())
    if kind == "bool":
        hard = [*body.get("filter", []), *body.get("must", [])]
        should = body.get("should", [])
        if not all(_matches(c, doc) for c in hard):
            return False
        if any(_matches(c, doc) for c in body.get("must_not", [])):
            return False
        if should:
            needed = body.get("minimum_should_match", 0 if hard else 1)
            return sum(_matches(c, doc) for c in should) >= needed
        return True
    raise AssertionError(f"the double does not evaluate {kind!r}")


class SearchBackend(MemorySiemBackend):
    """Memory backend that also claims and executes ``QueryLanguage.DSL``."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.esql_validated: list[QueryRequest] = []
        self.dsl_validated: list[QueryRequest] = []
        self.dsl_executed: list[QueryRequest] = []
        self.inflight = 0
        self.max_inflight = 0

    def reset(self) -> None:
        self.executed.clear()
        self.esql_validated.clear()
        self.dsl_validated.clear()
        self.dsl_executed.clear()

    def sent(self) -> tuple[int, int]:
        """(ES|QL requests, DSL requests) that reached the backend, dry-runs included."""
        return (
            len(self.esql_validated) + len(self.executed),
            len(self.dsl_validated) + len(self.dsl_executed),
        )

    async def capabilities(self) -> Capabilities:
        caps = await super().capabilities()
        return caps.model_copy(update={"languages": (QueryLanguage.ESQL, QueryLanguage.DSL)})

    async def validate(self, request: QueryRequest) -> ValidationResult:
        self.inflight += 1
        self.max_inflight = max(self.max_inflight, self.inflight)
        try:
            await asyncio.sleep(0)  # let the other probes of a gather() start
            if request.language is QueryLanguage.DSL:
                self.dsl_validated.append(request)
                dsl_inspect.inspect(request.text)
                return ValidationResult(ok=True)
            self.esql_validated.append(request)
            verdict = await super().validate(request)
            if not verdict.ok and "Enterprise license" in (verdict.error or ""):
                return ValidationResult(ok=False, error=LICENCE)
            return verdict
        finally:
            self.inflight -= 1

    async def execute(self, request: QueryRequest) -> QueryResult:
        if request.language is QueryLanguage.DSL:
            self.dsl_executed.append(request)
            return self._run_dsl(request)
        try:
            return await super().execute(request)
        except BackendError as exc:
            if "Enterprise license" in str(exc):
                raise BackendError(LICENCE) from exc
            raise

    def _run_dsl(self, request: QueryRequest) -> QueryResult:
        envelope = json.loads(request.text)
        search = envelope["search"]
        patterns = [t.strip() for t in (request.target or "").split(",") if t.strip()]
        # `_index` is a hit property (``alias:index`` on a remote cluster), not a document field
        docs = [
            {**d, "_index": name}
            for name, d in self._docs(patterns, request.time_range)
            if _matches(search["query"], d)
        ]
        known = self._known_fields(patterns)

        def column(name: str) -> Column:
            return Column(name=name, type=known[name].types[0] if name in known else "long")

        shape = dsl_inspect.inspect(request.text).shape
        clusters = self._cluster_results(patterns)
        stamps = sorted(str(d["@timestamp"]) for d in docs if d.get("@timestamp"))
        first, last = (stamps[0], stamps[-1]) if stamps else (None, None)
        if shape == "stats":
            return QueryResult(
                columns=[column("first_seen"), column("last_seen"), column("count")],
                rows=[[first, last, len(docs)]],
                clusters=clusters,
            )
        if shape == "groups":
            by = envelope["buckets"]["by"]
            groups: dict[tuple[Any, ...], list[Doc]] = {}
            for d in docs:
                groups.setdefault(tuple(d.get(b) for b in by), []).append(d)
            ordered = sorted(
                groups.items(),
                key=lambda kv: (len(kv[1]), str(kv[0])),
                reverse=envelope["buckets"]["order"] == "desc",
            )
            rows = []
            for key, members in ordered[: envelope["buckets"]["limit"]]:
                times = sorted(str(m["@timestamp"]) for m in members if m.get("@timestamp"))
                rows.append([len(members), times[0], times[-1], *key])
            return QueryResult(
                columns=[
                    column("count"),
                    column("first_seen"),
                    column("last_seen"),
                    *map(column, by),
                ],
                rows=rows,
                clusters=clusters,
            )
        names = [f["field"] if isinstance(f, dict) else f for f in search["fields"]]
        ((sort_field, direction),) = search["sort"][0].items()
        docs.sort(key=lambda d: (d.get(sort_field) is None, d.get(sort_field)))
        if direction == "desc":
            docs.reverse()
        size = search["size"]
        return QueryResult(
            columns=[column(n) for n in names],
            rows=[[d.get(n) for n in names] for d in docs[:size]],
            truncated=len(docs) > size,
            clusters=clusters,
        )


# ------------------------------------------------------------------ data and environment


def search_indices() -> dict[str, list[Doc]]:
    """Local sample + beacons, plus one remote Zeek cluster (with a long connection, DNS and a
    flow with a source port) and endpoint events that carry entity ids."""
    indices = sample_indices()
    indices["logs-zeek.connection-default"] += beacon_docs()
    indices["logs-endpoint.events.process-default"] += [
        {
            "@timestamp": ts(5),
            "event.dataset": "endpoint.events.process",
            "host.name": "ws-01",
            "process.name": "cmd.exe",
            "process.entity_id": "e1",
            "process.parent.entity_id": "e0",
        },
        {
            "@timestamp": ts(6),
            "event.dataset": "endpoint.events.process",
            "host.name": "ws-01",
            "process.name": "whoami.exe",
            "process.entity_id": "e2",
            "process.parent.entity_id": "e1",
        },
        {
            "@timestamp": ts(7),
            "event.dataset": "endpoint.events.process",
            "host.name": "ws-01",
            "process.name": "calc.exe",
            "process.entity_id": "e9",
            "process.parent.entity_id": "e8",
        },
    ]
    remote: list[Doc] = [
        {
            "@timestamp": ts(i),
            "event.dataset": ZEEK,
            "event.module": "zeek",
            "source.ip": "10.9.0.5",
            "source.port": 51000 + i,
            "destination.ip": "203.0.113.9",
            "destination.port": 443,
            "network.community_id": f"1:rem{i}",
        }
        for i in range(6)
    ]
    remote.append(
        {
            "@timestamp": ts(7),
            "event.dataset": ZEEK,
            "event.module": "zeek",
            "source.ip": "10.9.0.6",
            "source.port": 40000,
            "destination.ip": "198.51.100.77",
            "destination.port": 22,
            "network.community_id": "1:long",
            "event.duration": 900_000_000_000,
        }
    )
    dns = [
        {
            "@timestamp": ts(i),
            "event.dataset": DNS,
            "event.module": "zeek",
            "source.ip": "10.9.0.5",
            "dns.question.name": f"h{i}.example.test",
        }
        for i in range(12)
    ]
    return indices | {
        "sonda01:logs-zeek.connection-default": remote,
        "sonda01:logs-zeek.dns-default": dns,
    }


def sonda(alias: str = "sonda01") -> RemoteClusterInfo:
    return RemoteClusterInfo(alias=alias, connected=True, skip_unavailable=True, mode="proxy")


@dataclass
class Env:
    deps: Deps
    backend: SearchBackend
    operation: Operation
    sessions: SessionFactory

    async def worker(self) -> tuple[WorkerContext, dict[str, Tool]]:
        """A fresh intent: a WorkerContext and every structured tool (network + host profiles)."""
        deps, operation = self.deps, self.operation
        mission = await deps.hunt.create_mission(operation, title="t", input_text="x", actor=SYSTEM)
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
        ctx = WorkerContext(deps, operation, mission.id, intent_id)
        tools = {t.name: t for p in ("network", "host") for t in build_worker_tools(ctx, p)}
        return ctx, tools

    async def ledger(self, ctx: WorkerContext) -> list[QueryLedgerRow]:
        async with self.sessions() as session:
            rows = await session.execute(
                select(QueryLedgerRow)
                .where(QueryLedgerRow.mission_id == ctx.mission_id)
                .order_by(QueryLedgerRow.created_at)
            )
            return list(rows.scalars().all())

    async def set_clusters(self, **props: Any) -> None:
        async with self.sessions() as session, session.begin():
            for node in await store.nodes(
                session, graph=Graph.ENV, scope=str(self.operation.id), kind="remote_cluster"
            ):
                await store.set_props(
                    session, node, RemoteCluster.model_validate(node.props | props)
                )


@pytest.fixture
def make_env(sessions: SessionFactory, tmp_path: Path) -> Callable[..., Awaitable[Env]]:
    counter = itertools.count()

    async def make(
        *,
        blocked: bool = False,
        patterns: tuple[str, ...] = PATTERNS,
        backend_cls: type[MemorySiemBackend] = SearchBackend,
    ) -> Env:
        op = Operation(
            id=uuid.uuid4(),
            name=f"op-search-{next(counter)}",
            classification="JAWNE",
            scope=make_scope(
                index_patterns=list(patterns), limits=Limits(max_queries_per_intent=30)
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
        backend = backend_cls(search_indices(), remotes=[sonda()])
        if blocked:
            backend.esql_blocked_remotes = {"sonda01"}
        async with sessions() as session, session.begin():
            await load_bundle(session, BUNDLE, classification="JAWNE", actor=SYSTEM)
        await run_discovery(sessions, backend, op, actor=SYSTEM)
        async with sessions() as session, session.begin():  # only availability can block
            for node in await store.nodes(
                session, graph=Graph.ENV, scope=str(op.id), kind="sensor"
            ):
                await store.set_props(
                    session, node, Sensor.model_validate(node.props | {"direction": "both"})
                )
        deps = Deps(
            settings=Settings(language="en", api={"auth": "none"}),
            sessions=sessions,
            llm=ScriptedLLM([]),
            hunt=HuntService(sessions),
            query=QueryService(
                sessions, backend, FilesystemEvidenceStore(tmp_path / f"ev{next(counter)}")
            ),
        )
        if isinstance(backend, SearchBackend):
            backend.reset()  # discovery probes are not the subject of the test
        else:
            backend.executed.clear()
        return Env(deps, backend, op, sessions)  # type: ignore[arg-type]

    return make


def langs(rows: list[QueryLedgerRow]) -> list[tuple[str, str]]:
    return [(r.language, r.status) for r in rows]


def envelope_of(request: QueryRequest) -> Doc:
    return json.loads(request.text)  # type: ignore[no-any-return]


def filter_clauses(request: QueryRequest) -> list[Doc]:
    return envelope_of(request)["search"]["query"]["bool"]["filter"]  # type: ignore[no-any-return]


def blocked_events() -> EventsArgs:
    return EventsArgs(
        dataset=ZEEK,
        filters=[FilterArg(field="destination.port", op="eq", values=["443"])],
        clusters=["sonda01"],
    )


# ------------------------------------------------------------------ 1-6: path selection


async def test_auto_with_blocked_remote_sends_one_dsl_request_and_no_esql(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(blocked=True)
    ctx, tools = await env.worker()
    out = await tools["find_events"].handler(blocked_events())
    assert "status: ok" in out
    assert env.backend.sent() == (0, 2)  # one dry-run + one execution of the same envelope
    assert len(env.backend.dsl_executed) == 1 and env.backend.executed == []
    (row,) = await env.ledger(ctx)
    assert (row.language, row.status) == ("dsl", "ok")
    assert row.target == "sonda01:logs-*" and set(row.target.split(",")) <= set(PATTERNS)
    envelope = envelope_of(env.backend.dsl_executed[0])
    assert {"term": {"event.dataset": {"value": ZEEK}}} in envelope["search"]["query"]["bool"][
        "filter"
    ]
    assert {"term": {"destination.port": {"value": 443}}} in filter_clauses(
        env.backend.dsl_executed[0]
    )


async def test_auto_with_blocked_remote_in_whole_scope_also_goes_to_search(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    """A blocked remote anywhere in the targets moves the whole call (no mixing of paths)."""
    env = await make_env(blocked=True)
    ctx, tools = await env.worker()
    await tools["find_events"].handler(EventsArgs(dataset=ZEEK, group_by=["source.ip"]))
    (row,) = await env.ledger(ctx)
    assert (row.language, row.status) == ("dsl", "ok")
    assert row.target == "logs-*,sonda01:logs-*"
    assert env.backend.executed == []


@pytest.mark.parametrize("state", ["ok", "unknown"])
async def test_auto_with_working_or_unproven_esql_never_uses_dsl(
    make_env: Callable[..., Awaitable[Env]], state: str
) -> None:
    env = await make_env()
    await env.set_clusters(esql=state)
    ctx, tools = await env.worker()
    out = await tools["find_events"].handler(blocked_events())
    assert "status: ok" in out
    assert env.backend.sent()[1] == 0
    assert len(env.backend.executed) == 1 and env.backend.executed[0].text.startswith(
        "FROM sonda01:logs-* |"
    )
    (row,) = await env.ledger(ctx)
    assert (row.language, row.status) == ("esql", "ok")


async def test_stale_discovery_retries_on_search_and_remembers_it(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env()  # discovery saw ES|QL working ...
    env.backend.esql_blocked_remotes = {"sonda01"}  # ... and then the licence changed
    ctx, tools = await env.worker()
    out = await tools["find_events"].handler(blocked_events())
    assert "status: ok" in out and "REJECTED" not in out
    rows = await env.ledger(ctx)
    assert langs(rows) == [("esql", "rejected_validation"), ("dsl", "ok")]
    assert rows[0].reject_reason and "Enterprise license" in rows[0].reject_reason
    assert len(env.backend.esql_validated) == 1 and env.backend.executed == []

    await tools["find_events"].handler(
        EventsArgs(dataset=ZEEK, group_by=["destination.ip"], clusters=["sonda01"])
    )
    rows = await env.ledger(ctx)
    assert langs(rows) == [("esql", "rejected_validation"), ("dsl", "ok"), ("dsl", "ok")]
    assert len(env.backend.esql_validated) == 1  # no second ES|QL attempt in this context
    assert len(env.backend.dsl_executed) == 2


async def test_remote_query_search_forces_dsl_even_when_esql_works(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env()
    env.deps.settings.siem.elastic.remote_query = "search"
    ctx, tools = await env.worker()
    await tools["find_events"].handler(blocked_events())
    assert env.backend.sent()[0] == 0
    (row,) = await env.ledger(ctx)
    assert (row.language, row.status) == ("dsl", "ok")


async def test_remote_query_esql_never_uses_dsl_even_when_blocked(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(blocked=True)
    env.deps.settings.siem.elastic.remote_query = "esql"
    ctx, tools = await env.worker()
    out = await tools["find_events"].handler(blocked_events())
    assert "REJECTED" in out and "Enterprise license" in out
    assert env.backend.sent()[1] == 0
    assert langs(await env.ledger(ctx)) == [("esql", "rejected_validation")]  # and no retry


@pytest.mark.parametrize("mode", ["auto", "esql", "search"])
@pytest.mark.parametrize("scope", ["local-only scope", "(local) cluster"])
async def test_local_targets_always_use_esql(
    make_env: Callable[..., Awaitable[Env]], mode: str, scope: str
) -> None:
    if scope == "local-only scope":
        env = await make_env(blocked=True, patterns=("logs-*",))
        args = EventsArgs(dataset=ZEEK, group_by=["source.ip"])
    else:
        env = await make_env(blocked=True)
        args = EventsArgs(dataset=ZEEK, group_by=["source.ip"], clusters=["(local)"])
    env.deps.settings.siem.elastic.remote_query = mode  # type: ignore[assignment]
    ctx, tools = await env.worker()
    out = await tools["find_events"].handler(args)
    assert "status: ok" in out
    assert env.backend.sent()[1] == 0
    (row,) = await env.ledger(ctx)
    assert (row.language, row.status) == ("esql", "ok")
    assert row.query_text.startswith("FROM logs-* |")


async def test_backend_without_dsl_keeps_the_old_behaviour(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(blocked=True, backend_cls=MemorySiemBackend)
    ctx, tools = await env.worker()
    out = await tools["find_events"].handler(blocked_events())  # no crash, no exception
    assert "REJECTED" in out and "licence limit" in out
    assert env.backend.executed == []
    assert langs(await env.ledger(ctx)) == [("esql", "rejected_validation")]


# ------------------------------------------------------------------ 7-8: raw ES|QL, where


async def test_esql_query_on_a_blocked_remote_is_refused_before_the_backend(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(blocked=True)
    ctx, tools = await env.worker()
    for text in ("FROM sonda01:logs-* | LIMIT 1", "FROM logs-*, sonda01:logs-* | LIMIT 1"):
        with pytest.raises(ToolError, match="find_events"):
            await tools["esql_query"].handler(EsqlArgs(query=text))
    assert await env.ledger(ctx) == [] and env.backend.sent() == (0, 0)

    out = await tools["esql_query"].handler(EsqlArgs(query="FROM logs-* | STATS n = COUNT(*)"))
    assert "status: ok" in out
    (row,) = await env.ledger(ctx)
    assert (row.language, row.status) == ("esql", "ok")
    assert env.backend.sent()[1] == 0


async def test_beacon_stats_where_is_refused_on_blocked_remote_and_plain_call_uses_dsl(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(blocked=True)
    ctx, tools = await env.worker()
    with pytest.raises(ToolError, match="`where`"):
        await tools["beacon_stats"].handler(
            BeaconArgs(dataset=ZEEK, where="destination.port == 443")
        )
    assert await env.ledger(ctx) == [] and env.backend.sent() == (0, 0)

    out = await tools["beacon_stats"].handler(BeaconArgs(dataset=ZEEK))
    assert "203.0.113.99" in out  # the beacon of the local sample is found over DSL rows
    (row,) = await env.ledger(ctx)
    assert (row.language, row.status) == ("dsl", "ok")
    request = env.backend.dsl_executed[0]
    cap = env.operation.scope.limits.max_rows_analytics
    search = envelope_of(request)["search"]
    assert {"exists": {"field": "source.ip"}} in filter_clauses(request)
    assert {"exists": {"field": "destination.ip"}} in filter_clauses(request)
    assert search["sort"] == [{"@timestamp": "asc"}]
    assert search["size"] == cap and request.max_rows == cap
    assert "buckets" not in envelope_of(request)


# ------------------------------------------------------------------ 9: every structured tool

TOOL_CASES: list[tuple[str, Any, str]] = [
    ("dns_stats", DnsArgs(dataset=DNS), "groups"),
    ("long_connections", LongConnArgs(dataset=ZEEK, min_seconds=600), "rows"),
    (
        "timeline_around",
        TimelineArgs(host="ws-01", timestamp=ts(1), window_minutes=5),
        "rows",
    ),
    ("process_tree", ProcessTreeArgs(entity_id="e1"), "rows"),
    (
        "first_seen",
        FirstSeenArgs(dataset=ZEEK, field="destination.ip", value="203.0.113.9"),
        "stats",
    ),
]


@pytest.mark.parametrize(("tool", "args", "shape"), TOOL_CASES, ids=[c[0] for c in TOOL_CASES])
async def test_structured_tools_run_on_the_search_path(
    make_env: Callable[..., Awaitable[Env]], tool: str, args: Any, shape: str
) -> None:
    env = await make_env(blocked=True)
    ctx, tools = await env.worker()
    out = await tools[tool].handler(args)
    assert "REJECTED" not in out
    assert env.backend.sent()[0] == 0 and len(env.backend.dsl_executed) == 1
    (row,) = await env.ledger(ctx)
    assert (row.language, row.status) == ("dsl", "ok")
    request = env.backend.dsl_executed[0]
    info = dsl_inspect.inspect(request.text)
    assert info.shape == shape
    targets = [t.strip() for t in (request.target or "").split(",")]
    existing = set(await env.backend.field_caps(targets))
    assert info.referenced_fields <= existing
    assert (shape == "groups") == ("buckets" in envelope_of(request))


async def test_long_connections_notes_nanoseconds_only_on_the_search_path(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    blocked = await make_env(blocked=True)
    _, tools = await blocked.worker()
    out = await tools["long_connections"].handler(LongConnArgs(dataset=ZEEK, min_seconds=600))
    assert "NOTE: event.duration is in nanoseconds" in out
    assert {"range": {"event.duration": {"gte": 600_000_000_000}}} in filter_clauses(
        blocked.backend.dsl_executed[0]
    )
    assert envelope_of(blocked.backend.dsl_executed[0])["search"]["sort"] == [
        {"event.duration": "desc"}
    ]

    working = await make_env()  # same call on ES|QL: no note (the memory engine rejects EVAL,
    _, tools = await working.worker()  # which is irrelevant here: no DSL was used)
    out = await tools["long_connections"].handler(LongConnArgs(dataset=ZEEK, min_seconds=600))
    assert "NOTE" not in out and working.backend.sent()[1] == 0


async def test_timeline_around_keeps_its_time_window_on_the_search_path(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(blocked=True)
    ctx, tools = await env.worker()
    await tools["timeline_around"].handler(
        TimelineArgs(host="ws-01", timestamp=ts(1), window_minutes=5)
    )
    request = env.backend.dsl_executed[0]
    assert request.time_range.end - request.time_range.start == timedelta(minutes=10)
    (row,) = await env.ledger(ctx)
    assert row.hit_count == 5  # the 5 endpoint events of ws-01 between minutes -4 and 6


async def test_process_tree_envelope_has_a_should_group_over_both_entity_fields(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(blocked=True)
    ctx, tools = await env.worker()
    await tools["process_tree"].handler(ProcessTreeArgs(entity_id="e1"))
    groups = [c["bool"] for c in filter_clauses(env.backend.dsl_executed[0]) if "bool" in c]
    (group,) = [g for g in groups if "should" in g]
    assert group["minimum_should_match"] == 1
    assert {next(iter(c["term"])) for c in group["should"]} == {
        "process.entity_id",
        "process.parent.entity_id",
    }
    (row,) = await env.ledger(ctx)
    assert row.hit_count == 2  # e1 itself and its child e2, not the unrelated e9


async def test_first_seen_returns_the_stats_row(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(blocked=True)
    ctx, tools = await env.worker()
    await tools["first_seen"].handler(
        FirstSeenArgs(dataset=ZEEK, field="destination.ip", value="203.0.113.9")
    )
    (row,) = await env.ledger(ctx)
    assert row.evidence_ref is not None
    columns, rows = env.deps.query.load_rows(row.evidence_ref)
    assert columns == ["first_seen", "last_seen", "count"]
    assert rows == [[ts(0), ts(5), 6]]


# ------------------------------------------------------------------ 10: pivot


FLOW = {
    "source_ip": "10.9.0.5",
    "source_port": 51003,
    "destination_ip": "203.0.113.9",
    "destination_port": 443,
}


async def test_pivot_falls_back_to_the_five_tuple_when_the_community_id_finds_nothing(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(blocked=True)
    ctx, tools = await env.worker()
    out = await tools["pivot_community_id"].handler(
        PivotArgs(community_id="1:does-not-exist", **FLOW)
    )
    assert env.backend.sent()[0] == 0
    assert langs(await env.ledger(ctx)) == [("dsl", "ok"), ("dsl", "ok")]
    first, second = env.backend.dsl_executed
    assert {"term": {"network.community_id": {"value": "1:does-not-exist"}}} in filter_clauses(
        first
    )
    tuple_filters = [c for c in filter_clauses(second) if "event.dataset" not in json.dumps(c)]
    assert {next(iter(c["term"])) for c in tuple_filters} == {
        "source.ip",
        "destination.ip",
        "source.port",
        "destination.port",
    }
    assert "correlated log events: 1" in out and "51003" in out


async def test_pivot_sends_no_second_query_when_the_community_id_matches(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(blocked=True)
    ctx, tools = await env.worker()
    out = await tools["pivot_community_id"].handler(PivotArgs(community_id="1:rem3", **FLOW))
    assert langs(await env.ledger(ctx)) == [("dsl", "ok")]
    assert len(env.backend.dsl_executed) == 1
    assert "correlated log events: 1" in out


# ------------------------------------------------------------------ 11: find_fields


async def test_find_fields_on_a_blocked_remote_lists_without_querying(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(blocked=True)
    ctx, tools = await env.worker()
    args = FindFieldsArgs(contains="destination", dataset="zeek.never_sampled")
    out = await tools["find_fields"].handler(args)
    assert "destination.ip" in out and "population unknown" in out
    assert await env.ledger(ctx) == [] and env.backend.sent() == (0, 0)

    working = await make_env()  # control: with ES|QL the same call counts values per field
    wctx, wtools = await working.worker()
    out = await wtools["find_fields"].handler(args)
    assert "population unknown" not in out and "EMPTY" in out
    assert langs(await working.ledger(wctx)) == [("esql", "ok")]


# ------------------------------------------------------------------ 12: discovery


async def test_discovery_stores_search_state_per_alias_with_bounded_concurrency(
    sessions: SessionFactory, make_env: Callable[..., Awaitable[Env]]
) -> None:
    aliases = [f"sonda{i:02d}" for i in range(1, 13)]
    blocked = set(aliases[::2])
    op = Operation(
        id=uuid.uuid4(),
        name="op-twelve",
        classification="JAWNE",
        scope=make_scope(index_patterns=["logs-*", "sonda*:logs-*"]),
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
    backend = SearchBackend(search_indices(), remotes=[sonda(a) for a in aliases])
    backend.esql_blocked_remotes = blocked
    summary = await run_discovery(sessions, backend, op, actor=SYSTEM)

    async with sessions() as session:
        nodes = await store.nodes(session, graph=Graph.ENV, scope=str(op.id), kind="remote_cluster")
    stored = {str(n.props["alias"]): n.props for n in nodes}
    assert set(stored) == set(aliases)
    for alias in aliases:
        assert stored[alias]["search"] == "ok"
        assert stored[alias]["esql"] == ("blocked" if alias in blocked else "ok")
    assert set(summary.esql_blocked_clusters) == blocked
    for alias in blocked:
        assert any(
            alias in w and "the structured tools use the search path" in w for w in summary.warnings
        )
    assert not any("not confirmed" in w for w in summary.warnings)
    assert 1 < backend.max_inflight <= PROBE_CONCURRENCY
    assert len(backend.dsl_validated) == len(aliases)


# ------------------------------------------------------------------ 13: refutation rule


async def _refute_after_a_query(env: Env) -> tuple[uuid.UUID, str]:
    hunt = env.deps.hunt
    mission = await hunt.create_mission(env.operation, title="t", input_text="x", actor=ANALYST)
    hyp_id, _ = await hunt.add_hypothesis(
        mission.id, statement="If X then Y", technique_ids=[], data_sources=[ZEEK], actor=ANALYST
    )
    intent_id = await hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="d", profile="network", actor=ANALYST
    )
    ctx = WorkerContext(env.deps, env.operation, mission.id, intent_id)
    outcome = await ctx.esql("FROM logs-*, sonda01:logs-* | STATS n = COUNT(*)")
    await hunt.record_observation(
        mission.id,
        intent_id=intent_id,
        text="looked",
        ledger_ref=short(outcome.ledger_id),
        stance="refutes",
        actor=ANALYST,
    )  # type: ignore[arg-type]
    await hunt.finish_intent(mission.id, intent_id, "done", failed=False, actor=ANALYST)
    return mission.id, short(hyp_id)


async def _only_on_sonda01(env: Env, search: str) -> None:
    """The dataset lives only on sonda01, where ES|QL is blocked and search is ``search``."""
    async with env.sessions() as session, session.begin():
        for node in await store.nodes(
            session, graph=Graph.ENV, scope=str(env.operation.id), kind="data_source"
        ):
            if node.dedup_key == ZEEK:
                await store.set_props(
                    session,
                    node,
                    DataSource.model_validate(node.props | {"clusters": {"sonda01": 6}}),
                )
    await env.set_clusters(esql="blocked", search=search)


async def test_blocked_esql_with_working_search_is_not_a_visibility_gap(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env()
    await _only_on_sonda01(env, "ok")
    mission_id, ref = await _refute_after_a_query(env)
    verdict = await env.deps.hunt.conclude_hypothesis(
        mission_id, ref, "refuted", "nothing", ANALYST
    )
    assert "refuted" in verdict


async def test_blocked_esql_with_unconfirmed_search_still_blocks_refuted(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env()
    await _only_on_sonda01(env, "unknown")
    mission_id, ref = await _refute_after_a_query(env)
    with pytest.raises(HuntError, match=r"cannot conclude refuted:.*sonda01.*ES\|QL"):
        await env.deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)
    await env.deps.hunt.conclude_hypothesis(mission_id, ref, "inconclusive", "blind", ANALYST)
    gaps = [g.props for g in (await env.deps.hunt.snapshot(mission_id)).of("gap")]
    assert gaps[0]["missing"] == "sensor_visibility" and gaps[0]["subject"] == "sonda01"
