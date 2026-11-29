"""The consumers that used to talk only to the primary source - IOC sweep, DCO baseline,
detection engineering and review, emulation verification, Kibana publication - are source-aware
and path-aware (ADR-013, ADR-015).

The rule under test: one request goes to one source; numbers of two sources are never one number;
a source that could not be asked is reported. Assertions look at the ledger (``source``,
``language``, ``target``, text) and at what reached each backend double.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from ogar.actuator import detections as actions
from ogar.actuator.service import Actuator
from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.attack.stix_loader import load_bundle
from ogar.backends.base import UniqueValue
from ogar.backends.elastic.actuator import KibanaRuleWriter
from ogar.backends.memory import MemoryNetworkBackend
from ogar.config import ResolvedEnvironment, Settings
from ogar.cti.sweep import SEARCH_BATCH, sweep
from ogar.db.models import QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.dco import baseline as baseline_mod
from ogar.dco.baseline import compute_baseline, diff, diff_notes
from ogar.detection import review as detection_review
from ogar.detection.engineer import DetectionError, engineer_detection
from ogar.detection.models import ElasticRuleSpec
from ogar.detection.publish import PublishError, request_publication
from ogar.discovery.job import run_discovery_sources
from ogar.domain.models import SYSTEM, Limits, Operation, TimeRange
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.graphs import store
from ogar.graphs.kinds import GLOBAL_SCOPE, Baseline, Graph, Ioc, KeyTerrain
from ogar.hunt.service import HuntService, short
from ogar.llm.client import LLMResponse, ScriptedLLM, call
from ogar.services.network import NetworkService
from ogar.services.query import QueryService, SourceError
from tests.conftest import ANALYST, T0, add_operation, make_scope, ts
from tests.helpers import BUNDLE, C2, scripted_team
from tests.unit.test_search_path import SearchBackend, search_indices, sonda

Doc = dict[str, Any]
PRIMARY_ONLY_ENV = {"prod": ResolvedEnvironment("prod", ("central",), "central")}
ALL_ENV = {"prod": ResolvedEnvironment("prod", ("central", "sonda", "ghost"), "central")}
WINDOW = TimeRange(start=T0, end=T0 + timedelta(minutes=5))
SEP = "\x01"  # joins the values of a multi-valued field for LIKE
DNS_JOINED = f'TO_LOWER(MV_CONCAT(dns.question.name, "{SEP}"))'
SONDA_ONLY_IP = "198.51.100.50"
CENTRAL_ONLY_IP = "198.51.100.9"


def sonda_indices() -> dict[str, list[Doc]]:
    """The second source: its own dataset names (so the dataset picks one holder), flows to
    198.51.100.50 and to the C2 address, and DNS under evil.test."""
    flows = [
        {
            "@timestamp": ts(i),
            "event.dataset": "sonda.flows",
            "source.ip": "10.7.0.9",
            "destination.ip": SONDA_ONLY_IP if i < 12 else C2,
            "destination.port": 8443 if i < 12 else 443,
            "network.community_id": f"1:s{i}",
        }
        for i in range(17)
    ]
    dns = [
        {
            "@timestamp": ts(i),
            "event.dataset": "sonda.dns",
            "source.ip": "10.7.0.9",
            "dns.question.name": f"h{i}.evil.test",
            "dns.question.registered_domain": "evil.test",
        }
        for i in range(4)
    ]
    return {"filebeat-sonda-conn": flows, "filebeat-sonda-dns": dns}


def central_indices(local_dns: bool = False) -> dict[str, list[Doc]]:
    idx = search_indices()
    if local_dns:
        idx["logs-zeek.dns-default"] = [
            {
                "@timestamp": ts(i),
                "event.dataset": "zeek.dns",
                "event.module": "zeek",
                "source.ip": "10.0.0.5",
                "dns.question.name": f"h{i}.example.test",
            }
            for i in range(3)
        ]
    return idx


class SweepNet(MemoryNetworkBackend):
    """Arkime double: ``hits`` maps a counted field to {value: count}; remembers every call."""

    def __init__(self, name: str, hits: dict[str, dict[str, int]]) -> None:
        super().__init__([])
        self.arkime_name = name
        self.hits = hits
        self.calls: list[tuple[str, str]] = []

    async def fields(self) -> dict[str, Any]:
        from ogar.backends.base import FieldInfo

        names = ["ip", "ip.dst", "ip.src", "host", "host.dns", "host.http"]
        return {n: FieldInfo(name=n, types=("keyword",)) for n in names}

    async def unique(
        self, field: str, expression: str, time_range: TimeRange, limit: int
    ) -> list[UniqueValue]:
        self.calls.append((field, expression))
        wanted = expression.partition("[")[2].rstrip("]").split(",")
        return [
            UniqueValue(value=v, count=n)
            for v, n in self.hits.get(field, {}).items()
            if v in wanted
        ]


@dataclass
class Env:
    deps: Deps
    op: Operation
    backends: dict[str, SearchBackend]
    sessions: SessionFactory
    nets: dict[tuple[str, str | None], SweepNet] = field(default_factory=dict)

    @property
    def central(self) -> SearchBackend:
        return self.backends["central"]

    @property
    def sonda_be(self) -> SearchBackend:
        return self.backends["sonda"]

    async def ledger(self) -> list[QueryLedgerRow]:
        async with self.sessions() as session:
            rows = await session.execute(
                select(QueryLedgerRow)
                .where(QueryLedgerRow.operation_id == self.op.id)
                .order_by(QueryLedgerRow.created_at)
            )
            return list(rows.scalars().all())

    async def queries(self, language: str | None = None) -> list[QueryLedgerRow]:
        return [
            r
            for r in await self.ledger()
            if r.language != "discovery" and (language is None or r.language == language)
        ]

    def reset(self) -> None:
        for backend in self.backends.values():
            backend.reset()
        for net in self.nets.values():
            net.calls.clear()

    async def add_iocs(self, *iocs: Ioc) -> None:
        async with self.sessions() as session, session.begin():
            await store.upsert_nodes(
                session,
                graph=Graph.THREAT,
                scope=GLOBAL_SCOPE,
                kind="ioc",
                items=list(iocs),
                classification="JAWNE",
                actor=ANALYST,
            )


@pytest.fixture
def make_env(sessions: SessionFactory, tmp_path: Path) -> Callable[..., Awaitable[Env]]:
    async def make(
        *,
        second: bool = True,
        remote: bool = True,
        blocked: bool = False,
        local_dns: bool = False,
        nets: dict[tuple[str, str | None], SweepNet] | None = None,
        settings: Settings | None = None,
        scope_extra: dict[str, Any] | None = None,
        environments: dict[str, ResolvedEnvironment] | None = None,
        extra_central: dict[str, list[Doc]] | None = None,
        extra_sonda: dict[str, list[Doc]] | None = None,
    ) -> Env:
        patterns = ["logs-*", *(["sonda01:logs-*"] if remote else [])]
        scope = make_scope(
            **{
                "index_patterns": patterns,
                "sources": {"sonda": ["filebeat-*"]} if second else {},
                "limits": Limits(max_queries_per_intent=60, max_queries_per_mission=120),
                **(scope_extra or {}),
            }
        )
        op = await add_operation(sessions, f"op-{uuid.uuid4().hex[:6]}", scope=scope)
        backends = {
            "central": SearchBackend(
                central_indices(local_dns) | (extra_central or {}),
                remotes=[sonda()] if remote else [],
            )
        }
        if blocked:
            backends["central"].esql_blocked_remotes = {"sonda01"}
        if second:
            backends["sonda"] = SearchBackend(sonda_indices() | (extra_sonda or {}))
        async with sessions() as session, session.begin():
            await load_bundle(session, BUNDLE, classification="JAWNE", actor=SYSTEM)
        await run_discovery_sources(sessions, backends, op, actor=SYSTEM, primary="central")  # type: ignore[arg-type]
        for backend in backends.values():
            backend.reset()
        evidence = FilesystemEvidenceStore(tmp_path / f"ev-{uuid.uuid4().hex[:6]}")
        envs = environments or (ALL_ENV if second else PRIMARY_ONLY_ENV)
        used_nets = nets or {}
        deps = Deps(
            settings=settings or Settings(language="en", api={"auth": "none"}),
            sessions=sessions,
            llm=ScriptedLLM([]),
            hunt=HuntService(sessions),
            query=QueryService(sessions, backends, evidence, "prod", environments=envs),  # type: ignore[arg-type]
            net=NetworkService(sessions, used_nets, evidence, envs) if used_nets else None,  # type: ignore[arg-type]
        )
        return Env(deps, op, backends, sessions, used_nets)

    return make


def texts(rows: list[QueryLedgerRow]) -> list[str]:
    return [r.query_text for r in rows]


def sources_of(rows: list[QueryLedgerRow]) -> list[str | None]:
    return [r.source for r in rows]


# ------------------------------------------------------------------ IOC sweep


STATS = "STATS count = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)"


async def test_sweep_single_source_sends_the_queries_it_always_sent(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    """Texts as HEAD built them (compared with a run of the previous implementation)."""
    env = await make_env(second=False, remote=False, local_dns=True)
    await env.add_iocs(
        Ioc(ioc_type="ipv4", value=C2),
        Ioc(ioc_type="ipv4", value="198.51.100.200"),
        Ioc(ioc_type="domain", value="example.test"),
    )
    result = await sweep(env.deps, env.op, create_leads=False)
    rows = await env.queries()
    assert {r.language for r in rows} == {"esql"} and set(sources_of(rows)) == {"central"}
    assert sorted(texts(rows)) == sorted(
        [
            'FROM logs-* | WHERE (MATCH(source.ip, "198.51.100.200") '
            f'OR MATCH(source.ip, "{C2}")) | {STATS} BY source.ip | SORT count DESC',
            'FROM logs-* | WHERE (MATCH(destination.ip, "198.51.100.200") '
            f'OR MATCH(destination.ip, "{C2}")) | {STATS} BY destination.ip | SORT count DESC',
            'FROM logs-* | WHERE (MATCH(dns.question.name, "example.test") OR '
            f'({DNS_JOINED} LIKE "*.example.test" OR {DNS_JOINED} LIKE "*.example.test{SEP}*")) '
            f"| {STATS} BY dns.question.name | SORT count DESC",
        ]
    )
    assert sorted((s.value, s.count, s.where) for s in result.sightings) == [
        (C2, 30, "siem:destination.ip"),
        ("example.test", 3, "siem:dns.question.name"),
    ]
    assert env.central.sent()[1] == 0  # no search envelope where ES|QL works


async def test_sweep_asks_every_source_on_its_own_and_labels_the_hits(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(remote=False)
    await env.add_iocs(
        Ioc(ioc_type="ipv4", value=C2),  # in both sources
        Ioc(ioc_type="ipv4", value=SONDA_ONLY_IP),
        Ioc(ioc_type="ipv4", value=CENTRAL_ONLY_IP),
    )
    result = await sweep(env.deps, env.op, create_leads=False)
    hits = sorted((s.value, s.count, s.where, s.instance) for s in result.sightings)
    assert hits == sorted(
        [
            (C2, 30, "siem:destination.ip", "siem"),
            (C2, 5, "siem[sonda]:destination.ip", "siem[sonda]"),  # not 35: two sources
            (CENTRAL_ONLY_IP, 5, "siem:destination.ip", "siem"),
            (SONDA_ONLY_IP, 12, "siem[sonda]:destination.ip", "siem[sonda]"),
        ]
    )
    rows = await env.queries("esql")
    by_source = {s: [r for r in rows if r.source == s] for s in ("central", "sonda")}
    assert all(r.query_text.startswith("FROM logs-* |") for r in by_source["central"])
    assert all(r.query_text.startswith("FROM filebeat-* |") for r in by_source["sonda"])
    assert len(by_source["central"]) == len(by_source["sonda"]) == 2  # source.ip + destination.ip
    # each backend only got its own requests
    assert all("filebeat" not in r.text for r in env.central.executed)
    assert all("logs-" not in r.text for r in env.sonda_be.executed)
    # the indicator keeps the total AND where it came from
    async with env.sessions() as session:
        node = await store.find_node(
            session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="ioc", dedup_key=f"ipv4:{C2}"
        )
    assert node is not None and node.props["sightings"] == 35
    assert node.props["sightings_by_instance"] == {"siem": 30, "siem[sonda]": 5}


async def test_sweep_of_a_blocked_remote_goes_through_search_and_still_finds(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(second=False, blocked=True)
    await env.add_iocs(
        Ioc(ioc_type="ipv4", value="203.0.113.9"),  # only on the remote cluster
        Ioc(ioc_type="domain", value="example.test"),
    )
    result = await sweep(env.deps, env.op, create_leads=False)
    rows = await env.queries()
    assert {(r.language, r.status) for r in rows} == {("dsl", "ok")}
    assert all(r.target == "logs-*,sonda01:logs-*" for r in rows)
    assert env.central.sent()[0] == 0 and env.central.executed == []  # ES|QL never sent
    found = {(s.value, s.where): s.count for s in result.sightings}
    assert found[("203.0.113.9", "siem:destination.ip")] == 6
    # sub-domains of the indicator match through the wildcard
    assert found[("example.test", "siem:dns.question.name")] == 12
    assert any(
        '"wildcard"' in r.text and '"*.example.test"' in r.text for r in env.central.dsl_executed
    )


async def test_sweep_batches_fit_the_path_they_are_sent_on(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    many = [Ioc(ioc_type="ipv4", value=f"192.0.2.{n}") for n in range(1, 161)]
    plain = await make_env(second=False, remote=False)
    await plain.add_iocs(*many)
    await sweep(plain.deps, plain.op, create_leads=False)
    rows = await plain.queries("esql")
    # 150 + 10 per field, as before the search path existed
    assert [r.query_text.count('"') // 2 for r in rows] == [150, 10, 150, 10]

    blocked = await make_env(second=False, blocked=True)
    await blocked.add_iocs(*many)
    await sweep(blocked.deps, blocked.op, create_leads=False)
    rows = await blocked.queries("dsl")
    sizes = []
    for r in rows:
        terms = json.loads(r.query_text)["search"]["query"]["bool"]["filter"][0]["terms"]
        sizes.append(len(next(iter(terms.values()))))
    assert sizes == ([SEARCH_BATCH] * 3 + [10]) * 2  # 4 batches x 2 fields
    assert blocked.central.executed == []


async def test_sweep_after_a_licence_refusal_repeats_on_search_and_remembers(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(second=False)  # discovery saw ES|QL working ...
    env.central.esql_blocked_remotes = {"sonda01"}  # ... and then the licence changed
    await env.add_iocs(Ioc(ioc_type="ipv4", value="203.0.113.9"))
    result = await sweep(env.deps, env.op, create_leads=False)
    rows = await env.queries()
    # source.ip: refused once, repeated on search; destination.ip goes straight to search
    assert [(r.language, r.status) for r in rows] == [
        ("esql", "rejected_validation"),
        ("dsl", "ok"),
        ("dsl", "ok"),
    ]
    assert any(s.value == "203.0.113.9" for s in result.sightings)


async def test_sweep_incomplete_answer_is_reported_not_taken_as_absence(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(second=False, blocked=True)
    env.central.remotes[0] = sonda().model_copy(update={"connected": False})
    await env.add_iocs(Ioc(ioc_type="ipv4", value=C2))
    result = await sweep(env.deps, env.op, create_leads=False)
    assert any("INCOMPLETE" in n and "sonda01" in n for n in result.notes)


async def test_sweep_limited_to_a_source_and_out_of_scope_source_is_refused(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(remote=False)
    await env.add_iocs(Ioc(ioc_type="ipv4", value=C2))
    await sweep(env.deps, env.op, create_leads=False, sources=["sonda"])
    assert set(sources_of(await env.queries())) == {"sonda"}
    assert env.central.executed == []
    env.reset()
    with pytest.raises(SourceError, match=r"ghost.*not in the operation scope"):
        await sweep(env.deps, env.op, create_leads=False, sources=["ghost"])
    assert env.central.sent() == (0, 0) and env.sonda_be.sent() == (0, 0)


async def test_sweep_names_a_source_it_could_not_ask(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(
        remote=False, scope_extra={"sources": {"sonda": ["filebeat-*"], "ghost": ["x-*"]}}
    )
    await env.add_iocs(Ioc(ioc_type="ipv4", value=C2))
    result = await sweep(env.deps, env.op, create_leads=False)
    assert any(n.startswith("source ghost: not swept, no backend") for n in result.notes)
    assert {s.where for s in result.sightings} == {
        "siem:destination.ip",
        "siem[sonda]:destination.ip",
    }


async def test_sweep_asks_each_arkime_instance_separately_and_names_it(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    nets = {
        ("central", None): SweepNet("arkime-central", {"ip.dst": {C2: 7}}),
        ("central", "sonda01"): SweepNet("arkime-s1", {"ip.dst": {C2: 3}}),
        ("sonda", None): SweepNet("arkime-sonda", {"ip.dst": {SONDA_ONLY_IP: 4}}),
    }
    env = await make_env(nets=nets)
    await env.add_iocs(Ioc(ioc_type="ipv4", value=C2), Ioc(ioc_type="ipv4", value=SONDA_ONLY_IP))
    result = await sweep(env.deps, env.op, create_leads=False)
    arkime = sorted((s.where, s.value, s.count) for s in result.sightings if "arkime" in s.where)
    assert arkime == [
        ("arkime:ip.dst", C2, 7),
        ("arkime@sonda01:ip.dst", C2, 3),
        ("arkime[sonda]:ip.dst", SONDA_ONLY_IP, 4),
    ]
    # every instance was asked exactly for its own, with its own ledger row
    rows = await env.queries("arkime")
    assert sorted((r.source, r.target) for r in rows) == sorted(
        [("central", "arkime"), ("central", "arkime@sonda01"), ("sonda", "arkime")] * 2
    )  # ip.dst and ip.src
    for net in nets.values():
        assert {f for f, _ in net.calls} == {"ip.dst", "ip.src"}
    async with env.sessions() as session:
        node = await store.find_node(
            session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="ioc", dedup_key=f"ipv4:{C2}"
        )
    assert node is not None
    assert node.props["sightings_by_instance"]["arkime"] == 7
    assert node.props["sightings_by_instance"]["arkime@sonda01"] == 3


async def test_sweep_says_which_in_scope_cluster_has_no_arkime(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    nets = {("central", None): SweepNet("arkime-central", {})}
    # a second remote cluster that nobody gave an Arkime, while another does have one
    nets[("central", "sonda01")] = SweepNet("arkime-s1", {})
    env = await make_env(second=False, nets=nets, scope_extra={})
    env.op.scope.index_patterns.append("edge02:logs-*")
    async with env.sessions() as session, session.begin():
        from ogar.graphs.kinds import RemoteCluster

        await store.upsert_node(
            session,
            graph=Graph.ENV,
            scope=str(env.op.id),
            kind="remote_cluster",
            props=RemoteCluster(alias="edge02", connected=True, skip_unavailable=True),
            classification="JAWNE",
            actor=SYSTEM,
        )
    await env.add_iocs(Ioc(ioc_type="ipv4", value=C2))
    result = await sweep(env.deps, env.op, create_leads=False)
    assert any("no Arkime for cluster(s) edge02" in n for n in result.notes)


# ------------------------------------------------------------------ DCO baseline


async def stored_baseline(env: Env, label: str) -> dict[str, Any]:
    async with env.sessions() as session:
        node = await store.find_node(
            session,
            graph=Graph.ENV,
            scope=str(env.op.id),
            kind="baseline",
            dedup_key=label.lower(),
        )
    assert node is not None
    return dict(node.props)


async def test_baseline_single_source_is_what_it_was_and_stores_the_old_shape(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(second=False, remote=False)
    result = await compute_baseline(env.deps, env.op, label="Reference", window=WINDOW)
    rows = await env.queries()
    assert [(r.language, r.source) for r in rows] == [("esql", "central")] * 2
    assert texts(rows) == [
        "FROM logs-* | WHERE source.ip IS NOT NULL | STATS count = COUNT(*) BY source.ip "
        "| SORT count DESC | LIMIT 200",
        "FROM logs-* | WHERE destination.ip IS NOT NULL | STATS count = COUNT(*) BY "
        "destination.ip | SORT count DESC | LIMIT 200",
    ]
    assert set(result.sections) == {"top_talkers", "destinations"}
    assert result.by_source == {} and result.source is None
    props = await stored_baseline(env, "Reference")
    # the stored JSON of a single-source operation has no trace of the new fields
    assert set(props) == {
        "label", "window_from", "window_to", "computed_at", "sections", "skipped", "ledger_ids",
    }  # fmt: skip
    # a row stored before sources existed loads, and is a baseline of the primary source
    assert Baseline.model_validate(props).by_source == {}


async def test_baseline_of_several_sources_keeps_each_sources_numbers_apart(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(remote=False)
    result = await compute_baseline(env.deps, env.op, label="Reference", window=WINDOW)
    # top level = the primary source only
    assert result.source == "central"
    top = dict(result.sections["top_talkers"])
    assert "10.0.0.5" in top and "10.7.0.9" not in top
    # the other source has its own, same shape
    part = result.by_source["sonda"]
    assert dict(part.sections["top_talkers"]) == {"10.7.0.9": 9}
    assert part.ledger_ids and set(part.ledger_ids).isdisjoint(result.ledger_ids)
    rows = await env.queries()
    assert {r.source for r in rows} == {"central", "sonda"}
    assert all(
        r.query_text.startswith("FROM logs-* |" if r.source == "central" else "FROM filebeat-* |")
        for r in rows
    )
    assert env.central.executed and all("filebeat" not in r.text for r in env.central.executed)
    assert all("logs-" not in r.text for r in env.sonda_be.executed)
    stored = Baseline.model_validate(await stored_baseline(env, "Reference"))
    assert stored.by_source["sonda"].sections == part.sections


async def test_baseline_limited_to_one_source_and_out_of_scope_source_is_refused(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(remote=False)
    only = await compute_baseline(env.deps, env.op, label="s", window=WINDOW, sources=["sonda"])
    assert only.sections == {} and set(only.by_source) == {"sonda"}
    assert env.central.sent() == (0, 0)
    with pytest.raises(SourceError, match=r"ghost.*not in the operation scope"):
        await compute_baseline(env.deps, env.op, label="x", window=WINDOW, sources=["ghost"])


async def test_baseline_names_a_source_it_could_not_ask(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(
        remote=False, scope_extra={"sources": {"sonda": ["filebeat-*"], "ghost": ["x-*"]}}
    )
    result = await compute_baseline(env.deps, env.op, label="r", window=WINDOW)
    assert result.skipped["source:ghost"] == "no backend on this instance"
    assert "sonda" in result.by_source and "ghost" not in result.by_source


async def test_baseline_of_a_blocked_remote_uses_search_with_the_same_numbers(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    works = await make_env(second=False)
    blocked = await make_env(second=False, blocked=True)
    reference = await compute_baseline(works.deps, works.op, label="r", window=WINDOW)
    result = await compute_baseline(blocked.deps, blocked.op, label="r", window=WINDOW)
    assert {r.language for r in await works.queries()} == {"esql"}
    rows = await blocked.queries()
    assert {(r.language, r.status) for r in rows} == {("dsl", "ok")}
    assert blocked.central.executed == []  # no ES|QL request at all
    assert set(result.sections) == set(reference.sections) == {"top_talkers", "destinations"}
    for name in result.sections:
        assert dict(result.sections[name]) == dict(reference.sections[name])


async def test_baseline_section_that_needs_esql_is_skipped_where_esql_is_blocked(
    make_env: Callable[..., Awaitable[Env]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delitem(baseline_mod.QUERIES, "top_talkers")  # now an ES|QL-only section
    blocked = await make_env(second=False, blocked=True)
    result = await compute_baseline(blocked.deps, blocked.op, label="r", window=WINDOW)
    assert result.skipped["top_talkers"] == "needs ES|QL, not available on sonda01"
    assert "top_talkers" not in result.sections and "destinations" in result.sections
    assert all(r.language == "dsl" for r in await blocked.queries())  # not even attempted
    works = await make_env(second=False)
    ok = await compute_baseline(works.deps, works.op, label="r", window=WINDOW)
    assert "top_talkers" in ok.sections and "top_talkers" not in ok.skipped


def test_diff_compares_a_source_with_itself_and_says_what_it_could_not_compare() -> None:
    def base(label: str, central: int, sonda: int, extra: bool = False) -> Baseline:
        b = Baseline.model_validate(
            {
                "label": label,
                "window_from": "a",
                "window_to": "b",
                "computed_at": "c",
                "sections": {"destinations": [("198.51.100.9", central)]},
                "by_source": {"sonda": {"sections": {"destinations": [("198.51.100.9", sonda)]}}},
                "source": "central",
            }
        )
        if extra:
            b.by_source["edge"] = b.by_source["sonda"]
        return b

    found = diff(base("ref", 10, 10), base("cur", 11, 200, extra=True), [KeyTerrain(name="x")])
    # only sonda's volume grew; the central number (11) and sonda's (200) are never compared
    assert [(a.source, a.kind, a.baseline_count, a.count) for a in found] == [
        ("sonda", "volume", 10, 200)
    ]
    assert "[source: sonda]" in found[0].describe()
    assert diff_notes(base("ref", 1, 1), base("cur", 1, 1, extra=True)) == [
        "source edge: only in the current baseline, nothing to compare with"
    ]


# ------------------------------------------------------------------ detection engineering

GIVE_UP = [LLMResponse(content="giving up")] * 4
SONDA_QUERY = (
    f'FROM filebeat-* METADATA _id, _index, _version | WHERE destination.ip == "{C2}" '
    "| KEEP _id, _index, _version, @timestamp, source.ip, destination.ip"
)


def rule(query: str, language: str = "esql", name: str = "Beaconing to the C2") -> dict[str, Any]:
    return ElasticRuleSpec(
        name=name,
        description="Periodic outbound connections",
        language=language,  # type: ignore[arg-type]
        query=query,
        severity="high",
        technique_ids=["T1059"],
        false_positives=["updaters"],
        triage_steps=["Check the process", "Check the destination", "Pull the PCAP"],
        evasion_variants=["a renamed binary"],
    ).model_dump()


async def make_finding(env: Env) -> tuple[uuid.UUID, str]:
    """A real finding from a scripted mission (hunting on the primary source)."""
    deps = env.deps
    deps.llm = scripted_team()
    deps.settings.engine.planner_debounce_s = 0.0
    mission = await deps.hunt.create_mission(env.op, title="C2", input_text="C2", actor=ANALYST)
    await roles.run_intake(deps, env.op, mission.id)
    await run_mission(deps, env.op, mission.id)
    (finding,) = (await deps.hunt.snapshot(mission.id)).of("finding")
    env.reset()  # what the hunt asked is not the subject of these tests
    return mission.id, short(finding.id)


def engineer_rows(rows: list[QueryLedgerRow]) -> list[QueryLedgerRow]:
    return [r for r in rows if r.actor == "agent:detection_engineer"]


async def test_engineer_for_a_non_primary_source_asks_only_that_source(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(remote=False)
    mission_id, finding = await make_finding(env)
    env.deps.llm = ScriptedLLM([call("propose_elastic_rule", **rule(SONDA_QUERY))])
    node_id, built = await engineer_detection(env.deps, env.op, mission_id, finding, source="sonda")
    assert built.validation.ok and built.backtest.fires_on_attack
    assert built.backtest.total_hits == 5  # the five flows to the C2 address on sonda
    rows = engineer_rows(await env.ledger())
    assert [r.source for r in rows] == ["sonda", "sonda"]  # the probe and the backtest
    assert all(r.query_text.startswith("FROM filebeat-* METADATA _id") for r in rows)
    assert env.central.sent() == (0, 0)  # nothing went to the primary source
    # the rule is written against the source's own patterns and remembers where it belongs
    cand = (await env.deps.hunt.snapshot(mission_id)).of("detection_candidate")[0]
    assert cand.id == node_id and cand.props["source"] == "sonda"
    prompt = env.deps.llm.calls[0][1][1]["content"]  # type: ignore[attr-defined]
    assert "RULE SOURCE: sonda (index patterns: filebeat-*)" in prompt
    assert "QUERY TEMPLATE: FROM filebeat-* METADATA _id, _index, _version" in prompt
    # the primary-source rule of the same query is rejected by the scope guard on its source
    env.deps.llm = ScriptedLLM([call("propose_elastic_rule", **rule(SONDA_QUERY)), *GIVE_UP])
    with pytest.raises(DetectionError, match="no valid rule"):
        await engineer_detection(env.deps, env.op, mission_id, finding)  # default = central
    last = engineer_rows(await env.ledger())[-1]
    assert (last.source, last.status) == ("central", "rejected_scope")


async def test_engineer_default_source_is_the_primary_and_single_source_prompt_is_unchanged(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(second=False, remote=False)
    mission_id, finding = await make_finding(env)
    good = rule(
        f'FROM logs-* METADATA _id, _index, _version | WHERE destination.ip == "{C2}" '
        "| KEEP _id, _index, _version, @timestamp, destination.ip"
    )
    env.deps.llm = ScriptedLLM([call("propose_elastic_rule", **good)])
    await engineer_detection(env.deps, env.op, mission_id, finding)
    cand = (await env.deps.hunt.snapshot(mission_id)).of("detection_candidate")[0]
    assert cand.props["source"] == "central"
    assert [r.source for r in engineer_rows(await env.ledger())] == ["central", "central"]
    prompt = env.deps.llm.calls[0][1][1]["content"]  # type: ignore[attr-defined]
    assert "RULE SOURCE" not in prompt and "RULE LANGUAGE" not in prompt
    assert "QUERY TEMPLATE: FROM logs-* METADATA _id, _index, _version" in prompt


async def test_engineer_refuses_a_source_outside_the_scope_before_anything_happens(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(remote=False)
    mission_id, finding = await make_finding(env)
    llm = ScriptedLLM([])
    env.deps.llm = llm
    for name in ("ghost", "lab-only"):
        with pytest.raises(DetectionError, match="not in the operation scope"):
            await engineer_detection(env.deps, env.op, mission_id, finding, source=name)
    assert llm.calls == [] and env.central.sent() == (0, 0) and env.sonda_be.sent() == (0, 0)
    assert engineer_rows(await env.ledger()) == []


async def test_esql_rule_for_targets_with_a_blocked_remote_is_refused_before_the_probe(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(second=False, blocked=True)
    mission_id, finding = await make_finding(env)
    eql = rule(f'network where destination.ip == "{C2}"', language="eql")
    llm = ScriptedLLM(
        [
            call(
                "propose_elastic_rule",
                **rule(f'FROM logs-*,sonda01:logs-* | WHERE destination.ip == "{C2}"'),
            ),
            call("propose_elastic_rule", **eql),
            *GIVE_UP,
        ]
    )
    env.deps.llm = llm
    with pytest.raises(DetectionError, match="no valid rule"):
        await engineer_detection(env.deps, env.op, mission_id, finding)
    # the engineer was told, in the context built by code ...
    prompt = llm.calls[0][1][1]["content"]
    assert "RULE LANGUAGE: write the rule in EQL" in prompt and "sonda01" in prompt
    assert "QUERY TEMPLATE" not in prompt  # no ES|QL template for a language it must not use
    # ... the ES|QL proposal was refused with the reason, without any request to the SIEM ...
    feedback = [m["content"] for m in llm.calls[1][1] if m["role"] == "tool"]
    assert "ES|QL cross-cluster search is blocked by the licence" in feedback[0]
    assert "language=eql" in feedback[0]
    rows = engineer_rows(await env.ledger())
    assert [r.language for r in rows] == ["eql"]  # only the EQL rule reached the guard
    assert rows[0].target == "logs-*,sonda01:logs-*" and rows[0].source == "central"
    assert env.central.sent()[0] == 0  # and no ES|QL request at all


async def test_esql_rule_is_not_refused_where_esql_works(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(second=False)  # remote cluster in scope, ES|QL fine there
    mission_id, finding = await make_finding(env)
    good = rule(
        f"FROM logs-*,sonda01:logs-* METADATA _id, _index, _version "
        f'| WHERE destination.ip == "{C2}" '
        "| KEEP _id, _index, _version, @timestamp, destination.ip"
    )
    env.deps.llm = ScriptedLLM([call("propose_elastic_rule", **good)])
    _, built = await engineer_detection(env.deps, env.op, mission_id, finding)
    assert built.kind == "elastic"
    assert "RULE LANGUAGE" not in env.deps.llm.calls[0][1][1]["content"]  # type: ignore[attr-defined]


# ------------------------------------------------------------------ review and emulation


async def add_candidate(
    env: Env, mission_id: uuid.UUID | None = None, **props: Any
) -> tuple[uuid.UUID, uuid.UUID]:
    from ogar.graphs.kinds import DetectionCandidate

    if mission_id is None:
        mission = await env.deps.hunt.create_mission(
            env.op, title="m", input_text="x", actor=ANALYST
        )
        mission_id = mission.id
    base: dict[str, Any] = {
        "uid": uuid.uuid4().hex,
        "finding_id": "none",
        "title": "Rule A",
        "kind": "elastic",
    }
    async with env.sessions() as session, session.begin():
        node_id = await store.upsert_node(
            session,
            graph=Graph.HUNT,
            scope=str(mission_id),
            kind="detection_candidate",
            props=DetectionCandidate(**(base | props)),
            classification="JAWNE",
            actor=ANALYST,
            mission_id=mission_id,
        )
    return mission_id, node_id


def alerts(name: str, n: int, field: str = "kibana.alert.rule.name") -> list[Doc]:
    return [{"@timestamp": ts(i), "event.dataset": "alerts", field: name} for i in range(n)]


async def test_review_counts_alerts_per_source_and_names_a_non_primary_source(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(
        remote=False,
        extra_central={"logs-alerts-default": alerts("Rule A", 2)},
        extra_sonda={"filebeat-alerts": alerts("Rule A", 7) + alerts("Rule B", 1)},
    )
    mission_id, _ = await add_candidate(env)  # no source: an old row = primary
    await add_candidate(env, mission_id, title="Rule A", source="sonda")
    summary = await detection_review.review(env.deps, env.op)
    by_source = {r.source: r.alerts for r in summary.rules}
    # the same rule name on two sources: two counts, never 9
    assert by_source == {None: 2, "sonda": 7}
    assert summary.indicators["alerts_visible"] is True
    assert summary.indicators["alerts_visible_by_source"] == {"central": True, "sonda": True}
    asked = [(r.source, r.query_text) for r in await env.queries()]
    assert sorted(s for s, _ in asked) == ["central", "sonda"]
    assert all(t.startswith("FROM filebeat-* |") for s, t in asked if s == "sonda")


async def test_review_of_a_single_source_asks_one_query_as_before(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(
        second=False, remote=False, extra_central={"logs-alerts-default": alerts("Rule A", 2)}
    )
    await add_candidate(env)
    summary = await detection_review.review(env.deps, env.op)
    assert [(r.source, r.alerts) for r in summary.rules] == [(None, 2)]
    assert "alerts_visible_by_source" not in summary.indicators
    (row,) = await env.queries()
    assert row.query_text == (
        "FROM logs-* | WHERE kibana.alert.rule.name IS NOT NULL "
        "| STATS count = COUNT(*) BY kibana.alert.rule.name | SORT count DESC"
    )
    assert row.language == "esql"


async def test_review_alert_counts_use_search_where_esql_is_blocked(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env = await make_env(
        second=False, blocked=True, extra_central={"logs-alerts-default": alerts("Rule A", 2)}
    )
    await add_candidate(env)
    summary = await detection_review.review(env.deps, env.op)
    assert summary.rules[0].alerts == 2
    (row,) = await env.queries()
    assert (row.language, row.status) == ("dsl", "ok")
    assert env.central.executed == []


async def verify_setup(env: Env, mission_id: uuid.UUID, node_id: uuid.UUID, query: str) -> Any:
    """An executed emulation action for a candidate whose rule carries ``query``."""
    from ogar.db.models import ActionRequestRow
    from ogar.evidence import store as evidence

    async with env.sessions() as session, session.begin():
        sha = await evidence.register(
            session,
            env.deps.query.store,
            json.dumps({"language": "esql", "query": query}).encode(),
            media_type="application/json",
            classification="JAWNE",
        )
        node = await store.get_node(session, node_id)
        assert node is not None
        props = dict(node.props)
        props["artifact_refs"] = {"kibana_rule.json": sha}
        node.props = props
    return ActionRequestRow(
        id=uuid.uuid4(),
        operation_id=env.op.id,
        kind="emulation.run",
        summary="x",
        params={
            "mission": str(mission_id),
            "candidate": str(node_id),
            "test_name": "t",
            "technique_id": "T1071",
            "host": "lab-win",
        },
        status="executed",
        requested_by="x",
        classification="JAWNE",
        result={
            "started_at": T0.isoformat(),
            "finished_at": (T0 + timedelta(seconds=30)).isoformat(),
        },
    )


@pytest.fixture
def lab_settings() -> Settings:
    return Settings(
        language="en",
        api={"auth": "none"},
        emulation={"hosts": [{"name": "lab-win", "target": "x", "entities": ["10.7.0.9"]}]},
    )


async def test_emulation_is_verified_on_the_source_of_the_detection(
    make_env: Callable[..., Awaitable[Env]], lab_settings: Settings
) -> None:
    from ogar.emulation import service as emulation

    env = await make_env(remote=False, settings=lab_settings)
    mission_id, node_id = await add_candidate(env, source="sonda")
    quiet_window = SONDA_QUERY.replace(C2, SONDA_ONLY_IP)  # the flows inside the test window
    action = await verify_setup(env, mission_id, node_id, quiet_window)
    env.reset()
    result = await emulation.verify(env.deps, env.op, action)
    assert result.verdict == "detected" and result.hits >= 1
    (row,) = await env.queries()
    assert (row.source, row.language) == ("sonda", "esql")
    assert env.central.sent() == (0, 0)


async def test_emulation_verification_for_a_source_outside_the_scope_is_not_run(
    make_env: Callable[..., Awaitable[Env]], lab_settings: Settings
) -> None:
    from ogar.emulation import service as emulation

    env = await make_env(remote=False, settings=lab_settings)
    mission_id, node_id = await add_candidate(env, source="lab-only")
    action = await verify_setup(env, mission_id, node_id, SONDA_QUERY)
    env.reset()
    result = await emulation.verify(env.deps, env.op, action)
    assert result.verdict == "not_run"
    assert result.note and "not in the operation scope" in result.note
    assert await env.queries() == [] and env.sonda_be.sent() == (0, 0)


# ------------------------------------------------------------------ Kibana of the right source


def kibana_settings(*, central: bool = True, sonda_kibana: bool = False) -> Settings:
    def src(url: str | None) -> dict[str, Any]:
        return {"siem": {"backend": "memory", "elastic": {"kibana_url": url}}}

    return Settings(
        language="en",
        api={"auth": "none"},
        sources={
            "central": src("https://kibana-central.test") if central else src(None),
            "sonda": src("https://kibana-sonda.test") if sonda_kibana else src(None),
        },
        environments={"prod": {"sources": ["central", "sonda"], "primary": "central"}},
        environment="prod",
        detection={"kibana_spaces_allowlist": ["dev"], "kibana_write_api_key": "write-key"},
    )


async def publishing_env(
    make_env: Callable[..., Awaitable[Env]], settings: Settings
) -> tuple[Env, Operation]:
    env = await make_env(
        remote=False,
        settings=settings,
        scope_extra={"allowed_actions": [actions.REPO_COMMIT, actions.KIBANA_RULE]},
    )
    env.deps.actuator = Actuator(env.deps.sessions, settings)
    env.deps.actuator.register(actions.REPO_COMMIT, actions.repo_commit)
    env.deps.actuator.register(actions.KIBANA_RULE, actions.kibana_rule_create)
    return env, env.op


async def test_publication_goes_to_the_kibana_of_the_candidates_source(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env, op = await publishing_env(make_env, kibana_settings(sonda_kibana=True))
    refs = {"kibana_rule.json": "a" * 64, "rules/x.toml": "b" * 64}
    mission_id, central_node = await add_candidate(env, source="central", artifact_refs=refs)
    _, sonda_node = await add_candidate(env, mission_id, source="sonda", artifact_refs=refs)
    _, legacy_node = await add_candidate(env, mission_id, artifact_refs=refs)  # old row
    for node, want in ((central_node, "central"), (sonda_node, "sonda"), (legacy_node, "central")):
        rows = await request_publication(
            env.deps, op, mission_id, short(node), actor=ANALYST, kibana_space="dev"
        )
        assert rows[1].kind == actions.KIBANA_RULE and rows[1].params["source"] == want
        # a rule for a non-primary source says so in the request the approver reads
        assert ("(source sonda)" in rows[1].summary) == (want == "sonda")


async def test_publishing_for_a_source_without_kibana_fails_with_a_clear_message(
    make_env: Callable[..., Awaitable[Env]],
) -> None:
    env, op = await publishing_env(make_env, kibana_settings())  # only central has a Kibana
    refs = {"kibana_rule.json": "a" * 64, "rules/x.toml": "b" * 64}
    mission_id, node = await add_candidate(env, source="sonda", artifact_refs=refs)
    with pytest.raises(PublishError, match=r"source 'sonda' has no Kibana configured"):
        await request_publication(
            env.deps, op, mission_id, short(node), actor=ANALYST, kibana_space="dev"
        )
    # nothing was queued for the repository either: the request fails as a whole
    async with env.sessions() as session:
        from ogar.db.models import ActionRequestRow

        assert (await session.execute(select(ActionRequestRow))).scalars().all() == []


async def test_kibana_writer_and_executor_use_the_named_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = kibana_settings(sonda_kibana=True)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)
        return httpx.Response(200, json={"id": "1", "rule_id": "r", "enabled": False})

    for source, host in (("central", "kibana-central.test"), ("sonda", "kibana-sonda.test")):
        writer = KibanaRuleWriter(settings, transport=httpx.MockTransport(handler), source=source)
        await writer.create_rule("dev", {"name": "x"})
        await writer.aclose()
        assert seen[-1] == host
    with pytest.raises(Exception, match=r"source 'sonda' has no Kibana configured"):
        KibanaRuleWriter(kibana_settings(), source="sonda")

    # the approval-gated executor hands the request's source to the writer factory
    chosen: list[str | None] = []

    class Fake:
        async def create_rule(self, space: str, rule: dict[str, Any]) -> dict[str, Any]:
            return {"space": space}

        async def aclose(self) -> None:
            return None

    def factory(settings: Settings, source: str | None = None) -> Fake:
        chosen.append(source)
        return Fake()

    class Blob:
        def get(self, sha: str) -> bytes:
            return b"{}"

    monkeypatch.setattr(actions, "create_kibana_rule_writer", factory)
    monkeypatch.setattr(actions, "FilesystemEvidenceStore", lambda root: Blob())
    op = Operation(
        id=uuid.uuid4(), name="o", classification="JAWNE", scope=make_scope(), environment="prod"
    )
    for params, want in (
        ({"space": "dev", "source": "sonda", "rule_sha256": "x"}, "sonda"),
        ({"space": "dev", "rule_sha256": "x"}, "central"),  # an action queued before sources
    ):
        await actions.kibana_rule_create(settings, op, params)
        assert chosen[-1] == want
