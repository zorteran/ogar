"""Discovery: ask the backend what exists inside the operation scope and write it to the
environment graph. Nothing about index or dataset names is assumed - Zeek and Suricata are
recognised from the data itself (module, dataset prefix, observer vendor, vendor namespaces).
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal, TypeVar

from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.audit import log as audit
from ogar.backends.base import (
    LOCAL_CLUSTER,
    BackendError,
    DatasetInfo,
    DiscoveryReport,
    QueryLanguage,
    QueryRequest,
    RemoteClusterInfo,
    SiemBackend,
    split_cluster,
)
from ogar.config import DEFAULT_SOURCE
from ogar.db.models import QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.domain.models import Actor, Operation, TimeRange
from ogar.graphs import store
from ogar.graphs.kinds import (
    GLOBAL_SCOPE,
    MAX_HOST_IPS,
    MAX_REPORTING_HOSTS,
    DataSource,
    DataStream,
    EcsField,
    ExistingRule,
    Graph,
    HostAddresses,
    Props,
    RemoteCluster,
    Sensor,
    clean_host_ips,
    normalise_host,
    source_key,
)
from ogar.guard.hints import ESQL_CCS_LICENCE_RE, ESQL_CCS_LICENCE_REASON
from ogar.guard.scope import cluster_in_scope
from ogar.knowledge.inventory import sync_assets_from_env

Family = Literal["zeek", "suricata", "endpoint", "other"]

#: share of documents that must carry network.community_id for the capability to be "yes"
COMMUNITY_ID_MIN_RATIO = 0.5
#: remote clusters probed at the same time during discovery
PROBE_CONCURRENCY = 8
_T = TypeVar("_T")
_ENDPOINT_MODULES = {"endpoint", "sysmon", "windows", "auditd", "system", "crowdstrike"}


class DiscoverySummary(BaseModel):
    source: str = DEFAULT_SOURCE
    streams: int = 0
    data_sources: int = 0
    fields: int = 0
    sensors: int = 0
    remote_clusters: int = 0
    disconnected_clusters: list[str] = []
    #: remotes whose ES|QL dry-run was refused (e.g. licence); same aliases as the nodes' esql
    esql_blocked_clusters: list[str] = []
    rules: int = 0
    rule_technique_links: int = 0
    zeek_datasets: list[str] = []
    suricata_datasets: list[str] = []
    community_id_sources: list[str] = []
    warnings: list[str] = []


def sensor_names(info: DatasetInfo, family: Family) -> list[tuple[str | None, str]]:
    """(cluster alias or None for the local cluster, sensor name) pairs for a network dataset.

    Without cross-cluster data this is the plain ``observer.name`` list. When documents come
    from remote clusters, each cluster contributes its own observers, and a remote whose
    documents carry no ``observer.name`` is a sensor named after the cluster alias: the remote
    cluster *is* the probe (ADR-013).
    """
    if set(info.clusters) <= {LOCAL_CLUSTER}:
        return [(None, name) for name in info.observer_names or [f"unnamed-{family}"]]
    out: list[tuple[str | None, str]] = []
    for cluster in sorted(info.clusters):
        names = info.cluster_observers.get(cluster, [])
        if cluster == LOCAL_CLUSTER:
            out += [(None, n) for n in names or [f"unnamed-{family}"]]
        else:
            out += [(cluster, n) for n in names or [cluster]]
    return out


def _stream_provides(stream_key: str, index: str) -> bool:
    """Is ``index`` (possibly ``alias:.ds-<stream>-<date>-<gen>``) a backing index of the stream
    (possibly ``alias:<stream>``)? Both must name the same cluster."""
    s_cluster, s_name = split_cluster(stream_key)
    i_cluster, i_name = split_cluster(index.lower())
    return s_cluster == i_cluster and (i_name == s_name or i_name.startswith(f".ds-{s_name}-"))


def classify(info: DatasetInfo) -> Family:
    """Which telemetry family a dataset belongs to, judged from the data, not index names."""
    hay = " ".join(
        [info.dataset, info.module or "", *info.observer_types, *info.observer_vendors]
    ).lower()
    family: Family
    for family in ("zeek", "suricata"):
        if family in info.namespaces or family in hay:
            return family
    module = (info.module or info.dataset.split(".")[0]).lower()
    if module in _ENDPOINT_MODULES or info.host_os_types:
        return "endpoint"
    return "other"


def _merge_field(new: EcsField, prior: EcsField | None) -> EcsField:
    """A field known from another source: union of types, searchable only if both say so."""
    if prior is None:
        return new
    return EcsField(
        name=new.name,
        types=sorted(set(prior.types) | set(new.types)),
        searchable=prior.searchable and new.searchable,
        aggregatable=prior.aggregatable and new.aggregatable,
    )


def _merge_data_source(
    new: DataSource, prior: DataSource | None, source: str, primary: str
) -> DataSource:
    """Fold what one source reports about a dataset into the shared node.

    A node written before multi-source support belongs to the primary source. ``doc_count`` is
    the sum over sources, ``fields`` the union, ``clusters`` has keys of non-primary sources
    prefixed ``<source>/`` so the same cluster alias on two sources cannot collide, and the
    community-id ratio is the best one seen on any source.
    """
    own_docs = new.doc_count
    prior_docs: dict[str, int] = {}
    if prior is not None:
        prior_docs = dict(prior.source_docs) or {primary: prior.doc_count}
    docs = {**prior_docs, source: own_docs}
    ordered = [s for s in (primary, *sorted(docs)) if s in docs]
    docs = {s: docs[s] for s in dict.fromkeys(ordered)}

    def mine(key: str) -> bool:
        return key.startswith(f"{source}/") if source != primary else "/" not in key

    clusters = {k: v for k, v in (prior.clusters if prior else {}).items() if not mine(k)}
    clusters |= {(k if source == primary else f"{source}/{k}"): v for k, v in new.clusters.items()}
    merged = new.model_copy(
        update={
            "sources": list(docs),
            "source_docs": docs,
            "doc_count": sum(docs.values()),
            "clusters": dict(sorted(clusters.items())),
        }
    )
    if prior is not None and any(s != source for s in prior_docs):
        # other sources hold the dataset too: union what they reported; a lone source simply
        # replaces its previous report
        hosts = sorted(set(prior.reporting_hosts) | set(new.reporting_hosts))
        merged.fields = sorted(set(prior.fields) | set(new.fields))
        merged.host_os_types = sorted(set(prior.host_os_types) | set(new.host_os_types))
        merged.reporting_hosts = hosts[:MAX_REPORTING_HOSTS]
        merged.reporting_host_count = max(
            len(hosts), new.reporting_host_count, prior.reporting_host_count
        )
        merged.community_id_ratio = max(prior.community_id_ratio, new.community_id_ratio)
        merged.community_id = merged.community_id_ratio >= COMMUNITY_ID_MIN_RATIO
        merged.module = new.module or prior.module
    return merged


def host_addresses(report: DiscoveryReport) -> dict[str, list[str]]:
    """Normalised host name -> own addresses from the report's ``host.ip`` values (loopback,
    link-local and unspecified dropped, at most MAX_HOST_IPS per host)."""
    merged: dict[str, list[str]] = {}
    for name, raw in report.host_ips.items():
        host = normalise_host(name)
        if host:
            merged[host] = clean_host_ips([*merged.get(host, []), *raw])
    return {h: ips for h, ips in sorted(merged.items()) if ips}


async def _put_host_addresses(
    session: AsyncSession,
    put: Callable[[str, Sequence[Props]], Awaitable[dict[str, uuid.UUID]]],
    report: DiscoveryReport,
    op_scope: str,
) -> None:
    """Refresh the operation's ``host_addresses`` node: hosts reported now are replaced, hosts
    not reported this time (another source, quiet window) keep their earlier addresses."""
    fresh = host_addresses(report)
    if not fresh:
        return
    node = await store.find_node(
        session, graph=Graph.ENV, scope=op_scope, kind="host_addresses", dedup_key="addresses"
    )
    hosts = {} if node is None else dict(HostAddresses.model_validate(node.props).hosts)
    hosts.update({h: ips[:MAX_HOST_IPS] for h, ips in fresh.items()})
    await put("host_addresses", [HostAddresses(hosts=hosts)])


async def run_discovery_sources(
    sessions: SessionFactory,
    backends: Mapping[str, SiemBackend],
    operation: Operation,
    *,
    actor: Actor,
    primary: str,
) -> dict[str, DiscoverySummary]:
    """Discovery over every source of the operation scope (primary first), one source at a
    time: each source is asked on its own, results are merged only in the environment graph."""
    out: dict[str, DiscoverySummary] = {}
    for name in operation.scope.source_names(primary):
        if name in backends:
            out[name] = await run_discovery(
                sessions, backends[name], operation, actor=actor, source=name, primary=primary
            )
    return out


@dataclass
class DiscoveryRun:
    summaries: dict[str, DiscoverySummary]
    assets_created: int = 0
    assets_updated: int = 0


async def discover_operation(
    sessions: SessionFactory,
    backends: Mapping[str, SiemBackend],
    operation: Operation,
    *,
    actor: Actor,
    primary: str,
) -> DiscoveryRun:
    """What ``ogar discover`` does: discovery over every source of the scope, then the assets of
    the operation's environment are refreshed from the environment graph. Shared by the CLI and
    the ``discovery`` job."""
    summaries = await run_discovery_sources(
        sessions, backends, operation, actor=actor, primary=primary
    )
    created, updated = await sync_assets_from_env(sessions, operation, actor=actor)
    return DiscoveryRun(summaries, created, updated)


def _probe_index(alias: str, patterns: list[str]) -> str | None:
    """Index part of the first scope pattern that covers this remote cluster."""
    return next(
        (
            split_cluster(p)[1]
            for p in patterns
            if p[:1] != "-" and ":" in p and cluster_in_scope(alias, [p])
        ),
        None,
    )


async def _probe_esql(
    backend: SiemBackend, alias: str, patterns: list[str], window: TimeRange
) -> tuple[Literal["ok", "blocked", "unknown"], str | None]:
    """One ES|QL dry-run (``LIMIT 0``, no data fetched) across one remote cluster.

    "blocked" only for the definite licence refusal; every other failure stays "unknown"."""
    index = _probe_index(alias, patterns)
    if index is None:
        return "unknown", None
    request = QueryRequest(
        language=QueryLanguage.ESQL, text=f"FROM {alias}:{index} | LIMIT 0", time_range=window
    )
    try:
        verdict = await backend.validate(request)
    except BackendError as exc:
        error = str(exc)
    else:
        if verdict.ok:
            return "ok", None
        error = verdict.error or "dry-run refused"
    if ESQL_CCS_LICENCE_RE.search(error):
        return "blocked", ESQL_CCS_LICENCE_REASON
    return "unknown", error[:200]


_SEARCH_PROBE = '{"search":{"query":{"match_all":{}},"size":0}}'


async def _probe_search(
    backend: SiemBackend, alias: str, patterns: list[str], window: TimeRange
) -> Literal["ok", "unknown"]:
    """One dry-run of the structured search path (ADR-015) across one remote cluster."""
    index = _probe_index(alias, patterns)
    if index is None:
        return "unknown"
    request = QueryRequest(
        language=QueryLanguage.DSL,
        text=_SEARCH_PROBE,
        time_range=window,
        target=f"{alias}:{index}",
    )
    try:
        return "ok" if (await backend.validate(request)).ok else "unknown"
    except BackendError:
        return "unknown"


async def run_discovery(
    sessions: SessionFactory,
    backend: SiemBackend,
    operation: Operation,
    *,
    actor: Actor,
    source: str | None = None,
    primary: str | None = None,
) -> DiscoverySummary:
    """Discover one source. ``source``/``primary`` default to the single legacy source."""
    operation.require_writable()
    scope = operation.scope
    op_scope = str(operation.id)
    source_name = source or primary or DEFAULT_SOURCE
    primary_name = primary or source_name
    is_primary = source_name == primary_name
    #: value stored in ``source`` props: None for the primary source (stable dedup keys)
    tag = None if is_primary else source_name
    # SIEM alert indices hold copies of events: reading them as a data source would inflate the
    # per-dataset document counts and host lists (a source with only alert indices keeps them)
    patterns = scope.event_patterns_for(source_name, primary_name) or scope.patterns_for(
        source_name, primary_name
    )
    window = TimeRange(start=scope.time_from, end=scope.time_to)
    caps = await backend.capabilities()
    summary = DiscoverySummary(source=source_name)

    report = await backend.discover(patterns, window)
    fields = await backend.field_caps(patterns)
    remotes: list[RemoteClusterInfo] = []
    if any(":" in p for p in patterns):
        try:
            remotes = [
                r for r in await backend.remote_clusters() if cluster_in_scope(r.alias, patterns)
            ]
        except BackendError as exc:
            summary.warnings.append(f"remote clusters not read: {exc}")
    for remote in remotes:
        if not remote.connected:
            summary.disconnected_clusters.append(remote.alias)
            summary.warnings.append(
                f"remote cluster {remote.alias} is DISCONNECTED: its data is missing from "
                "discovery and from every query until it is back"
            )
    esql_probe: dict[str, tuple[Literal["ok", "blocked", "unknown"], str | None]] = {}
    search_probe: dict[str, Literal["ok", "unknown"]] = {}
    live = [r.alias for r in remotes if r.connected]
    gate = asyncio.Semaphore(PROBE_CONCURRENCY)  # dozens of sensors: probe them side by side

    async def gated(probe: Awaitable[_T]) -> _T:
        async with gate:
            return await probe

    if caps.dry_run and QueryLanguage.ESQL in caps.languages:
        results = await asyncio.gather(
            *(gated(_probe_esql(backend, alias, patterns, window)) for alias in live)
        )
        esql_probe = dict(zip(live, results, strict=True))
    if caps.dry_run and QueryLanguage.DSL in caps.languages:
        found = await asyncio.gather(
            *(gated(_probe_search(backend, alias, patterns, window)) for alias in live)
        )
        search_probe = dict(zip(live, found, strict=True))
    for alias, (state, reason) in esql_probe.items():
        if state == "blocked":
            summary.esql_blocked_clusters.append(alias)
            summary.warnings.append(
                f"remote cluster {alias}: ES|QL is BLOCKED ({reason}); "
                + (
                    "the structured tools use the search path there"
                    if search_probe.get(alias) == "ok"
                    else "and the search path is not confirmed: its data cannot be queried"
                )
            )
    for result in report.cluster_results:
        if result.status != "successful" and result.alias not in summary.disconnected_clusters:
            summary.warnings.append(
                f"cluster {result.alias} answered discovery {result.status}"
                + (f" ({result.reason})" if result.reason else "")
            )
    rules = []
    if caps.rules_read:
        try:
            rules = await backend.list_rules()
        except BackendError as exc:
            summary.warnings.append(f"rules not imported: {exc}")

    async with sessions() as session, session.begin():

        async def put(kind: str, items: Sequence[Props]) -> dict[str, uuid.UUID]:
            return await store.upsert_nodes(
                session,
                graph=Graph.ENV,
                scope=op_scope,
                kind=kind,
                items=items,
                classification=operation.classification,
                actor=actor,
            )

        await put(
            "remote_cluster",
            [
                RemoteCluster(
                    alias=r.alias,
                    connected=r.connected,
                    skip_unavailable=r.skip_unavailable,
                    mode=r.mode,
                    source=tag,
                    esql=esql_probe.get(r.alias, ("unknown", None))[0],
                    esql_reason=esql_probe.get(r.alias, ("unknown", None))[1],
                    search=search_probe.get(r.alias, "unknown"),
                )
                for r in remotes
            ],
        )
        stream_ids = await put(
            "data_stream",
            [DataStream(name=s.name, stream_kind=s.kind, source=tag) for s in report.streams],
        )
        stream_names = {
            DataStream(name=s.name, source=tag).dedup_key(): s.name.lower() for s in report.streams
        }
        previous = {
            n.dedup_key: DataSource.model_validate(n.props)
            for n in await store.nodes(session, graph=Graph.ENV, scope=op_scope, kind="data_source")
        }
        sources: list[DataSource] = []
        sensors: dict[str, Sensor] = {}
        observed: list[tuple[str, str]] = []  # (data_source key, sensor key)
        provides: list[tuple[str, str]] = []  # (data_stream key, data_source key)
        for info in report.datasets:
            family = classify(info)
            ratio = info.community_id_count / info.doc_count if info.doc_count else 0.0
            has_cid = ratio >= COMMUNITY_ID_MIN_RATIO
            hosts = (
                sorted({normalise_host(h) for h in info.host_names if h.strip()})
                if family == "endpoint"
                else []
            )
            ds = DataSource(
                dataset=info.dataset,
                module=info.module,
                family=family,
                doc_count=info.doc_count,
                community_id_ratio=round(ratio, 4),
                community_id=has_cid,
                host_os_types=info.host_os_types,
                fields=info.fields,
                clusters=info.clusters,
                reporting_hosts=hosts[:MAX_REPORTING_HOSTS],
                reporting_host_count=(
                    # the list is complete -> exact count after normalisation
                    len(hosts)
                    if info.host_count <= len(info.host_names)
                    else max(info.host_count, len(hosts))
                )
                if family == "endpoint"
                else 0,
            )
            ds = _merge_data_source(ds, previous.get(ds.dedup_key()), source_name, primary_name)
            sources.append(ds)
            if family == "zeek":
                summary.zeek_datasets.append(info.dataset)
            elif family == "suricata":
                summary.suricata_datasets.append(info.dataset)
            if has_cid:
                summary.community_id_sources.append(info.dataset)
            if family in ("zeek", "suricata"):
                for cluster, name in sensor_names(info, family):
                    sensor = Sensor(
                        name=name,
                        sensor_kind=family,
                        community_id=has_cid,
                        cluster=cluster,
                        source=tag,
                    )
                    prior = sensors.get(sensor.dedup_key())
                    if prior is not None:
                        sensor.community_id = sensor.community_id or prior.community_id
                    sensors[sensor.dedup_key()] = sensor
                    observed.append((ds.dedup_key(), sensor.dedup_key()))
            for index in info.indices:
                for stream_key, stream_name in stream_names.items():
                    # backing indices look like .ds-<stream>-<date>-<gen>
                    if _stream_provides(stream_name, index):
                        provides.append((stream_key, ds.dedup_key()))

        source_ids = await put("data_source", sources)
        await _put_host_addresses(session, put, report, op_scope)
        existing_sensors = {
            n.dedup_key: n.props
            for n in await store.nodes(session, graph=Graph.ENV, scope=op_scope, kind="sensor")
        }
        merged = []
        for key, sensor in sensors.items():
            # keep attributes an analyst filled in by hand; discovery only knows the name
            if key in existing_sensors:
                kept = Sensor.model_validate(existing_sensors[key])
                kept.community_id = sensor.community_id
                merged.append(kept)
            else:
                merged.append(sensor)
        sensor_ids = await put("sensor", merged)
        known_fields = {
            n.dedup_key: EcsField.model_validate(n.props)
            for n in await store.nodes(session, graph=Graph.ENV, scope=op_scope, kind="ecs_field")
        }
        await put(
            "ecs_field",
            [
                _merge_field(
                    EcsField(
                        name=f.name,
                        types=list(f.types),
                        searchable=f.searchable,
                        aggregatable=f.aggregatable,
                    ),
                    known_fields.get(f.name) if not is_primary else None,
                )
                for f in fields.values()
            ],
        )
        rule_ids = await put(
            "existing_rule",
            [ExistingRule(**r.model_dump(exclude={"query"}), source=tag) for r in rules],
        )
        edges: set[tuple[uuid.UUID, uuid.UUID, str]] = set()
        edges.update((source_ids[s], sensor_ids[n], "observed_on") for s, n in observed)
        edges.update((stream_ids[st], source_ids[s], "provides") for st, s in provides)
        techniques = {
            n.dedup_key: n.id
            for n in await store.nodes(
                session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="technique"
            )
        }
        unknown_techniques: set[str] = set()
        for rule in rules:
            for tid in rule.technique_ids:
                node_id = techniques.get(tid.upper())
                if node_id is None:
                    unknown_techniques.add(tid)
                else:
                    edges.add(
                        (rule_ids[source_key(tag, rule.rule_id)], node_id, "covers_technique")
                    )
                    summary.rule_technique_links += 1
        if unknown_techniques:
            summary.warnings.append(
                f"{len(unknown_techniques)} technique IDs referenced by rules are not in the "
                "threat graph (ATT&CK bundle not loaded or IDs outdated)"
            )
        await store.upsert_edges(session, edges, actor=actor)

        summary.streams = len(stream_ids)
        summary.data_sources = len(source_ids)
        summary.fields = len(fields)
        summary.sensors = len(sensor_ids)
        summary.remote_clusters = len(remotes)
        summary.rules = len(rule_ids)
        session.add(
            QueryLedgerRow(
                operation_id=operation.id,
                actor=str(actor),
                backend=caps.backend,
                source=source_name,
                language="discovery",
                query_text="discover + field_caps + list_rules",
                query_hash="discovery",
                time_from=window.start,
                time_to=window.end,
                target=",".join(patterns),
                hit_count=summary.data_sources,
                status="ok",
                classification=operation.classification,
            )
        )
        audit.record(
            session,
            actor=actor,
            action="discovery.run",
            outcome="ok",
            object_ref=f"operation:{operation.id}",
            operation_id=operation.id,
            detail=summary.model_dump(),
        )
    return summary
