"""Discovery: ask the backend what exists inside the operation scope and write it to the
environment graph. Nothing about index or dataset names is assumed - Zeek and Suricata are
recognised from the data itself (module, dataset prefix, observer vendor, vendor namespaces).
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel

from ogar.audit import log as audit
from ogar.backends.base import BackendError, DatasetInfo, SiemBackend
from ogar.db.models import QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.domain.models import Actor, Operation, TimeRange
from ogar.graphs import store
from ogar.graphs.kinds import (
    GLOBAL_SCOPE,
    MAX_REPORTING_HOSTS,
    DataSource,
    DataStream,
    EcsField,
    ExistingRule,
    Graph,
    Props,
    Sensor,
    normalise_host,
)

Family = Literal["zeek", "suricata", "endpoint", "other"]

#: share of documents that must carry network.community_id for the capability to be "yes"
COMMUNITY_ID_MIN_RATIO = 0.5
_ENDPOINT_MODULES = {"endpoint", "sysmon", "windows", "auditd", "system", "crowdstrike"}


class DiscoverySummary(BaseModel):
    streams: int = 0
    data_sources: int = 0
    fields: int = 0
    sensors: int = 0
    rules: int = 0
    rule_technique_links: int = 0
    zeek_datasets: list[str] = []
    suricata_datasets: list[str] = []
    community_id_sources: list[str] = []
    warnings: list[str] = []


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


async def run_discovery(
    sessions: SessionFactory,
    backend: SiemBackend,
    operation: Operation,
    *,
    actor: Actor,
) -> DiscoverySummary:
    scope = operation.scope
    op_scope = str(operation.id)
    window = TimeRange(start=scope.time_from, end=scope.time_to)
    caps = await backend.capabilities()
    summary = DiscoverySummary()

    report = await backend.discover(scope.index_patterns, window)
    fields = await backend.field_caps(scope.index_patterns)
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

        stream_ids = await put(
            "data_stream", [DataStream(name=s.name, stream_kind=s.kind) for s in report.streams]
        )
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
            source = DataSource(
                dataset=info.dataset,
                module=info.module,
                family=family,
                doc_count=info.doc_count,
                community_id_ratio=round(ratio, 4),
                community_id=has_cid,
                host_os_types=info.host_os_types,
                fields=info.fields,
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
            sources.append(source)
            if family == "zeek":
                summary.zeek_datasets.append(info.dataset)
            elif family == "suricata":
                summary.suricata_datasets.append(info.dataset)
            if has_cid:
                summary.community_id_sources.append(info.dataset)
            if family in ("zeek", "suricata"):
                for name in info.observer_names or [f"unnamed-{family}"]:
                    sensor = Sensor(name=name, sensor_kind=family, community_id=has_cid)
                    prior = sensors.get(sensor.dedup_key())
                    if prior is not None:
                        sensor.community_id = sensor.community_id or prior.community_id
                    sensors[sensor.dedup_key()] = sensor
                    observed.append((source.dedup_key(), sensor.dedup_key()))
            for index in info.indices:
                for stream_key in stream_ids:
                    # backing indices look like .ds-<stream>-<date>-<gen>
                    if index.lower() == stream_key or index.lower().startswith(
                        f".ds-{stream_key}-"
                    ):
                        provides.append((stream_key, source.dedup_key()))

        source_ids = await put("data_source", sources)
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
        await put(
            "ecs_field",
            [
                EcsField(
                    name=f.name,
                    types=list(f.types),
                    searchable=f.searchable,
                    aggregatable=f.aggregatable,
                )
                for f in fields.values()
            ],
        )
        rule_ids = await put(
            "existing_rule", [ExistingRule(**r.model_dump(exclude={"query"})) for r in rules]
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
                    edges.add((rule_ids[rule.rule_id], node_id, "covers_technique"))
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
        summary.rules = len(rule_ids)
        session.add(
            QueryLedgerRow(
                operation_id=operation.id,
                actor=str(actor),
                backend=caps.backend,
                language="discovery",
                query_text="discover + field_caps + list_rules",
                query_hash="discovery",
                time_from=window.start,
                time_to=window.end,
                target=",".join(scope.index_patterns),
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
