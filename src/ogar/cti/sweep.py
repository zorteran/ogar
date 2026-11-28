"""IOC sweep: a cheap, deterministic pass over the SIEM and the packet index for the active
indicators. No LLM. IOCs keep their own lifecycle: only ``active`` ones are swept, sightings
are written back to the indicator, and hits become leads for analysts to triage.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from ogar.agents.deps import Deps
from ogar.analytics.query_builder import BuildError, EventQuery, Filter, esql_condition
from ogar.backends.base import BackendError, FieldInfo
from ogar.cti.hits import attribute_legacy, legacy_attribution
from ogar.domain.models import Actor, Operation, QueryContext
from ogar.graphs import store
from ogar.graphs.kinds import GLOBAL_SCOPE, Graph, Ioc, IocEnvSightings
from ogar.guard.scope import cluster_in_scope
from ogar.hunt.service import short
from ogar.services.events import BatchResult
from ogar.services.query import SourceError

SWEEPER = Actor(type="system", id="ioc-sweep")
BATCH = 150
#: values per request on the search path: the envelope guard caps one ``terms`` clause (64) and
#: the clauses of a whole query (a domain batch adds one wildcard per value)
SEARCH_BATCH = 50
ROW_LIMIT = 10_000
#: ECS fields searched per indicator type (only those that exist in scope are used)
FIELDS: dict[str, tuple[str, ...]] = {
    "ipv4": ("source.ip", "destination.ip"),
    "domain": (
        "dns.question.name",
        "dns.question.registered_domain",
        "url.domain",
        "tls.server.name",
        "destination.domain",
    ),
    "url": ("url.full", "url.original"),
    "sha256": ("file.hash.sha256", "process.hash.sha256"),
    "sha1": ("file.hash.sha1", "process.hash.sha1"),
    "md5": ("file.hash.md5", "process.hash.md5"),
    "email": ("email.from.address", "email.to.address", "user.email"),
}
#: indicator type -> (Arkime expression field, fields whose values are counted)
ARKIME_FIELD = {"ipv4": ("ip", ("ip.dst", "ip.src")), "domain": ("host", ("host.http", "host.dns"))}


class Sighting(BaseModel):
    ioc_type: str
    value: str
    count: int
    where: str  # "siem[<source>]:<field>" or "arkime[<source>][@<cluster>]:<field>"
    #: the connection that answered (``siem``, ``siem[sonda]``, ``arkime@sonda01``...): counts of
    #: two connections are never one number
    instance: str = ""
    first_seen: str | None = None
    last_seen: str | None = None
    ledger_id: str


class SweepResult(BaseModel):
    swept: int = 0
    skipped_inactive: int = 0
    queries: int = 0
    sightings: list[Sighting] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    mission_id: str | None = None


def _q(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _event_query(field: str, ioc_type: str, batch: list[Ioc]) -> EventQuery:
    """The IOC lookup of one batch as a structured query (what the search path runs).

    A domain also matches as the parent of the queried name (``*.<domain>``), as in the ES|QL
    text; here for every value of the batch."""
    values = [i.value for i in batch]
    if ioc_type == "domain":
        return EventQuery(
            any_of=[
                Filter(field=field, op="eq", values=values),
                Filter(field=field, op="ends_with", values=["." + v for v in values]),
            ],
            group_by=[field],
            limit=ROW_LIMIT,
        )
    return EventQuery(
        filters=[Filter(field=field, op="eq", values=values)], group_by=[field], limit=ROW_LIMIT
    )


def _esql_text(
    targets: str, field: str, ioc_type: str, batch: list[Ioc], fields: Mapping[str, FieldInfo]
) -> str:
    # the same filters as the search path, so both match any value of a multi-valued field
    # (DNS answers, related.*) and a domain also matches as a parent of the queried name
    # (an ES|QL batch is larger than one filter may hold: one filter set per chunk)
    filters: list[Filter] = []
    for start in range(0, len(batch), SEARCH_BATCH):
        query = _event_query(field, ioc_type, batch[start : start + SEARCH_BATCH])
        filters += [*query.filters, *query.any_of]
    cond = esql_condition(filters, fields, joiner="OR")
    return (
        f"FROM {targets} | WHERE {cond} | STATS count = COUNT(*), "
        f"first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY {field} "
        "| SORT count DESC"
    )


def _instance(where: str) -> str:
    """``siem[sonda]:dns.question.name`` -> ``siem[sonda]``: the connection a sighting came from."""
    return where.partition(":")[0]


async def _sweep_siem_field(
    deps: Deps,
    ctx: QueryContext,
    *,
    src: str,
    tag: str,
    targets: str,
    field: str,
    ioc_type: str,
    iocs: list[Ioc],
    refused: set[str],
    result: SweepResult,
) -> None:
    """One indicator field on one source: batches on the path that works for its targets."""
    known = await deps.query.fields_for(ctx.operation, src)
    batches = deps.events.events_in_batches(
        ctx,
        iocs,
        esql_text=lambda batch: _esql_text(targets, field, ioc_type, batch, known),
        query=lambda batch: _event_query(field, ioc_type, batch),
        esql_batch=BATCH,
        search_batch=SEARCH_BATCH,
        source=src,
        targets=targets,
        refused=refused,
    )
    try:
        async for done in batches:
            _read_batch(deps, done, tag=tag, field=field, ioc_type=ioc_type, result=result)
    except BuildError as exc:  # the field cannot be expressed as a search (e.g. text-only)
        result.notes.append(f"{field}{tag}: not searched, the query cannot be built ({exc})")


def _read_batch(
    deps: Deps,
    done: BatchResult[Ioc],
    *,
    tag: str,
    field: str,
    ioc_type: str,
    result: SweepResult,
) -> None:
    outcome, batch = done.outcome, done.items
    result.queries += 1
    if not outcome.ok or outcome.evidence_ref is None:
        result.notes.append(f"{field}{tag}: query rejected ({outcome.reason})")
        return
    if outcome.incomplete:
        result.notes.append(
            f"{field}{tag}: INCOMPLETE answer, cluster(s) {', '.join(outcome.incomplete)} did "
            "not answer fully; no hit there proves nothing"
        )
    columns, rows = deps.query.load_rows(outcome.evidence_ref)
    idx = {name: i for i, name in enumerate(columns)}
    # one sighting per indicator and field: sub-domain matches are summed up
    merged: dict[str, Sighting] = {}
    for row in rows:
        seen = str(row[idx[field]])
        match = next(
            (
                i
                for i in batch
                if seen.lower() == i.value.lower() or seen.lower().endswith("." + i.value.lower())
            ),
            None,
        )
        if match is None:
            continue
        first, last = str(row[idx["first_seen"]]), str(row[idx["last_seen"]])
        hit = merged.get(match.value)
        if hit is None:
            where = f"siem{tag}:{field}"
            merged[match.value] = Sighting(
                ioc_type=ioc_type,
                value=match.value,
                count=int(row[idx["count"]]),
                where=where,
                instance=_instance(where),
                first_seen=first,
                last_seen=last,
                ledger_id=short(outcome.ledger_id),
            )
        else:
            hit.count += int(row[idx["count"]])
            hit.first_seen = min(hit.first_seen or first, first)
            hit.last_seen = max(hit.last_seen or last, last)
    result.sightings.extend(merged.values())


async def _sweep_arkime(
    deps: Deps,
    ctx: QueryContext,
    operation: Operation,
    *,
    src: str,
    tag: str,
    ioc_type: str,
    iocs: list[Ioc],
    result: SweepResult,
) -> None:
    """Every in-scope Arkime of one source, each on its own: the source's instance and one per
    remote cluster that has a sensor Arkime. A hit names the instance it came from."""
    net = deps.net
    arkime = ARKIME_FIELD.get(ioc_type)
    if net is None or arkime is None:
        return
    instances: list[str | None] = []
    if src in net.sources_with_network(operation):
        patterns = operation.scope.patterns_for(src, deps.query.primary_of(operation))
        if any(":" not in p and not p.startswith("-") for p in patterns):
            instances.append(None)
        else:
            # the source's own Arkime holds the packets of its local data; a scope made only of
            # remote clusters does not include them
            note = (
                f"arkime{tag}: the source's own Arkime was not swept "
                "(the operation scope has no local index pattern on this source)"
            )
            if note not in result.notes:
                result.notes.append(note)
    instances += net.clusters_with_network(operation, src)
    expression_field, count_fields = arkime
    for cluster in instances:
        label = f"{tag}@{cluster}" if cluster else tag
        try:
            known_net = await net.backend_for(operation, src, cluster).fields()
        except (ValueError, BackendError) as exc:
            result.notes.append(f"arkime{label}: not swept ({exc})")
            continue
        for start in range(0, len(iocs), 50):
            batch = iocs[start : start + 50]
            expression = f"{expression_field} == [{','.join(i.value for i in batch)}]"
            wanted = {i.value.lower(): i for i in batch}
            for count_field in (f for f in count_fields if f in known_net):
                found = await net.unique(
                    ctx, count_field, expression, limit=200, source=src, cluster=cluster
                )
                result.queries += 1
                if not found.ok:
                    result.notes.append(f"arkime{label} {count_field}: {found.reason}")
                    continue
                for value in found.unique:
                    match = wanted.get(value.value.lower())
                    if match is not None:
                        where = f"arkime{label}:{count_field}"
                        result.sightings.append(
                            Sighting(
                                ioc_type=ioc_type,
                                value=match.value,
                                count=value.count,
                                where=where,
                                instance=_instance(where),
                                ledger_id=short(found.ledger_id),
                            )
                        )


async def _uncovered_clusters(deps: Deps, operation: Operation, src: str) -> list[str]:
    """In-scope remote clusters of a source that have no Arkime of their own while others do."""
    net = deps.net
    if net is None:
        return []
    sensors = net.clusters_with_network(operation, src)
    if not sensors:
        return []
    primary = deps.query.primary_of(operation)
    aliases = await deps.hunt.remote_cluster_aliases(operation, None if src == primary else src)
    patterns = operation.scope.patterns_for(src, primary)
    return [a for a in aliases if a not in sensors and cluster_in_scope(a, patterns)]


async def sweep(
    deps: Deps,
    operation: Operation,
    *,
    create_leads: bool = True,
    sources: list[str] | None = None,
) -> SweepResult:
    """Sweep the active indicators over every in-scope source (or only ``sources``).

    Each source - and each Arkime instance - is asked on its own; a sighting names where it came
    from and counts are never added up across connections in a sighting. A source that could not
    be asked is named in the notes."""
    result = SweepResult()
    async with deps.sessions() as session:
        nodes = await store.nodes(session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="ioc")
    now = datetime.now(UTC).isoformat()
    active: dict[str, list[Ioc]] = {}
    for node in nodes:
        ioc = Ioc.model_validate(node.props)
        if ioc.status != "active" or (ioc.expires and ioc.expires < now):
            result.skipped_inactive += 1
            continue
        active.setdefault(ioc.ioc_type, []).append(ioc)
    result.swept = sum(len(v) for v in active.values())
    if not result.swept:
        result.notes.append("no active indicators")
        return result

    ctx = QueryContext(operation=operation, actor=SWEEPER)
    primary = deps.query.primary_of(operation)
    try:
        sweep_sources = deps.query.sources_for(operation)
        for name, why in deps.query.unreachable_sources(operation).items():
            result.notes.append(f"source {name}: not swept, {why}")
    except SourceError as exc:
        result.notes.append(f"sources of the operation cannot be resolved ({exc})")
        sweep_sources = [primary]
    if sources:
        unknown = [s for s in sources if s not in sweep_sources]
        if unknown:
            raise SourceError(
                f"source(s) {', '.join(unknown)} not in the operation scope "
                f"(in scope: {', '.join(sweep_sources)})"
            )
        sweep_sources = [s for s in sweep_sources if s in sources]
    refused: set[str] = set()  # sources where ES|QL across clusters was refused in this sweep
    checked: set[str] = set()  # indicators a query was really sent for
    for src in sweep_sources:  # every in-scope source is swept on its own connection
        tag = "" if src == primary else f"[{src}]"
        targets = ""
        known: dict[str, FieldInfo] | None = None
        try:
            patterns = deps.query.targets_for(operation, src)
            known = await deps.query.known_fields(patterns, src)
            targets = ", ".join(patterns)
        except (SourceError, BackendError) as exc:
            result.notes.append(f"source {src}: not swept in the SIEM ({exc})")
        uncovered = await _uncovered_clusters(deps, operation, src)
        if uncovered and any(t in ARKIME_FIELD for t in active):
            result.notes.append(
                f"arkime{tag}: no Arkime for cluster(s) {', '.join(uncovered)}; "
                "their packets were not searched"
            )
        for ioc_type, iocs in active.items():
            asked = result.queries
            if known is not None:
                fields = [f for f in FIELDS[ioc_type] if f in known]
                if not fields:
                    result.notes.append(
                        f"{ioc_type}: no searchable field in scope{tag} "
                        f"({len(iocs)} indicators not checked in the SIEM)"
                    )
                for field in fields:
                    await _sweep_siem_field(
                        deps,
                        ctx,
                        src=src,
                        tag=tag,
                        targets=targets,
                        field=field,
                        ioc_type=ioc_type,
                        iocs=iocs,
                        refused=refused,
                        result=result,
                    )
            await _sweep_arkime(
                deps, ctx, operation, src=src, tag=tag, ioc_type=ioc_type, iocs=iocs, result=result
            )
            if result.queries > asked:  # at least one query went out for this type
                checked.update(f"{i.ioc_type}:{i.value.lower()}" for i in iocs)

    await _write_back(deps, operation, result, create_leads, checked)
    return result


async def _write_back(
    deps: Deps,
    operation: Operation,
    result: SweepResult,
    create_leads: bool,
    checked: set[str],
) -> None:
    """Sightings back onto the indicators: the global fields of the latest sweep (as before) and
    this environment's own entry. ``checked`` are the keys of every indicator the sweep really
    asked about: they get ``last_swept_at`` and a count even when it is zero."""
    totals: dict[str, dict[str, Any]] = {}
    for s in result.sightings:
        entry = totals.setdefault(
            f"{s.ioc_type}:{s.value.lower()}", {"count": 0, "last": None, "by_instance": {}}
        )
        entry["count"] += s.count
        by_instance: dict[str, int] = entry["by_instance"]
        by_instance[s.instance] = by_instance.get(s.instance, 0) + s.count
        if s.last_seen and (entry["last"] is None or s.last_seen > entry["last"]):
            entry["last"] = s.last_seen
    now = datetime.now(UTC).isoformat()
    environment = operation.environment
    async with deps.sessions() as session, session.begin():
        nodes = {
            n.dedup_key: n
            for n in await store.nodes(session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="ioc")
        }
        attribution = await legacy_attribution(session)
        for key in sorted(checked | set(totals)):
            node = nodes.get(key)
            if node is None:
                continue
            ioc = Ioc.model_validate(node.props)
            # an old row holds one global count: keep it for the environment that produced it
            ioc.by_environment = ioc.by_environment or attribute_legacy(ioc, key, attribution)
            hit = totals.get(key)
            before = ioc.by_environment.get(environment)
            ioc.by_environment[environment] = IocEnvSightings(
                sightings=hit["count"] if hit else 0,
                sightings_by_instance=hit["by_instance"] if hit else {},
                last_sighting=(hit["last"] or now)
                if hit
                else (before.last_sighting if before else None),
                last_swept_at=now,
                operation=operation.name,
            )
            if hit:
                ioc.sightings = hit["count"]
                ioc.sightings_by_instance = hit["by_instance"]
                ioc.last_sighting = hit["last"] or now
            await store.set_props(session, node, ioc)
    if not create_leads or not totals:
        return
    mission = await deps.hunt.create_mission(
        operation,
        title=f"IOC sweep {datetime.now(UTC):%Y-%m-%d %H:%M}",
        input_text=f"Deterministic IOC sweep: {result.swept} active indicators, {len(totals)} seen.",
        input_kind="ioc_sweep",
        actor=SWEEPER,
    )
    result.mission_id = str(mission.id)
    for s in sorted(result.sightings, key=lambda x: -x.count)[:100]:
        await deps.hunt.record_lead(
            mission.id,
            text=f"IOC {s.ioc_type} {s.value} seen {s.count}x in {s.where}"
            + (f" between {s.first_seen} and {s.last_seen}" if s.first_seen else "")
            + f" (ledger {s.ledger_id})",
            actor=SWEEPER,
            source="ioc-sweep",
        )
    await deps.hunt.close_mission(
        mission.id,
        f"IOC sweep: {len(totals)} of {result.swept} active indicators were seen.",
        SWEEPER,
    )
