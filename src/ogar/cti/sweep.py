"""IOC sweep: a cheap, deterministic pass over the SIEM and the packet index for the active
indicators. No LLM. IOCs keep their own lifecycle: only ``active`` ones are swept, sightings
are written back to the indicator, and hits become leads for analysts to triage.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from ogar.agents.deps import Deps
from ogar.backends.base import QueryLanguage
from ogar.domain.models import Actor, Operation, QueryContext
from ogar.graphs import store
from ogar.graphs.kinds import GLOBAL_SCOPE, Graph, Ioc
from ogar.hunt.service import short
from ogar.services.query import SourceError

SWEEPER = Actor(type="system", id="ioc-sweep")
BATCH = 150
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
    where: str  # "siem:<field>" or "arkime"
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


async def sweep(deps: Deps, operation: Operation, *, create_leads: bool = True) -> SweepResult:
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
    except SourceError:
        sweep_sources = [primary]
    for src in sweep_sources:  # every in-scope source is swept on its own connection
        tag = "" if src == primary else f"[{src}]"
        patterns = deps.query.targets_for(operation, src)
        known = await deps.query.known_fields(patterns, src)
        source = ", ".join(patterns)
        for ioc_type, iocs in active.items():
            fields = [f for f in FIELDS[ioc_type] if f in known]
            if not fields:
                result.notes.append(
                    f"{ioc_type}: no searchable field in scope{tag} ({len(iocs)} indicators not checked in the SIEM)"
                )
            for field in fields:
                for start in range(0, len(iocs), BATCH):
                    batch = iocs[start : start + BATCH]
                    values = ", ".join(_q(i.value) for i in batch)
                    # domains also match as a parent of the queried name
                    cond = f"{field} IN ({values})"
                    if ioc_type == "domain":
                        cond += " OR " + " OR ".join(
                            f"{field} LIKE {_q('*.' + i.value)}" for i in batch[:40]
                        )
                    outcome = await deps.query.run(
                        ctx,
                        language=QueryLanguage.ESQL,
                        text=f"FROM {source} | WHERE {cond} | STATS count = COUNT(*), "
                        f"first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY {field} "
                        "| SORT count DESC",
                        source=src,
                    )
                    result.queries += 1
                    if not outcome.ok or outcome.evidence_ref is None:
                        result.notes.append(f"{field}{tag}: query rejected ({outcome.reason})")
                        continue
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
                                if seen.lower() == i.value.lower()
                                or seen.lower().endswith("." + i.value.lower())
                            ),
                            None,
                        )
                        if match is None:
                            continue
                        first, last = str(row[idx["first_seen"]]), str(row[idx["last_seen"]])
                        hit = merged.get(match.value)
                        if hit is None:
                            merged[match.value] = Sighting(
                                ioc_type=ioc_type,
                                value=match.value,
                                count=int(row[idx["count"]]),
                                where=f"siem{tag}:{field}",
                                first_seen=first,
                                last_seen=last,
                                ledger_id=short(outcome.ledger_id),
                            )
                        else:
                            hit.count += int(row[idx["count"]])
                            hit.first_seen = min(hit.first_seen or first, first)
                            hit.last_seen = max(hit.last_seen or last, last)
                    result.sightings.extend(merged.values())
            arkime = ARKIME_FIELD.get(ioc_type)
            if deps.net is not None and arkime and src in deps.net.sources_with_network(operation):
                expression_field, count_fields = arkime
                known_net = await deps.net.backend_for(operation, src).fields()
                for start in range(0, len(iocs), 50):
                    batch = iocs[start : start + 50]
                    expression = f"{expression_field} == [{','.join(i.value for i in batch)}]"
                    wanted = {i.value.lower(): i for i in batch}
                    for count_field in (f for f in count_fields if f in known_net):
                        found = await deps.net.unique(
                            ctx, count_field, expression, limit=200, source=src
                        )
                        result.queries += 1
                        if not found.ok:
                            result.notes.append(f"arkime{tag} {count_field}: {found.reason}")
                            continue
                        for value in found.unique:
                            match = wanted.get(value.value.lower())
                            if match is not None:
                                result.sightings.append(
                                    Sighting(
                                        ioc_type=ioc_type,
                                        value=match.value,
                                        count=value.count,
                                        where=f"arkime{tag}:{count_field}",
                                        ledger_id=short(found.ledger_id),
                                    )
                                )

    await _write_back(deps, operation, result, create_leads)
    return result


async def _write_back(
    deps: Deps, operation: Operation, result: SweepResult, create_leads: bool
) -> None:
    totals: dict[str, dict[str, Any]] = {}
    for s in result.sightings:
        entry = totals.setdefault(f"{s.ioc_type}:{s.value.lower()}", {"count": 0, "last": None})
        entry["count"] += s.count
        if s.last_seen and (entry["last"] is None or s.last_seen > entry["last"]):
            entry["last"] = s.last_seen
    async with deps.sessions() as session, session.begin():
        for key, entry in totals.items():
            node = await store.find_node(
                session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="ioc", dedup_key=key
            )
            if node is None:
                continue
            ioc = Ioc.model_validate(node.props)
            ioc.sightings = entry["count"]
            ioc.last_sighting = entry["last"] or datetime.now(UTC).isoformat()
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
