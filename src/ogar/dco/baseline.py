"""Baseline of the protected network, computed deterministically, and the diff against it.

Each section is one guarded ES|QL aggregation (ledgered, evidence stored). Sections whose
fields or datasets do not exist in the environment are skipped and say why. The diff between
two baselines yields anomalies; anomalies touching key terrain rank first.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime

from pydantic import BaseModel

from ogar.agents.deps import Deps
from ogar.analytics.query_builder import BuildError, EventQuery, Filter
from ogar.backends.base import BackendError
from ogar.domain.models import Actor, Operation, QueryContext, TimeRange
from ogar.graphs import store
from ogar.graphs.kinds import Baseline, Graph, KeyTerrain, SourceBaseline
from ogar.hunt.service import short
from ogar.services.events import remote_aliases
from ogar.services.query import SourceError

BASELINER = Actor(type="system", id="baseline")
TOP = 200

#: section -> (fields that must exist, ES|QL tail after `FROM <scope> |`, key columns)
SECTIONS: dict[str, tuple[tuple[str, ...], str, tuple[str, ...]]] = {
    "top_talkers": (
        ("source.ip",),
        "WHERE source.ip IS NOT NULL | STATS count = COUNT(*) BY source.ip",
        ("source.ip",),
    ),
    "services": (
        ("destination.port", "network.transport"),
        "WHERE destination.port IS NOT NULL | STATS count = COUNT(*) BY network.transport, destination.port",
        ("network.transport", "destination.port"),
    ),
    "destinations": (
        ("destination.ip",),
        "WHERE destination.ip IS NOT NULL | STATS count = COUNT(*) BY destination.ip",
        ("destination.ip",),
    ),
    "dns_domains": (
        ("dns.question.registered_domain",),
        "WHERE dns.question.registered_domain IS NOT NULL | STATS count = COUNT(*) BY dns.question.registered_domain",
        ("dns.question.registered_domain",),
    ),
    "tls_server_names": (
        ("tls.server.name",),
        "WHERE tls.server.name IS NOT NULL | STATS count = COUNT(*) BY tls.server.name",
        ("tls.server.name",),
    ),
    "tls_fingerprints": (
        ("tls.client.ja3",),
        "WHERE tls.client.ja3 IS NOT NULL | STATS count = COUNT(*) BY tls.client.ja3",
        ("tls.client.ja3",),
    ),
    "http_user_agents": (
        ("user_agent.original",),
        "WHERE user_agent.original IS NOT NULL | STATS count = COUNT(*) BY user_agent.original",
        ("user_agent.original",),
    ),
    "auth_patterns": (
        ("user.name", "event.outcome", "host.name"),
        'WHERE event.category == "authentication" | STATS count = COUNT(*) BY user.name, host.name, event.outcome',
        ("user.name", "host.name", "event.outcome"),
    ),
    "processes": (
        ("process.name", "process.parent.name"),
        "WHERE process.name IS NOT NULL | STATS count = COUNT(*) BY process.parent.name, process.name",
        ("process.parent.name", "process.name"),
    ),
}


#: the same sections as structured queries, for the search path (remote clusters without ES|QL).
#: A section missing here stays ES|QL-only and is skipped, with the reason, where ES|QL is not
#: available. ``limit`` equals the ES|QL ``LIMIT``; the order (count, descending) is the same.
QUERIES: dict[str, EventQuery] = {
    "top_talkers": EventQuery(
        filters=[Filter(field="source.ip", op="exists")], group_by=["source.ip"], limit=TOP
    ),
    "services": EventQuery(
        filters=[Filter(field="destination.port", op="exists")],
        group_by=["network.transport", "destination.port"],
        limit=TOP,
    ),
    "destinations": EventQuery(
        filters=[Filter(field="destination.ip", op="exists")],
        group_by=["destination.ip"],
        limit=TOP,
    ),
    "dns_domains": EventQuery(
        filters=[Filter(field="dns.question.registered_domain", op="exists")],
        group_by=["dns.question.registered_domain"],
        limit=TOP,
    ),
    "tls_server_names": EventQuery(
        filters=[Filter(field="tls.server.name", op="exists")],
        group_by=["tls.server.name"],
        limit=TOP,
    ),
    "tls_fingerprints": EventQuery(
        filters=[Filter(field="tls.client.ja3", op="exists")],
        group_by=["tls.client.ja3"],
        limit=TOP,
    ),
    "http_user_agents": EventQuery(
        filters=[Filter(field="user_agent.original", op="exists")],
        group_by=["user_agent.original"],
        limit=TOP,
    ),
    "auth_patterns": EventQuery(
        filters=[Filter(field="event.category", op="eq", values=["authentication"])],
        group_by=["user.name", "host.name", "event.outcome"],
        limit=TOP,
    ),
    "processes": EventQuery(
        filters=[Filter(field="process.name", op="exists")],
        group_by=["process.parent.name", "process.name"],
        limit=TOP,
    ),
}


async def _compute_source(
    deps: Deps,
    ctx: QueryContext,
    operation: Operation,
    src: str,
    into: Baseline | SourceBaseline,
    window: TimeRange,
    refused: set[str],
) -> None:
    """Every section on one source, through the path that works for its targets."""
    try:
        patterns = deps.query.targets_for(operation, src)
        known = await deps.query.known_fields(patterns, src)
    except (SourceError, BackendError) as exc:
        into.skipped["source"] = f"could not be asked: {exc}"
        return
    targets = ", ".join(patterns)
    for name, (needs, tail, keys) in SECTIONS.items():
        missing = [f for f in needs if f not in known]
        if missing:
            into.skipped[name] = f"fields not present: {', '.join(missing)}"
            continue
        esql = f"FROM {targets} | {tail} | SORT count DESC | LIMIT {TOP}"
        query = QUERIES.get(name)
        if query is None:
            if await deps.events.uses_search(ctx, src, targets, refused=refused):
                clusters = await deps.events.blocked_clusters(operation, src, targets)
                named = clusters or sorted(remote_aliases(targets))
                into.skipped[name] = f"needs ES|QL, not available on {', '.join(named)}"
                continue
            outcome = await deps.events.esql(ctx, esql, source=src, time_range=window)
        else:
            try:
                outcome, _ = await deps.events.events(
                    ctx,
                    query,
                    esql,
                    source=src,
                    targets=targets,
                    time_range=window,
                    refused=refused,
                )
            except BuildError as exc:
                into.skipped[name] = f"cannot be built as a search: {exc}"
                continue
        if not outcome.ok or outcome.evidence_ref is None:
            into.skipped[name] = f"query rejected: {outcome.reason}"
            continue
        if outcome.incomplete:
            into.skipped[f"{name}:incomplete"] = (
                f"cluster(s) {', '.join(outcome.incomplete)} did not answer fully; "
                "the counts miss them"
            )
        columns, rows = deps.query.load_rows(outcome.evidence_ref)
        idx = {c: i for i, c in enumerate(columns)}
        into.sections[name] = [
            (" | ".join(str(row[idx[k]]) for k in keys), int(row[idx["count"]])) for row in rows
        ]
        into.ledger_ids.append(short(outcome.ledger_id))


async def compute_baseline(
    deps: Deps,
    operation: Operation,
    *,
    label: str,
    window: TimeRange | None = None,
    sources: list[str] | None = None,
) -> Baseline:
    """Baseline of every in-scope source (or of ``sources``), each computed on its own.

    The top-level sections are the primary source's; the others are stored under
    ``by_source``. A source that could not be asked is named in ``skipped``.
    """
    scope = operation.scope
    window = window or TimeRange(start=scope.time_from, end=scope.time_to)
    ctx = QueryContext(operation=operation, actor=BASELINER)
    primary = deps.query.primary_of(operation)
    baseline = Baseline(
        label=label,
        window_from=window.start.isoformat(),
        window_to=window.end.isoformat(),
        computed_at=datetime.now(UTC).isoformat(),
    )
    try:
        in_scope = deps.query.sources_for(operation)
        for name, why in deps.query.unreachable_sources(operation).items():
            baseline.skipped[f"source:{name}"] = why
    except SourceError as exc:
        in_scope = [primary]
        baseline.skipped["source"] = f"sources of the operation cannot be resolved: {exc}"
    wanted = in_scope
    if sources:
        unknown = [s for s in sources if s not in in_scope]
        if unknown:
            raise SourceError(
                f"source(s) {', '.join(unknown)} not in the operation scope "
                f"(in scope: {', '.join(in_scope)})"
            )
        wanted = [s for s in in_scope if s in sources]
    if len(in_scope) > 1:
        baseline.source = primary
    refused: set[str] = set()  # sources where ES|QL across clusters was refused meanwhile
    for src in wanted:
        if src == primary:
            await _compute_source(deps, ctx, operation, src, baseline, window, refused)
        else:
            part = SourceBaseline()
            await _compute_source(deps, ctx, operation, src, part, window, refused)
            baseline.by_source[src] = part
    async with deps.sessions() as session, session.begin():
        await store.upsert_node(
            session,
            graph=Graph.ENV,
            scope=str(operation.id),
            kind="baseline",
            props=baseline,
            classification=operation.classification,
            actor=BASELINER,
        )
    return baseline


class Anomaly(BaseModel):
    section: str
    key: str
    kind: str  # new | volume
    count: int
    baseline_count: int = 0
    key_terrain: list[str] = []
    score: float = 0.0
    #: the non-primary source this deviation was seen on; ``None`` = the primary source
    source: str | None = None

    def describe(self) -> str:
        what = (
            f"new in {self.section}: {self.key} ({self.count} events, never seen in the baseline)"
            if self.kind == "new"
            else f"volume change in {self.section}: {self.key} went from {self.baseline_count} to {self.count}"
        )
        where = f" [source: {self.source}]" if self.source else ""
        return (
            what
            + where
            + (f" - touches key terrain: {', '.join(self.key_terrain)}" if self.key_terrain else "")
        )


def _external(key: str) -> bool:
    try:
        return ipaddress.ip_address(key).is_global
    except ValueError:
        return False


def diff(
    reference: Baseline,
    current: Baseline,
    terrain: list[KeyTerrain],
    *,
    volume_factor: float = 5.0,
    min_count: int = 5,
) -> list[Anomaly]:
    """What is in ``current`` that the reference does not explain. Pure function.

    The primary source (top-level sections) and every other source present in both baselines are
    compared with their own counterpart; a deviation names its source and counts of two sources
    are never put side by side. See :func:`diff_notes` for sources that could not be compared."""
    terrain_index: dict[str, list[str]] = {}
    for item in terrain:
        for token in [*item.ips, *item.hosts]:
            terrain_index.setdefault(token.lower(), []).append(item.name)
    weight = {"low": 1.0, "medium": 1.5, "high": 2.0, "critical": 3.0}
    crit = {item.name: weight[item.criticality] for item in terrain}
    out: list[Anomaly] = []

    def compare(
        before_sections: dict[str, list[tuple[str, int]]],
        sections: dict[str, list[tuple[str, int]]],
        source: str | None,
    ) -> None:
        for section, rows in sections.items():
            if section not in before_sections:
                continue
            before = dict(before_sections[section])
            for key, count in rows:
                touched = sorted(
                    {n for part in key.lower().split(" | ") for n in terrain_index.get(part, [])}
                )
                boost = max((crit[n] for n in touched), default=1.0)
                if key not in before:
                    if count < min_count and not touched:
                        continue
                    base = 2.0 if section == "destinations" and _external(key) else 1.0
                    out.append(
                        Anomaly(
                            section=section,
                            key=key,
                            kind="new",
                            count=count,
                            key_terrain=touched,
                            score=round(base * boost * min(count, 1000) ** 0.5, 2),
                            source=source,
                        )
                    )
                elif (
                    before[key] > 0
                    and count >= volume_factor * before[key]
                    and count - before[key] >= min_count
                ):
                    out.append(
                        Anomaly(
                            section=section,
                            key=key,
                            kind="volume",
                            count=count,
                            baseline_count=before[key],
                            key_terrain=touched,
                            score=round(boost * (count / before[key]) ** 0.5, 2),
                            source=source,
                        )
                    )

    compare(reference.sections, current.sections, None)
    for name, part in current.by_source.items():
        if name in reference.by_source:
            compare(reference.by_source[name].sections, part.sections, name)
    out.sort(key=lambda a: (-a.score, a.section, a.key, a.source or ""))
    return out


def diff_notes(reference: Baseline, current: Baseline) -> list[str]:
    """Sources that :func:`diff` could not compare (present in one baseline only)."""
    notes = [
        f"source {name}: only in the current baseline, nothing to compare with"
        for name in current.by_source
        if name not in reference.by_source
    ]
    notes += [
        f"source {name}: only in the reference baseline, not compared"
        for name in reference.by_source
        if name not in current.by_source
    ]
    return notes


def anomaly_mission_input(anomalies: list[Anomaly]) -> str:
    lines = [
        "ANOMALY AGAINST BASELINE. The following deviations from the recorded baseline were computed:"
    ]
    lines += [f"- {a.describe()}" for a in anomalies]
    lines.append(
        "Task: decide whether this is malicious, misconfiguration or legitimate change. Identify the "
        "hosts and, where endpoint telemetry allows, the processes involved."
    )
    return "\n".join(lines)
