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
from ogar.backends.base import QueryLanguage
from ogar.domain.models import Actor, Operation, QueryContext, TimeRange
from ogar.graphs import store
from ogar.graphs.kinds import Baseline, Graph, KeyTerrain
from ogar.hunt.service import short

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


async def compute_baseline(
    deps: Deps, operation: Operation, *, label: str, window: TimeRange | None = None
) -> Baseline:
    scope = operation.scope
    window = window or TimeRange(start=scope.time_from, end=scope.time_to)
    ctx = QueryContext(operation=operation, actor=BASELINER)
    known = await deps.query.known_fields(scope.index_patterns)
    source = ", ".join(scope.index_patterns)
    baseline = Baseline(
        label=label,
        window_from=window.start.isoformat(),
        window_to=window.end.isoformat(),
        computed_at=datetime.now(UTC).isoformat(),
    )
    for name, (needs, tail, keys) in SECTIONS.items():
        missing = [f for f in needs if f not in known]
        if missing:
            baseline.skipped[name] = f"fields not present: {', '.join(missing)}"
            continue
        outcome = await deps.query.run(
            ctx,
            language=QueryLanguage.ESQL,
            text=f"FROM {source} | {tail} | SORT count DESC | LIMIT {TOP}",
            time_range=window,
        )
        if not outcome.ok or outcome.evidence_ref is None:
            baseline.skipped[name] = f"query rejected: {outcome.reason}"
            continue
        columns, rows = deps.query.load_rows(outcome.evidence_ref)
        idx = {c: i for i, c in enumerate(columns)}
        baseline.sections[name] = [
            (" | ".join(str(row[idx[k]]) for k in keys), int(row[idx["count"]])) for row in rows
        ]
        baseline.ledger_ids.append(short(outcome.ledger_id))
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

    def describe(self) -> str:
        what = (
            f"new in {self.section}: {self.key} ({self.count} events, never seen in the baseline)"
            if self.kind == "new"
            else f"volume change in {self.section}: {self.key} went from {self.baseline_count} to {self.count}"
        )
        return what + (
            f" - touches key terrain: {', '.join(self.key_terrain)}" if self.key_terrain else ""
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
    """What is in ``current`` that the reference does not explain. Pure function."""
    terrain_index: dict[str, list[str]] = {}
    for item in terrain:
        for token in [*item.ips, *item.hosts]:
            terrain_index.setdefault(token.lower(), []).append(item.name)
    weight = {"low": 1.0, "medium": 1.5, "high": 2.0, "critical": 3.0}
    crit = {item.name: weight[item.criticality] for item in terrain}
    out: list[Anomaly] = []
    for section, rows in current.sections.items():
        if section not in reference.sections:
            continue
        before = dict(reference.sections[section])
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
                    )
                )
    out.sort(key=lambda a: (-a.score, a.section, a.key))
    return out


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
