"""Incidents of an environment, read from the stores (read-time only, nothing is stored).

Loads the findings of every operation of the environment (the same scope as analyst reviews),
their cited observations, the asset inventory and the reviews, and hands them to the pure
grouping of :mod:`ogar.knowledge.incidents`. Emulation context (action table) and emulation
traces (recognised from the data) are attached for display; neither feeds an LLM agent.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import select

from ogar.agents.deps import Deps
from ogar.db.models import GraphNodeRow, MissionRow, OperationRow, as_utc
from ogar.domain.models import Operation
from ogar.emulation import atomics as emulation_atomics
from ogar.emulation.context import findings_emulation_context, mission_window
from ogar.emulation.traces import atomic_index_cached, emulation_traces, finding_texts
from ogar.graphs.kinds import Graph, finding_match_key, normalise_host
from ogar.knowledge.incidents import (
    SEVERITIES,
    IncidentGroup,
    IncidentMember,
    group_incidents,
)
from ogar.knowledge.subjects import parse_ip
from ogar.services import operations

_ASSET_CAP = 20_000


@dataclass
class EnvIncidents:
    """Incidents of one environment: every group (any operation), the findings with no
    technique (never grouped) and a finding-id lookup."""

    groups: list[IncidentGroup] = field(default_factory=list)
    ungrouped: list[IncidentMember] = field(default_factory=list)
    by_finding: dict[str, IncidentGroup] = field(default_factory=dict)
    members: dict[str, IncidentMember] = field(default_factory=dict)

    def for_operation(self, operation_id: uuid.UUID | str) -> list[IncidentGroup]:
        """Groups with at least one finding of the operation; members of other operations of
        the environment stay in them (read-only, named by operation)."""
        wanted = str(operation_id)
        return [g for g in self.groups if any(f["operation_id"] == wanted for f in g.findings)]


async def host_aliases(deps: Deps, environment: str) -> dict[str, str]:
    """Normalised name / address -> canonical short host name, from the asset inventory."""
    alias: dict[str, str] = {}
    for asset in await deps.knowledge.list_assets(environment, kind="host", limit=_ASSET_CAP):
        canon = normalise_host(asset.key)
        alias[canon] = canon
        for name in asset.names:
            alias[(parse_ip(name) or normalise_host(name))] = canon
        for ip in asset.ips:
            alias[parse_ip(ip) or ip.lower()] = canon
    return alias


async def atomic_index(deps: Deps) -> Any:
    tests = await asyncio.to_thread(
        emulation_atomics.load_tests_cached, deps.settings.emulation.atomics_path
    )
    return atomic_index_cached(tests)


async def traces_of(
    deps: Deps,
    items: Sequence[tuple[Mapping[str, Any], Sequence[Mapping[str, Any]]]],
) -> list[list[dict[str, Any]]]:
    """Emulation traces per ``(finding props, its observations' props)``, as plain dicts."""
    # The index of literals from the local atomics bundle is NOT used here: on a full Atomic
    # Red Team tree it matched ordinary words ("System32"). Naming conventions and OGAR's own
    # runner are specific enough; the index stays available for a stricter future use.
    index = None
    return [
        [t.model_dump() for t in emulation_traces(finding_texts(props, obs), index)]
        for props, obs in items
    ]


async def load_environment_incidents(
    deps: Deps, operation: Operation, *, context: bool = True
) -> EnvIncidents:
    """Group the findings of the operation's environment. ``context`` adds the emulation
    context (action table) and traces to each member; the dashboard summary does not need them."""
    env = operation.environment
    async with deps.sessions() as session:
        op_rows = list(
            (
                await session.execute(select(OperationRow).where(OperationRow.environment == env))
            ).scalars()
        )
        op_names = {str(r.id): r.name for r in op_rows}
        missions = {
            m.id: m
            for m in (
                await session.execute(
                    select(MissionRow).where(MissionRow.operation_id.in_([r.id for r in op_rows]))
                )
            ).scalars()
        }
        nodes = list(
            (
                await session.execute(
                    select(GraphNodeRow)
                    .where(
                        GraphNodeRow.graph == Graph.HUNT.value,
                        GraphNodeRow.kind.in_(("finding", "observation")),
                        GraphNodeRow.mission_id.in_(list(missions)),
                    )
                    .order_by(GraphNodeRow.created_at)
                )
            ).scalars()
        )
        ops: dict[uuid.UUID, Operation] = {}
        if context:
            for row in op_rows:
                ops[row.id] = await operations.get_operation(session, row.id)
    obs_props = {str(n.id): n.props for n in nodes if n.kind == "observation"}
    finding_rows = [n for n in nodes if n.kind == "finding"]
    reviews = await deps.reviews.reviews_for(
        env, [finding_match_key(n.props) for n in finding_rows]
    )
    alias = await host_aliases(deps, env)
    cited = {
        str(n.id): [obs_props[o] for o in n.props.get("observation_ids") or [] if o in obs_props]
        for n in finding_rows
    }
    emulation: dict[str, Any] = {}
    traces: dict[str, list[dict[str, Any]]] = {}
    if context and finding_rows:
        windows = []
        for n in finding_rows:
            mission = missions.get(n.mission_id) if n.mission_id else None
            if mission is not None:
                windows.append(
                    (str(n.id), n.props, mission_window(ops[mission.operation_id], mission))
                )
        emulation = await findings_emulation_context(deps, env, windows)
        found = await traces_of(deps, [(n.props, cited[str(n.id)]) for n in finding_rows])
        traces = {str(n.id): t for n, t in zip(finding_rows, found, strict=True)}
    members: list[IncidentMember] = []
    for n in finding_rows:
        mission = missions.get(n.mission_id) if n.mission_id else None
        review = reviews.get(finding_match_key(n.props))
        members.append(
            IncidentMember(
                id=str(n.id),
                props=n.props,
                observations=cited[str(n.id)],
                mission_id=str(n.mission_id) if n.mission_id else None,
                mission_title=mission.title if mission else "",
                mission_kind=mission.input_kind if mission else "",
                operation_id=str(mission.operation_id) if mission else "",
                operation=op_names.get(str(mission.operation_id), "") if mission else "",
                created_at=as_utc(n.created_at),
                review=review.model_dump(mode="json") if review else None,
                emulation_context=[c.model_dump() for c in emulation.get(str(n.id), [])],
                traces=traces.get(str(n.id), []),
            )
        )
    groups, ungrouped = group_incidents(members, alias)
    return EnvIncidents(
        groups=groups,
        ungrouped=ungrouped,
        by_finding={f["id"]: g for g in groups for f in g.findings},
        members={m.id: m for m in members},
    )


def incident_ref(group: IncidentGroup) -> dict[str, Any]:
    """The compact form attached to a finding: which incident it belongs to."""
    return {
        "id": group.incident_id,
        "size": group.size,
        "missions": group.missions,
        "first_seen": group.first_seen,
        "last_seen": group.last_seen,
        "time_unknown": group.time_unknown,
        "severity": group.severity,
        "review": group.review,
        "emulation": group.emulation,
    }


def summary_counts(groups: Sequence[IncidentGroup]) -> dict[str, Any]:
    """``{total, by_severity, unreviewed}`` of ``groups`` (``unreviewed``: no member rated)."""
    by_severity: dict[str, int] = {}
    for g in groups:
        by_severity[g.severity] = by_severity.get(g.severity, 0) + 1
    return {
        "total": len(groups),
        "by_severity": {s: by_severity[s] for s in reversed(SEVERITIES) if s in by_severity},
        "unreviewed": sum(1 for g in groups if g.review is None),
    }


async def attach_incidents(
    deps: Deps, operation: Operation, nodes: list[dict[str, Any]]
) -> EnvIncidents | None:
    """Give each finding node ``incident`` (null for a finding with no technique) and
    ``emulation_traces``; read time, never stored. Returns what was loaded."""
    findings = [n for n in nodes if n["kind"] == "finding"]
    if not findings:
        return None
    env = await load_environment_incidents(deps, operation)
    for node in findings:
        group = env.by_finding.get(node["id"])
        node["incident"] = incident_ref(group) if group else None
        member = env.members.get(node["id"])
        node["emulation_traces"] = list(member.traces) if member else []
    return env


def plural_pl(n: int, one: str, few: str, many: str) -> str:
    """Polish noun form for ``n`` (1 ustalenie, 2 ustalenia, 5 ustaleń)."""
    if n == 1:
        return one
    return few if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14 else many


def first_date(group: IncidentGroup) -> str:
    stamp = group.first_seen or min(f["created_at"] for f in group.findings)
    return datetime.fromisoformat(stamp).date().isoformat()
