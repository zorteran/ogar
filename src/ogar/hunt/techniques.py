"""The closed list of ATT&CK techniques a finding may carry (computed by code, never by the LLM).

A hypothesis tests one technique family; a finding is evidence for that hypothesis, so it may be
tagged with the hypothesis' own techniques (widened to the family within the local STIX bundle:
the parent and every live sub-technique), with the techniques of the playbooks the worker was
given (widened only when they share a family with the hypothesis), and - for an alert triage -
with the alert rule's techniques, which the hypothesis already carries. Anything else is not a
tag but a lead: a different technique is tested by a different hypothesis.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.db.models import GraphNodeRow
from ogar.graphs.kinds import GLOBAL_SCOPE, Graph

#: how many ids an error message prints (hypothesis ids first)
MESSAGE_CAP = 12
#: the tool schema gets an enum only up to this many ids
ENUM_CAP = 20


def family_of(technique_id: str) -> str:
    return technique_id.strip().upper().split(".", 1)[0]


@dataclass
class AllowedTechniques:
    """Ids a finding may carry, in display order (hypothesis ids first), with their names."""

    ids: list[str] = field(default_factory=list)
    names: dict[str, str] = field(default_factory=dict)
    #: the hypothesis' own ids (not widened)
    hypothesis_ids: list[str] = field(default_factory=list)

    def describe(self, cap: int = MESSAGE_CAP) -> str:
        shown = self.ids[:cap]
        text = ", ".join(f"{t} {self.names[t]}" if self.names.get(t) else t for t in shown)
        more = len(self.ids) - len(shown)
        return text + (f" (+{more} more)" if more > 0 else "")

    def enum(self) -> list[str] | None:
        return list(self.ids) if 0 < len(self.ids) <= ENUM_CAP else None

    def single_family(self) -> bool:
        return len({family_of(t) for t in self.hypothesis_ids}) == 1


async def _live_family(session: AsyncSession, parent: str) -> list[GraphNodeRow]:
    rows = (
        (
            await session.execute(
                select(GraphNodeRow)
                .where(
                    GraphNodeRow.graph == Graph.THREAT.value,
                    GraphNodeRow.scope == GLOBAL_SCOPE,
                    GraphNodeRow.kind == "technique",
                    (GraphNodeRow.dedup_key == parent) | GraphNodeRow.dedup_key.like(f"{parent}.%"),
                )
                .order_by(GraphNodeRow.dedup_key)
            )
        )
        .scalars()
        .all()
    )
    return [r for r in rows if not r.props.get("revoked") and not r.props.get("deprecated")]


async def allowed_techniques(
    session: AsyncSession,
    hypothesis_props: Mapping[str, Any],
    playbook_techniques: Iterable[str] = (),
) -> AllowedTechniques:
    """The closed list for findings of a hypothesis (see the module docstring)."""
    own = [t.strip().upper() for t in hypothesis_props.get("technique_ids") or [] if t.strip()]
    out = AllowedTechniques(hypothesis_ids=list(dict.fromkeys(own)))
    families = list(dict.fromkeys(family_of(t) for t in own))
    playbook_ids = [t.strip().upper() for t in playbook_techniques if t.strip()]

    names: dict[str, str] = {}
    members: dict[str, list[GraphNodeRow]] = {}
    for fam in dict.fromkeys([*families, *(family_of(t) for t in playbook_ids)]):
        members[fam] = await _live_family(session, fam)
        names.update({r.dedup_key: str(r.props.get("name", "")) for r in members[fam]})

    def add(tid: str) -> None:
        if tid not in out.ids:
            out.ids.append(tid)
            out.names[tid] = names.get(tid, "")

    for tid in out.hypothesis_ids:  # first, even if the bundle no longer lists it as live
        add(tid)
    for fam in families:
        for row in members[fam]:
            add(row.dedup_key)
    for tid in playbook_ids:
        # a playbook of the hypothesis' family is covered by the widening above; any other
        # playbook contributes exactly its own id, and only while the bundle has it live
        if family_of(tid) not in families and tid in names:
            add(tid)
    return out
