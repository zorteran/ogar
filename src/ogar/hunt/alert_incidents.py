"""Alert incidents (ADR-026): the unit of triage, built from alert groups by code.

An alert incident is a set of groups of one operation with the same entity (a host or an
address, never ``-``) whose first alerts come within ``window`` of each other, chained, and
within ``max_span`` of the incident's earliest start; at most ``max_groups`` groups per incident
(further groups start a new one). A recurring group (background noise) never joins or chains an
incident: it is an incident of one, otherwise it would glue everything on its host together.

Pure code over :class:`~ogar.graphs.kinds.AlertGroup` props: no database, no model. The queue
runs one mission per incident and writes its verdict to every member.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from ogar.graphs.kinds import DISPOSITIONS, AlertGroup

#: groups listed in an incident's summary and in its mission input
SIGNATURES_SHOWN = 8


def _when(value: str) -> datetime:
    ts = datetime.fromisoformat(value)
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


def score_of(group: AlertGroup) -> int:
    return group.pretriage.score if group.pretriage else 0


def disposition_of(group: AlertGroup) -> str:
    return group.pretriage.disposition if group.pretriage else "to_triage"


@dataclass
class Incident:
    """Groups of one entity that belong together. ``members`` are in start order."""

    id: str
    entity: str
    members: list[AlertGroup] = field(default_factory=list)

    @property
    def first_seen(self) -> str:
        return min((m.first_seen for m in self.members), key=_when)

    @property
    def last_seen(self) -> str:
        return max((m.last_seen for m in self.members), key=_when)

    @property
    def score(self) -> int:
        return max((score_of(m) for m in self.members), default=0)

    def ranked(self) -> list[AlertGroup]:
        """Members by score, highest first (ties: more alerts, then signature)."""
        return sorted(self.members, key=lambda m: (-score_of(m), -m.count, m.signature))

    @property
    def disposition(self) -> str:
        """``to_triage`` while a ``new`` member is waiting for the model; otherwise the
        disposition of the highest-scored member (first in rule order on a tie)."""
        waiting = [m for m in self.members if m.state == "new"]
        if any(disposition_of(m) == "to_triage" for m in waiting):
            return "to_triage"
        pool = waiting or self.members
        best = max(
            pool,
            key=lambda m: (score_of(m), -DISPOSITIONS.index(disposition_of(m))),
        )
        return disposition_of(best)

    def signatures(self) -> list[str]:
        return [m.signature for m in self.ranked()[:SIGNATURES_SHOWN]]


def incident_id(entity: str, members: Sequence[AlertGroup]) -> str:
    """Digest of the entity, the earliest first alert and the sorted signatures of the members.
    Stable while the member set stays the same; it changes when a group joins or leaves."""
    first = min((m.first_seen for m in members), key=_when)
    lines = sorted(f"{m.kind}|{m.signature}" for m in members)
    text = "\n".join([entity.strip().lower(), first, *lines])
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def build_incidents(
    groups: Sequence[AlertGroup],
    *,
    window: timedelta,
    max_span: timedelta,
    max_groups: int,
    is_recurring: Callable[[AlertGroup], bool],
) -> list[Incident]:
    """Incidents over ``groups`` (any order). Every group is in exactly one incident."""
    out: list[Incident] = []

    def close(entity: str, members: list[AlertGroup]) -> None:
        if members:
            out.append(Incident(id=incident_id(entity, members), entity=entity, members=members))

    by_entity: dict[str, list[AlertGroup]] = {}
    for g in groups:
        if g.entity == "-" or is_recurring(g):
            close(g.entity, [g])
        else:
            by_entity.setdefault(g.entity, []).append(g)
    for entity, members in by_entity.items():
        ordered = sorted(members, key=lambda g: (_when(g.first_seen), g.kind, g.signature))
        current: list[AlertGroup] = []
        for g in ordered:
            start = _when(g.first_seen)
            if current and (
                len(current) >= max_groups
                or start - _when(current[-1].first_seen) > window
                or start - _when(current[0].first_seen) > max_span
            ):
                close(entity, current)
                current = []
            current.append(g)
        close(entity, current)
    return out


def order_incidents(incidents: Sequence[Incident]) -> list[Incident]:
    """Queue order: incidents to triage first, by their best member's score, newest last alert
    first on a tie; then the others the same way."""
    newest = sorted(incidents, key=lambda i: _when(i.last_seen), reverse=True)
    by_score = sorted(newest, key=lambda i: -i.score)
    return sorted(by_score, key=lambda i: i.disposition != "to_triage")
