"""Fact proposals from recurrence (ADR-023 section 4). Deterministic: no model involved.

Deliberately narrow, because an accepted proposal changes what is reported as a true positive:
only hosts and addresses the asset inventory knows are proposed (never a process name, an
account or a word the model put among the entities), and only for techniques whose every ATT&CK
tactic is one that routine administration also produces (``ADMIN_TACTICS``): a recurring
credential dump or scheduled task is never suggested as explained.

Looks at the supported findings of an operation's missions and groups them by *(entity, sorted
set of techniques)*. A pair that comes back - at least ``min_findings`` findings on at least
``min_days`` distinct days, none of them confirmed malicious by an analyst - becomes a
``proposed`` fact whose ``explains_techniques`` is that technique set. A proposal, like every
proposal (ADR-016), is inert until a human accepts it. Recurrence is not innocence (a beacon
recurs too): the proposal is a hint for a human and states the numbers it rests on.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import date

from pydantic import BaseModel, Field
from sqlalchemy import select

from ogar.db.models import GraphNodeRow, MissionRow, as_utc
from ogar.db.session import SessionFactory
from ogar.domain.models import Actor, Operation
from ogar.graphs.kinds import Graph, covers_all, explaining_facts, finding_match_key
from ogar.knowledge.models import MAX_EXPLAINS, MAX_STATEMENT, FactStatus, FactView, Role
from ogar.knowledge.reviews import ReviewService, draft_fact_from_finding
from ogar.knowledge.service import KnowledgeError, KnowledgeService

log = logging.getLogger("ogar.knowledge.recurrence")

PROPOSER = Actor(type="system", id="recurrence")
#: subject kinds a recurrence proposal may name
PROPOSABLE_KINDS = frozenset({"host", "ip"})
#: a technique is proposable only when ALL its tactics are in this set
ADMIN_TACTICS = frozenset({"discovery", "lateral-movement", "execution"})
_LOAD_CAP = 20_000


class RecurrenceSkip(BaseModel):
    subject_kind: str
    subject: str
    techniques: list[str]
    #: active_fact | proposal_waiting | proposal_rejected | refused (the store said no)
    reason: str


class RecurrenceResult(BaseModel):
    #: pairs that met the thresholds
    candidates: int = 0
    #: recurring pairs never offered: a tactic outside ADMIN_TACTICS or an unknown technique
    not_admin_like: int = 0
    proposed: list[FactView] = Field(default_factory=list)
    skipped: list[RecurrenceSkip] = Field(default_factory=list)


@dataclass
class _Pair:
    subject_kind: str
    subject: str
    techniques: tuple[str, ...]
    findings: set[uuid.UUID] = field(default_factory=set)
    days: set[date] = field(default_factory=set)
    keys: set[str] = field(default_factory=set)


def _statement(pair: _Pair) -> str:
    first, last = min(pair.days), max(pair.days)
    head = (
        f"Recurring on {pair.subject}: {len(pair.findings)} supported findings on "
        f"{len(pair.days)} days ({first.isoformat()} to {last.isoformat()}) for "
    )
    tail = ". Suggested by repetition only, not proof it is benign; review before accepting."
    techniques = ", ".join(pair.techniques)
    room = MAX_STATEMENT - len(head) - len(tail)
    if len(techniques) > room:
        techniques = techniques[: max(room - 3, 0)].rstrip(", ") + "..."
    return head + techniques + tail


async def _supported_findings(sessions: SessionFactory, operation: Operation) -> list[GraphNodeRow]:
    """Findings of the operation's missions whose hypothesis is ``supported``."""
    missions = select(MissionRow.id).where(MissionRow.operation_id == operation.id)
    async with sessions() as session:
        rows = (
            (
                await session.execute(
                    select(GraphNodeRow)
                    .where(
                        GraphNodeRow.graph == Graph.HUNT.value,
                        GraphNodeRow.kind.in_(("finding", "hypothesis")),
                        GraphNodeRow.mission_id.in_(missions),
                    )
                    .limit(_LOAD_CAP)
                )
            )
            .scalars()
            .all()
        )
    supported = {
        str(r.id) for r in rows if r.kind == "hypothesis" and r.props.get("status") == "supported"
    }
    return [r for r in rows if r.kind == "finding" and r.props.get("hypothesis_id") in supported]


async def _tactics(sessions: SessionFactory) -> dict[str, frozenset[str]]:
    """Technique id -> its ATT&CK tactics, from the local STIX graph."""
    async with sessions() as session:
        rows = await session.execute(
            select(GraphNodeRow.dedup_key, GraphNodeRow.props).where(
                GraphNodeRow.graph == Graph.THREAT.value, GraphNodeRow.kind == "technique"
            )
        )
        return {str(k).upper(): frozenset(p.get("tactics") or []) for k, p in rows.all()}


def admin_like(techniques: tuple[str, ...], tactics: dict[str, frozenset[str]]) -> bool:
    """Every technique is known and all of its tactics are ones administration produces."""
    return all(tactics.get(t) and tactics[t] <= ADMIN_TACTICS for t in techniques)


async def _known_subjects(knowledge: KnowledgeService, environment: str) -> set[str]:
    """Names and addresses of inventoried assets, lower-cased."""
    known: set[str] = set()
    for asset in await knowledge.list_assets(environment, limit=5000):
        known.add(asset.key.lower())
        known.update(n.lower() for n in asset.names)
        known.update(i.lower() for i in asset.ips)
    return known


async def propose_recurring(
    sessions: SessionFactory,
    knowledge: KnowledgeService,
    reviews: ReviewService,
    operation: Operation,
    *,
    min_findings: int = 3,
    min_days: int = 2,
) -> RecurrenceResult:
    """Propose facts for the *(entity, technique set)* pairs that recur in ``operation``.

    A pair needs ``min_findings`` distinct findings on ``min_days`` distinct UTC days and no
    finding whose latest analyst review is ``confirmed``. It is skipped when an active fact
    already explains it, when a proposal for the entity is waiting, or when a human rejected a
    proposal that explains it. Findings without techniques and entities that parse as no
    subject are ignored. One proposal per entity per run (the biggest pair first)."""
    environment = operation.environment
    rows = await _supported_findings(sessions, operation)
    known = await _known_subjects(knowledge, environment)
    tactics = await _tactics(sessions)
    latest = await reviews.reviews_for(environment, [finding_match_key(r.props) for r in rows])
    pairs: dict[tuple[str, str, tuple[str, ...]], _Pair] = {}
    for row in rows:
        techniques = tuple(
            sorted(
                {
                    str(t).strip().upper()
                    for t in row.props.get("technique_ids") or []
                    if str(t).strip()
                }
            )
        )
        if not techniques:
            continue
        key = finding_match_key(row.props)
        for draft in draft_fact_from_finding(row.props, "recurrence"):
            if draft.subject_kind.value not in PROPOSABLE_KINDS or (
                draft.subject.lower() not in known
                and draft.subject.lower().split(".", 1)[0] not in known
            ):
                continue
            ident = (draft.subject_kind.value, draft.subject, techniques)
            pair = pairs.setdefault(ident, _Pair(*ident))
            pair.findings.add(row.id)
            pair.days.add(as_utc(row.created_at).date())
            pair.keys.add(key)

    result = RecurrenceResult()
    recurring = [
        p
        for p in pairs.values()
        if len(p.findings) >= min_findings
        and len(p.days) >= min_days
        and not any(latest[k].verdict == "confirmed" for k in p.keys if k in latest)
        and len(p.techniques) <= MAX_EXPLAINS
    ]
    ready = [p for p in recurring if admin_like(p.techniques, tactics)]
    result.not_admin_like = len(recurring) - len(ready)
    result.candidates = len(ready)
    if not ready:
        return result
    existing = await knowledge.list_facts(environment, status="all")
    handled: set[tuple[str, str]] = set()
    for pair in sorted(ready, key=lambda p: (-len(p.findings), p.subject, p.techniques)):

        def skip(reason: str, pair: _Pair = pair) -> None:
            result.skipped.append(
                RecurrenceSkip(
                    subject_kind=pair.subject_kind,
                    subject=pair.subject,
                    techniques=list(pair.techniques),
                    reason=reason,
                )
            )

        subject = (pair.subject_kind, pair.subject)
        if subject in handled:
            skip("proposal_waiting")  # this run already proposed one for the entity
            continue
        if explaining_facts(
            pair.techniques, await knowledge.facts_for(environment, [pair.subject])
        ):
            skip("active_fact")
            continue
        same = [f for f in existing if (f.subject_kind, f.subject) == subject]
        if any(f.status == FactStatus.PROPOSED for f in same):
            skip("proposal_waiting")
            continue
        if any(
            f.status == FactStatus.REJECTED and covers_all(pair.techniques, f.explains_techniques)
            for f in same
        ):
            skip("proposal_rejected")
            continue
        try:
            proposed = await knowledge.propose_fact(
                environment,
                subject=pair.subject,
                kind=pair.subject_kind,
                role=Role.OTHER.value,
                statement=_statement(pair),
                actor=PROPOSER,
                source_ref=f"recurrence:operation:{operation.id}",
                explains_techniques=pair.techniques,
            )
        except KnowledgeError as exc:
            log.info("recurrence proposal for %s refused: %s", pair.subject, exc)
            skip("refused")
            continue
        handled.add(subject)
        result.proposed.append(proposed)
    return result
