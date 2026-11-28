"""Analyst review of findings (ADR-016).

A review attaches a verdict (``confirmed`` / ``false_positive`` / ``benign``) and a reason to the
*identity* of a finding (``finding_match_key``: techniques + entities), within an environment, so
it carries over to later missions and operations of that environment. Reviews are append-only;
the latest one for a key is in force. A review is an annotation: it never hides, drops or
down-ranks a finding, and nothing here feeds an LLM instruction to skip anything.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.audit import log as audit
from ogar.db.models import FindingReviewRow, GraphNodeRow, MissionRow, as_utc
from ogar.db.session import SessionFactory
from ogar.domain.models import Actor, Operation
from ogar.graphs.kinds import Graph, finding_match_key
from ogar.knowledge.models import FactDraft, FactView, Role, SubjectKind
from ogar.knowledge.service import KnowledgeService
from ogar.knowledge.subjects import SubjectError, normalise_subject, suggest_kind

Verdict = Literal["confirmed", "false_positive", "benign"]
VERDICTS: tuple[str, ...] = ("confirmed", "false_positive", "benign")
#: verdicts that make a finding "known" in a re-run diff (reported separately, never dropped)
KNOWN_VERDICTS = frozenset({"false_positive", "benign"})
MAX_REASON = 500
_FINDING_LOAD_CAP = 5000


class ReviewError(ValueError):
    """Invalid input or unknown finding; the message is meant for the person who typed it."""


class ReviewView(BaseModel):
    id: str
    environment: str
    operation_id: str
    mission_id: str | None
    finding_key: str
    finding_title: str
    verdict: str
    reason: str
    reviewer: str
    created_at: datetime
    classification: str


class ReviewResult(BaseModel):
    review: ReviewView
    #: facts proposed together with the review (status ``proposed``, awaiting a decision)
    proposed_facts: list[FactView] = []


def _view(row: FindingReviewRow) -> ReviewView:
    return ReviewView(
        id=str(row.id),
        environment=row.environment,
        operation_id=str(row.operation_id),
        mission_id=str(row.mission_id) if row.mission_id else None,
        finding_key=row.finding_key,
        finding_title=row.finding_title,
        verdict=row.verdict,
        reason=row.reason,
        reviewer=row.reviewer,
        created_at=as_utc(row.created_at),
        classification=row.classification,
    )


def draft_fact_from_finding(props: Mapping[str, Any], reason: str) -> list[FactDraft]:
    """One draft per entity of the finding that parses as a valid subject (host, ip, cidr,
    account, process, domain); the statement is the analyst's reason. Pure: the analyst chooses
    which drafts to keep, nothing is created here."""
    statement = " ".join(reason.split())[:MAX_REASON]
    if not statement:
        return []
    drafts: dict[tuple[str, str], FactDraft] = {}
    for entity in props.get("entities") or []:
        text = str(entity).strip()
        kind = suggest_kind(text)
        if kind is None:
            continue
        if kind is SubjectKind.PROCESS and "." not in text.replace("\\", "/").rsplit("/", 1)[-1]:
            # "/api/v1/checkin" is a URL path, not a program: only offer names with an extension
            continue
        try:
            subject = normalise_subject(kind, text)
        except SubjectError:  # suggest_kind already checked; keep the helper total anyway
            continue
        drafts.setdefault(
            (kind.value, subject),
            FactDraft(subject_kind=kind, subject=subject, role=Role.OTHER, statement=statement),
        )
    return list(drafts.values())


class ReviewService:
    def __init__(
        self, sessions: SessionFactory, knowledge: KnowledgeService, classification: str = "JAWNE"
    ) -> None:
        self._sessions = sessions
        self._knowledge = knowledge
        self._classification = classification

    async def resolve_finding(
        self, session: AsyncSession, operation: Operation, ref: str
    ) -> GraphNodeRow:
        """A finding of ``operation`` by full node id or hex prefix (the 8-character short id)."""
        wanted = ref.strip().lower().replace("-", "")
        if len(wanted) < 6:
            raise ReviewError(f"finding id {ref!r} is too short; use at least 6 hex characters")
        rows = (
            (
                await session.execute(
                    select(GraphNodeRow)
                    .where(
                        GraphNodeRow.graph == Graph.HUNT.value,
                        GraphNodeRow.kind == "finding",
                        GraphNodeRow.mission_id.in_(
                            select(MissionRow.id).where(MissionRow.operation_id == operation.id)
                        ),
                    )
                    .limit(_FINDING_LOAD_CAP)
                )
            )
            .scalars()
            .all()
        )
        found = [r for r in rows if r.id.hex.startswith(wanted)]
        if not found:
            raise ReviewError(f"no finding {ref!r} in operation {operation.name!r}")
        if len(found) > 1:
            raise ReviewError(f"finding id {ref!r} is ambiguous; use more characters")
        return found[0]

    async def drafts_for(self, operation: Operation, finding: str, reason: str) -> list[FactDraft]:
        async with self._sessions() as session:
            node = await self.resolve_finding(session, operation, finding)
        return draft_fact_from_finding(node.props, reason)

    async def review_finding(
        self,
        operation: Operation,
        finding: str,
        *,
        verdict: str,
        reason: str,
        actor: Actor,
        propose_facts: Sequence[FactDraft] = (),
    ) -> ReviewResult:
        """Record a review (and, optionally, the fact proposals the analyst chose) in one
        transaction, with audit rows. Only a human may review: an agent cannot explain away
        its own finding."""
        operation.require_writable()
        if actor.type != "human":
            raise ReviewError(f"only a human may review a finding (got {actor})")
        if verdict not in VERDICTS:
            raise ReviewError(f"unknown verdict {verdict!r}; use {', '.join(VERDICTS)}")
        reason = " ".join(reason.split())
        if not reason:
            raise ReviewError("a reason is required")
        if len(reason) > MAX_REASON:
            raise ReviewError(f"the reason is longer than {MAX_REASON} characters")
        async with self._sessions() as session, session.begin():
            node = await self.resolve_finding(session, operation, finding)
            key = finding_match_key(node.props)
            row = FindingReviewRow(
                id=uuid.uuid4(),
                environment=operation.environment,
                operation_id=operation.id,
                mission_id=node.mission_id,
                finding_key=key,
                finding_title=str(node.props.get("title", ""))[:300],
                verdict=verdict,
                reason=reason,
                reviewer=str(actor),
                classification=self._classification,
            )
            session.add(row)
            proposed: list[FactView] = []
            for draft in propose_facts:
                try:
                    proposed.append(
                        await self._knowledge.propose_fact(
                            operation.environment,
                            subject=draft.subject,
                            role=draft.role.value,
                            statement=draft.statement,
                            expected=draft.expected_behaviour,
                            kind=draft.subject_kind.value,
                            actor=actor,
                            source_ref=f"finding:{key}",
                            session=session,
                            explains_techniques=draft.explains_techniques,
                        )
                    )
                except ValueError as exc:  # KnowledgeError: the whole review is rolled back
                    raise ReviewError(f"fact proposal {draft.subject!r} rejected: {exc}") from exc
            audit.record(
                session,
                actor=actor,
                action="finding.review",
                outcome="ok",
                object_ref=f"finding:{node.id.hex[:8]}",
                operation_id=operation.id,
                detail={
                    "environment": operation.environment,
                    "finding_key": key,
                    "verdict": verdict,
                    "reason": reason,
                    "mission": str(node.mission_id) if node.mission_id else None,
                    "proposed_facts": [f.ref for f in proposed],
                },
            )
            await session.flush()
            return ReviewResult(review=_view(row), proposed_facts=proposed)

    async def reviews_for(self, environment: str, keys: Iterable[str]) -> dict[str, ReviewView]:
        """The latest review of each key that has one, in ``environment``."""
        wanted = sorted({k for k in keys if k})
        latest: dict[str, FindingReviewRow] = {}
        async with self._sessions() as session:
            for i in range(0, len(wanted), 500):
                rows = (
                    (
                        await session.execute(
                            select(FindingReviewRow).where(
                                FindingReviewRow.environment == environment,
                                FindingReviewRow.finding_key.in_(wanted[i : i + 500]),
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                for r in rows:
                    cur = latest.get(r.finding_key)
                    if cur is None or as_utc(r.created_at) >= as_utc(cur.created_at):
                        latest[r.finding_key] = r
        return {k: _view(r) for k, r in latest.items()}

    async def list_reviews(self, environment: str, limit: int = 500) -> list[ReviewView]:
        """Every review of the environment, newest first (the history, not only the latest)."""
        async with self._sessions() as session:
            rows = (
                (
                    await session.execute(
                        select(FindingReviewRow)
                        .where(FindingReviewRow.environment == environment)
                        .order_by(FindingReviewRow.created_at.desc())
                        .limit(limit)
                    )
                )
                .scalars()
                .all()
            )
        return [_view(r) for r in rows]
