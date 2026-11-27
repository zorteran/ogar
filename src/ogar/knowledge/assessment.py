"""Read-time assessment of hypotheses and findings (ADR-023).

The pure rules live in ``ogar.graphs.kinds`` (``hypothesis_assessment`` and friends). This module
fetches what they need - which of the pinned facts are active *now*, and the latest analyst review
of each finding identity - and applies them. Nothing is stored: revoking a fact or reviewing a
finding changes the result the next time somebody asks.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from pydantic import BaseModel, Field

from ogar.graphs.kinds import (
    Assessment,
    finding_explained_by,
    finding_match_key,
    hypothesis_assessment,
    hypothesis_explained_by,
)
from ogar.knowledge.reviews import ReviewService
from ogar.knowledge.service import KnowledgeService


class HypothesisAssessment(BaseModel):
    #: ``None`` unless the hypothesis is ``supported``
    assessment: Assessment | None = None
    #: active facts that explain at least one finding of the hypothesis
    explained_by: list[str] = Field(default_factory=list)


class Assessments(BaseModel):
    #: hypothesis node id -> assessment
    hypotheses: dict[str, HypothesisAssessment] = Field(default_factory=dict)
    #: finding node id -> active facts that explain it now
    findings: dict[str, list[str]] = Field(default_factory=dict)


async def assess(
    knowledge: KnowledgeService,
    reviews: ReviewService,
    environment: str,
    *,
    hypotheses: Iterable[tuple[str, Mapping[str, Any]]],
    findings: Iterable[tuple[str, Mapping[str, Any]]],
) -> Assessments:
    """Assess ``hypotheses`` (node id, props) against ``findings`` (node id, props; the link is
    the finding's ``hypothesis_id``). The sets may be wider than needed; only matching findings
    count."""
    hyps = list(hypotheses)
    found = list(findings)
    refs = {r for _, p in found for r in p.get("explained_by") or []}
    active: Mapping[str, Sequence[str]] = (
        await knowledge.active_explains(environment, refs) if refs else {}
    )
    latest = await reviews.reviews_for(environment, [finding_match_key(p) for _, p in found])
    verdicts = {key: view.verdict for key, view in latest.items()}
    out = Assessments(findings={fid: finding_explained_by(p, active) for fid, p in found})
    for hid, props in hyps:
        mine = [p for _, p in found if p.get("hypothesis_id") == hid]
        out.hypotheses[hid] = HypothesisAssessment(
            assessment=hypothesis_assessment(
                str(props.get("status", "open")), mine, active_facts=active, reviews=verdicts
            ),
            explained_by=hypothesis_explained_by(mine, active),
        )
    return out
