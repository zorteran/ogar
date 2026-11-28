"""Detection Review: per-rule facts and maturity indicators (in the spirit of Elastic's DEBMM).

Everything is counted from the graphs, the action log and - when the alerts index is inside
the operation scope - from the SIEM. Nothing here is estimated by an LLM.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import select

from ogar.agents.deps import Deps
from ogar.analytics.query_builder import BuildError, EventQuery, Filter
from ogar.audit import log as audit
from ogar.backends.base import BackendError
from ogar.db.models import ActionRequestRow, GraphNodeRow, MissionRow, as_utc
from ogar.domain.models import Actor, Operation, QueryContext
from ogar.graphs import store
from ogar.graphs.kinds import DetectionCandidate, DetectionFeedback, Graph
from ogar.hunt.service import short
from ogar.services.query import SourceError

REVIEWER = Actor(type="system", id="detection-review")
STAGES = ("requirements", "build", "tuning", "runbook", "production")
ALERT_ROWS = 1000
ALERT_RULE_FIELDS = ("kibana.alert.rule.name", "rule.name")


class RuleReview(BaseModel):
    candidate: str
    mission: str
    title: str
    kind: str
    stage: str
    validated: bool
    has_tests: bool
    has_triage_guide: bool
    backtest_hits: int
    backtest_fp_ratio: float
    emulation: str  # detected | missed | not_run | none
    published: str  # executed | pending | none
    #: the source the rule is written for, when it is not the primary one
    source: str | None = None
    alerts: int | None = None  # None = alerts index not in scope
    true_positives: int = 0
    false_positives: int = 0
    fp_rate: float | None = None
    hours_hypothesis_to_candidate: float | None = None
    hours_hypothesis_to_production: float | None = None


class ReviewSummary(BaseModel):
    rules: list[RuleReview] = Field(default_factory=list)
    indicators: dict[str, Any] = Field(default_factory=dict)


async def _alert_counts(
    deps: Deps, operation: Operation, source: str | None = None
) -> dict[str, int] | None:
    """Alerts per rule name on ONE source (None = the primary); None when its alert field is not
    in scope there or the source cannot be asked. Counts of two sources are never added."""
    name = source or deps.query.primary_of(operation)
    try:
        # alerts are what is counted here: the alert indices stay in, unlike event queries
        targets = ", ".join(deps.query.targets_for(operation, name, include_alerts=True))
        known = await deps.query.fields_for(operation, name, include_alerts=True)
    except (SourceError, BackendError):
        return None
    field = next((f for f in ALERT_RULE_FIELDS if f in known), None)
    if field is None:
        return None
    try:
        outcome, _ = await deps.events.events(
            QueryContext(operation=operation, actor=REVIEWER),
            EventQuery(
                filters=[Filter(field=field, op="exists")], group_by=[field], limit=ALERT_ROWS
            ),
            f"FROM {targets} | WHERE {field} IS NOT NULL "
            f"| STATS count = COUNT(*) BY {field} | SORT count DESC",
            source=name,
            targets=targets,
        )
    except BuildError:
        return None
    if not outcome.ok or outcome.evidence_ref is None:
        return None
    columns, rows = deps.query.load_rows(outcome.evidence_ref)
    idx = {c: i for i, c in enumerate(columns)}
    return {str(r[idx[field]]): int(r[idx["count"]]) for r in rows}


async def review(deps: Deps, operation: Operation) -> ReviewSummary:
    async with deps.sessions() as session:
        missions = {
            m.id: m
            for m in (
                await session.execute(
                    select(MissionRow).where(MissionRow.operation_id == operation.id)
                )
            ).scalars()
        }
        nodes = (
            list(
                (
                    await session.execute(
                        select(GraphNodeRow).where(
                            GraphNodeRow.graph == Graph.HUNT.value,
                            GraphNodeRow.mission_id.in_(list(missions)),
                            GraphNodeRow.kind.in_(
                                [
                                    "detection_candidate",
                                    "emulation_result",
                                    "detection_feedback",
                                    "finding",
                                    "hypothesis",
                                ]
                            ),
                        )
                    )
                ).scalars()
            )
            if missions
            else []
        )
        actions = list(
            (
                await session.execute(
                    select(ActionRequestRow).where(ActionRequestRow.operation_id == operation.id)
                )
            ).scalars()
        )
    primary = deps.query.primary_of(operation)
    candidates = [n for n in nodes if n.kind == "detection_candidate"]
    # one alert count per source a rule was written for (the primary always, as before)
    wanted = list(dict.fromkeys([primary, *(n.props.get("source") or primary for n in candidates)]))
    alerts_by_source = {name: await _alert_counts(deps, operation, name) for name in wanted}
    by_kind: dict[str, list[GraphNodeRow]] = {}
    for node in nodes:
        by_kind.setdefault(node.kind, []).append(node)
    by_id = {str(n.id): n for n in nodes}
    summary = ReviewSummary()
    for cand in sorted(by_kind.get("detection_candidate", []), key=lambda n: n.created_at):
        p = cand.props
        cid = str(cand.id)
        emulations = sorted(
            (e for e in by_kind.get("emulation_result", []) if e.props["candidate_id"] == cid),
            key=lambda n: n.created_at,
        )
        feedback = [
            f.props for f in by_kind.get("detection_feedback", []) if f.props["candidate_id"] == cid
        ]
        tp = sum(f["count"] for f in feedback if f["verdict"] == "true_positive")
        fp = sum(f["count"] for f in feedback if f["verdict"] == "false_positive")
        published = [
            a.status
            for a in actions
            if a.params.get("candidate") == cid and a.kind != "emulation.run"
        ]
        finding = by_id.get(p["finding_id"])
        hypothesis = by_id.get(finding.props.get("hypothesis_id") or "") if finding else None
        to_candidate = to_production = None
        if hypothesis is not None:
            start = as_utc(hypothesis.created_at)
            to_candidate = round((as_utc(cand.created_at) - start).total_seconds() / 3600, 2)
            prod = p.get("stage_history", {}).get("production")
            if prod:
                to_production = round(
                    (datetime.fromisoformat(prod) - start).total_seconds() / 3600, 2
                )
        files = list(p["artifact_refs"])
        rule_source = p.get("source") or primary
        alerts = alerts_by_source[rule_source]
        summary.rules.append(
            RuleReview(
                candidate=short(cand.id),
                mission=missions[cand.mission_id].title if cand.mission_id in missions else "?",
                title=p["title"],
                kind=p["kind"],
                stage=p.get("stage", "build"),
                validated=bool(p["validation"].get("ok")),
                has_tests=any(f.startswith("tests/") for f in files),
                has_triage_guide=any(f.startswith("triage/") for f in files),
                backtest_hits=int(p["backtest"].get("total_hits") or 0),
                backtest_fp_ratio=float(p["backtest"].get("fp_ratio") or 0.0),
                source=rule_source if rule_source != primary else None,
                emulation=emulations[-1].props["verdict"] if emulations else "none",
                published="executed"
                if "executed" in published
                else ("pending" if "pending" in published else "none"),
                alerts=alerts.get(p["title"], 0) if alerts is not None else None,
                true_positives=tp,
                false_positives=fp,
                fp_rate=round(fp / (tp + fp), 3) if tp + fp else None,
                hours_hypothesis_to_candidate=to_candidate,
                hours_hypothesis_to_production=to_production,
            )
        )
    rules = summary.rules
    n = len(rules)

    def pct(count: int) -> float:
        return round(100 * count / n, 1) if n else 0.0

    lead = [
        r.hours_hypothesis_to_candidate
        for r in rules
        if r.hours_hypothesis_to_candidate is not None
    ]
    rated = [r.fp_rate for r in rules if r.fp_rate is not None]
    summary.indicators = {
        "rules": n,
        "by_stage": {s: sum(1 for r in rules if r.stage == s) for s in STAGES},
        "pct_validated": pct(sum(r.validated for r in rules)),
        "pct_with_tests": pct(sum(r.has_tests for r in rules)),
        "pct_with_triage_guide": pct(sum(r.has_triage_guide for r in rules)),
        "pct_emulation_detected": pct(sum(r.emulation == "detected" for r in rules)),
        "pct_never_emulated": pct(sum(r.emulation == "none" for r in rules)),
        "pct_in_repository": pct(sum(r.published == "executed" for r in rules)),
        "mean_hours_hypothesis_to_candidate": round(sum(lead) / len(lead), 2) if lead else None,
        "mean_fp_rate_from_feedback": round(sum(rated) / len(rated), 3) if rated else None,
        "alerts_visible": all(c is not None for c in alerts_by_source.values()),
    }
    if len(alerts_by_source) > 1:  # per source, only when rules for other sources exist
        summary.indicators["alerts_visible_by_source"] = {
            name: counts is not None for name, counts in alerts_by_source.items()
        }
    return summary


async def _update_candidate(deps: Deps, candidate: GraphNodeRow, props: DetectionCandidate) -> None:
    async with deps.sessions() as session, session.begin():
        node = await store.get_node(session, candidate.id)
        assert node is not None
        await store.set_props(session, node, props)


async def set_stage(
    deps: Deps,
    candidate: GraphNodeRow,
    stage: Literal["requirements", "build", "tuning", "runbook", "production"],
    *,
    actor: Actor | None = None,
    operation_id: uuid.UUID | None = None,
) -> DetectionCandidate:
    """Move a detection through its lifecycle; the time of each stage is kept for lead-time
    metrics. With ``actor`` the change leaves an audit row."""
    if candidate.mission_id is not None:  # an archived operation is read-only
        await deps.hunt.assert_writable(candidate.mission_id)
    props = DetectionCandidate.model_validate(candidate.props)
    previous = props.stage
    props.stage = stage
    props.stage_history[stage] = datetime.now(UTC).isoformat()
    async with deps.sessions() as session, session.begin():
        node = await store.get_node(session, candidate.id)
        assert node is not None
        await store.set_props(session, node, props)
        if actor is not None:
            audit.record(
                session,
                actor=actor,
                action="detection.stage_set",
                outcome=stage,
                object_ref=f"detection_candidate:{candidate.id}",
                operation_id=operation_id,
                detail={"from": previous, "to": stage},
            )
    return props


async def add_feedback(
    deps: Deps,
    operation: Operation,
    candidate: GraphNodeRow,
    *,
    verdict: Literal["true_positive", "false_positive"],
    count: int,
    comment: str | None,
    actor: Actor,
) -> None:
    assert candidate.mission_id is not None
    operation.require_writable()
    async with deps.sessions() as session, session.begin():
        await store.upsert_node(
            session,
            graph=Graph.HUNT,
            scope=str(candidate.mission_id),
            kind="detection_feedback",
            props=DetectionFeedback(
                uid=uuid.uuid4().hex,
                candidate_id=str(candidate.id),
                verdict=verdict,
                count=count,
                comment=comment,
                author=str(actor),
            ),
            classification=operation.classification,
            actor=actor,
            mission_id=candidate.mission_id,
        )
