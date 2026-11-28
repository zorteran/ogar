"""Re-running a mission on a new time window, diffing the results, and recurring schedules."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from pydantic import BaseModel, Field
from sqlalchemy import select, update

from ogar.agents.deps import Deps
from ogar.audit import log as audit
from ogar.db.models import HuntScheduleRow, MissionRow, OperationRow, as_utc
from ogar.domain.models import Actor, Operation, TimeRange
from ogar.graphs.kinds import Traffic, finding_match_key
from ogar.hunt.service import HuntError
from ogar.knowledge.reviews import KNOWN_VERDICTS

SCHEDULER = Actor(type="system", id="scheduler")


class KnownFinding(BaseModel):
    """A finding of the current run whose identity an analyst already judged a false positive or
    expected (ADR-016). Reported apart from the new findings, never dropped."""

    title: str
    verdict: str
    reviewer: str
    reviewed_at: datetime
    reason: str
    #: true when the previous run did not have it either
    is_new: bool

    def render(self) -> str:
        label = "false positive" if self.verdict == "false_positive" else "expected"
        seen = "new in this run" if self.is_new else "also in the previous run"
        return (
            f"{self.title} [{label}: {self.reviewer}, {self.reviewed_at.date().isoformat()}: "
            f"{self.reason}] ({seen})"
        )


class MissionDiff(BaseModel):
    previous: str
    current: str
    verdict_changes: list[str] = Field(default_factory=list)
    new_findings: list[str] = Field(default_factory=list)
    gone_findings: list[str] = Field(default_factory=list)
    #: findings present in both runs (newer title); not a change, shown for context
    still_present: list[str] = Field(default_factory=list)
    #: current findings an analyst reviewed as false positive / benign: shown, not "new"
    known_findings: list[KnownFinding] = Field(default_factory=list)
    new_entities: list[str] = Field(default_factory=list)
    gone_entities: list[str] = Field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(
            self.verdict_changes or self.new_findings or self.gone_findings or self.new_entities
        )

    def render(self) -> str:
        if not self.changed and not self.gone_entities and not self.known_findings:
            return "no change against the previous run"
        lines = [f"verdict: {v}" for v in self.verdict_changes]
        lines += [f"NEW finding: {f}" for f in self.new_findings]
        lines += [f"finding no longer present: {f}" for f in self.gone_findings]
        lines += [f"finding still present: {f}" for f in self.still_present]
        lines += [f"KNOWN finding (reviewed): {k.render()}" for k in self.known_findings]
        if self.new_entities:
            lines.append("new entities: " + ", ".join(self.new_entities))
        if self.gone_entities:
            lines.append("entities no longer seen: " + ", ".join(self.gone_entities))
        return "\n".join(lines)


async def clone_for_window(
    deps: Deps, operation: Operation, mission_id: uuid.UUID, window: TimeRange, *, actor: Actor
) -> MissionRow:
    """A new mission with the same hypotheses, restricted to ``window`` (inside the scope)."""
    scope = operation.scope
    if window.start < scope.time_from or window.end > scope.time_to:
        raise HuntError("the new window must lie inside the operation's time window")
    source = await deps.hunt.snapshot(mission_id)
    mission = await deps.hunt.create_mission(
        operation,
        title=f"{source.mission.title} [{window.start:%m-%d %H:%M}–{window.end:%m-%d %H:%M}]"[:300],
        input_text=source.mission.input_text,
        input_kind=source.mission.input_kind,
        actor=actor,
    )
    async with deps.sessions() as session, session.begin():
        row = await session.get(MissionRow, mission.id)
        assert row is not None
        row.window_from, row.window_to = window.start, window.end
        row.parent_mission_id = source.mission.parent_mission_id or mission_id
    for hyp in source.of("hypothesis"):
        p = hyp.props
        if not p["data_sources"]:
            continue  # a telemetry gap does not go away by changing the window
        await deps.hunt.add_hypothesis(
            mission.id,
            statement=p["statement"],
            technique_ids=p["technique_ids"],
            data_sources=p["data_sources"],
            traffic=Traffic(**p["traffic"]) if p.get("traffic") else None,
            hosts=list(p.get("hosts", [])),
            actor=actor,
        )
    return await deps.hunt.get_mission(mission.id)


async def _environment_of(deps: Deps, operation_id: uuid.UUID) -> str:
    async with deps.sessions() as session:
        row = await session.get(OperationRow, operation_id)
    if row is None:
        raise HuntError(f"operation {operation_id} not found")
    return row.environment


async def diff_missions(
    deps: Deps,
    previous_id: uuid.UUID,
    current_id: uuid.UUID,
    *,
    environment: str | None = None,
) -> MissionDiff:
    """What changed between two runs of the same hunt. Deterministic.

    Findings whose identity has a latest review of false positive / benign in the environment
    (of the current mission's operation unless ``environment`` is given) are listed under
    ``known_findings`` instead of ``new_findings`` / ``still_present``; a ``confirmed`` review only
    annotates the title.
    """
    before, after = await deps.hunt.snapshot(previous_id), await deps.hunt.snapshot(current_id)
    result = MissionDiff(previous=str(previous_id), current=str(current_id))
    old = {h.dedup_key: h.props for h in before.of("hypothesis")}
    for hyp in after.of("hypothesis"):
        prior = old.get(hyp.dedup_key)
        if prior and prior["status"] != hyp.props["status"]:
            result.verdict_changes.append(
                f"{hyp.props['statement'][:120]}: {prior['status']} -> {hyp.props['status']}"
            )

    def titles(snapshot: object) -> dict[str, str]:
        # matched by content (techniques + entities), not by the model's wording of the title
        return {finding_match_key(f.props): f.props["title"] for f in snapshot.of("finding")}  # type: ignore[attr-defined]

    def entities(snapshot: object) -> set[str]:
        return {e for f in snapshot.of("finding") for e in f.props["entities"]}  # type: ignore[attr-defined]

    old_titles, new_titles = titles(before), titles(after)
    env = environment or await _environment_of(deps, after.mission.operation_id)
    reviews = await deps.reviews.reviews_for(env, new_titles.keys())
    new_keys: list[str] = []
    same_keys: list[str] = []
    for key in sorted(new_titles):
        review = reviews.get(key)
        in_before = key in old_titles
        if review is not None and review.verdict in KNOWN_VERDICTS:
            result.known_findings.append(
                KnownFinding(
                    title=new_titles[key],
                    verdict=review.verdict,
                    reviewer=review.reviewer,
                    reviewed_at=review.created_at,
                    reason=review.reason,
                    is_new=not in_before,
                )
            )
            continue
        title = new_titles[key]
        if review is not None:  # confirmed: annotate only
            title += f" [confirmed: {review.reviewer}, {review.created_at.date().isoformat()}]"
        (same_keys if in_before else new_keys).append(title)
    result.new_findings = sorted(new_keys)
    result.still_present = sorted(same_keys)
    result.gone_findings = sorted(old_titles[k] for k in old_titles.keys() - new_titles.keys())
    result.new_entities = sorted(entities(after) - entities(before))
    result.gone_entities = sorted(entities(before) - entities(after))
    return result


async def add_schedule(
    deps: Deps,
    operation: Operation,
    mission_id: uuid.UUID,
    *,
    interval_hours: int,
    window_hours: int,
    actor: Actor,
) -> HuntScheduleRow:
    operation.require_writable()
    await deps.hunt.get_mission(mission_id)
    async with deps.sessions() as session, session.begin():
        row = HuntScheduleRow(
            id=uuid.uuid4(),
            operation_id=operation.id,
            mission_id=mission_id,
            interval_hours=interval_hours,
            window_hours=window_hours,
            created_by=str(actor),
        )
        session.add(row)
        audit.record(
            session,
            actor=actor,
            action="schedule.created",
            outcome="ok",
            object_ref=f"hunt_schedule:{row.id}",
            operation_id=operation.id,
            detail={
                "mission": str(mission_id),
                "interval_hours": interval_hours,
                "window_hours": window_hours,
            },
        )
    return row


async def due_schedules(deps: Deps, now: datetime | None = None) -> list[HuntScheduleRow]:
    now = now or datetime.now(UTC)
    async with deps.sessions() as session:
        rows = (
            (
                await session.execute(
                    select(HuntScheduleRow)
                    .join(OperationRow, OperationRow.id == HuntScheduleRow.operation_id)
                    # the schedules of an archived operation do not fire
                    .where(HuntScheduleRow.enabled.is_(True), OperationRow.archived_at.is_(None))
                )
            )
            .scalars()
            .all()
        )
    return [
        r for r in rows
        if r.last_run_at is None or as_utc(r.last_run_at) + timedelta(hours=r.interval_hours) <= now
    ]  # fmt: skip


def schedule_window(
    schedule: HuntScheduleRow, operation: Operation, now: datetime | None = None
) -> TimeRange | None:
    """The sliding window for this run, clipped to the operation scope; None when outside it."""
    now = now or datetime.now(UTC)
    end = min(now, operation.scope.time_to)
    start = max(end - timedelta(hours=schedule.window_hours), operation.scope.time_from)
    return TimeRange(start=start, end=end) if start < end else None


async def claim_schedule(
    deps: Deps, schedule: HuntScheduleRow, now: datetime | None = None
) -> bool:
    """Take the due slot before running it: compare-and-swap on ``last_run_at``.

    Two overlapping ``run-due`` calls (cron overlapping a long run, two replicas) both see the
    schedule as due; only the one whose swap succeeds may run it. The previous value is kept
    in ``schedule.last_run_at`` of the caller's object so :func:`release_schedule` can restore it.
    """
    seen = schedule.last_run_at
    swap = update(HuntScheduleRow).where(
        HuntScheduleRow.id == schedule.id, HuntScheduleRow.enabled.is_(True)
    )
    swap = swap.where(
        HuntScheduleRow.last_run_at.is_(None)
        if seen is None
        else HuntScheduleRow.last_run_at == seen
    )
    async with deps.sessions() as session, session.begin():
        result = await session.execute(swap.values(last_run_at=now or datetime.now(UTC)))
        claimed = bool(result.rowcount)  # type: ignore[attr-defined]
        audit.record(
            session,
            actor=SCHEDULER,
            action="schedule.fired" if claimed else "schedule.skipped",
            outcome="claimed" if claimed else "already_claimed",
            object_ref=f"hunt_schedule:{schedule.id}",
            operation_id=schedule.operation_id,
        )
    return claimed


async def release_schedule(
    deps: Deps, schedule: HuntScheduleRow, previous: datetime | None, *, reason: str
) -> None:
    """Give the slot back after a failed or interrupted run, so the next call retries it."""
    async with deps.sessions() as session, session.begin():
        await session.execute(
            update(HuntScheduleRow)
            .where(HuntScheduleRow.id == schedule.id)
            .values(last_run_at=previous)
        )
        audit.record(
            session,
            actor=SCHEDULER,
            action="schedule.released",
            outcome=reason,
            object_ref=f"hunt_schedule:{schedule.id}",
            operation_id=schedule.operation_id,
        )


async def mark_run(
    deps: Deps, schedule_id: uuid.UUID, mission_id: uuid.UUID, now: datetime | None = None
) -> None:
    async with deps.sessions() as session, session.begin():
        row = await session.get(HuntScheduleRow, schedule_id)
        assert row is not None
        if now is not None:
            row.last_run_at = now
        row.last_mission_id = mission_id
        audit.record(
            session,
            actor=SCHEDULER,
            action="schedule.completed",
            outcome="ok",
            object_ref=f"hunt_schedule:{schedule_id}",
            operation_id=row.operation_id,
            detail={"mission": str(mission_id)},
        )
