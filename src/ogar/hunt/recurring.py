"""Re-running a mission on a new time window, diffing the results, and recurring schedules."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from pydantic import BaseModel, Field
from sqlalchemy import select

from ogar.agents.deps import Deps
from ogar.db.models import HuntScheduleRow, MissionRow, as_utc
from ogar.domain.models import Actor, Operation, TimeRange
from ogar.graphs.kinds import Traffic
from ogar.hunt.service import HuntError

SCHEDULER = Actor(type="system", id="scheduler")


class MissionDiff(BaseModel):
    previous: str
    current: str
    verdict_changes: list[str] = Field(default_factory=list)
    new_findings: list[str] = Field(default_factory=list)
    gone_findings: list[str] = Field(default_factory=list)
    new_entities: list[str] = Field(default_factory=list)
    gone_entities: list[str] = Field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(
            self.verdict_changes or self.new_findings or self.gone_findings or self.new_entities
        )

    def render(self) -> str:
        if not self.changed and not self.gone_entities:
            return "no change against the previous run"
        lines = [f"verdict: {v}" for v in self.verdict_changes]
        lines += [f"NEW finding: {f}" for f in self.new_findings]
        lines += [f"finding no longer present: {f}" for f in self.gone_findings]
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


async def diff_missions(deps: Deps, previous_id: uuid.UUID, current_id: uuid.UUID) -> MissionDiff:
    """What changed between two runs of the same hunt. Deterministic."""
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
        return {f.dedup_key: f.props["title"] for f in snapshot.of("finding")}  # type: ignore[attr-defined]

    def entities(snapshot: object) -> set[str]:
        return {e for f in snapshot.of("finding") for e in f.props["entities"]}  # type: ignore[attr-defined]

    old_titles, new_titles = titles(before), titles(after)
    result.new_findings = sorted(new_titles[k] for k in new_titles.keys() - old_titles.keys())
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
    return row


async def due_schedules(deps: Deps, now: datetime | None = None) -> list[HuntScheduleRow]:
    now = now or datetime.now(UTC)
    async with deps.sessions() as session:
        rows = (
            (
                await session.execute(
                    select(HuntScheduleRow).where(HuntScheduleRow.enabled.is_(True))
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


async def mark_run(
    deps: Deps, schedule_id: uuid.UUID, mission_id: uuid.UUID, now: datetime | None = None
) -> None:
    async with deps.sessions() as session, session.begin():
        row = await session.get(HuntScheduleRow, schedule_id)
        assert row is not None
        row.last_run_at = now or datetime.now(UTC)
        row.last_mission_id = mission_id
