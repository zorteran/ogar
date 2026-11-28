"""Missions whose driver died (server restart, killed CLI) are marked interrupted.

A mission is driven by one process holding its lease (:mod:`ogar.hunt.lease`); the lease
disappears with the process. So a mission that is ``running`` (or ``open`` with intents a
worker had claimed) while its lease can be taken has nobody driving it. A mission another
process is driving (``ogar mission run`` in a terminal) keeps its lease, is never touched.

``queued`` missions (waiting for a slot of the mission gate, :mod:`ogar.hunt.gate`) hold no
lease and have done no work. After a restart of ``ogar serve`` the ones started from the API
are simply started again, in creation order (:func:`queued_to_restart`); the ones the
alert-triage queue was driving (``input_kind == "alert"``) are marked interrupted like a
running one, because the triage that would judge them died with the process, and their alert
group goes back to ``failed`` to be triaged again. This assumes one ``ogar serve`` per
database: a second server on the same database would also see the first one's queue.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass

from sqlalchemy import ColumnElement, select

from ogar.agents.deps import Deps
from ogar.db.models import MissionRow
from ogar.domain.models import Actor
from ogar.hunt.lease import MissionBusyError, mission_lease

log = logging.getLogger(__name__)

RECOVERY = Actor(type="system", id="recovery")
INTERRUPTED = "interrupted: server restarted"


@dataclass
class Recovered:
    mission_id: uuid.UUID
    operation_id: uuid.UUID
    intents_failed: int


async def is_driven(deps: Deps, mission_id: uuid.UUID) -> bool:
    """Does a process (this one or another) hold the mission's lease right now?"""
    try:
        async with mission_lease(deps.sessions, mission_id):
            return False
    except MissionBusyError:
        return True


async def fail_interrupted_mission(
    deps: Deps, mission_id: uuid.UUID, reason: str = INTERRUPTED
) -> Recovered | None:
    """Mark one mission interrupted unless something drives it (or it is not unfinished).

    The lease is held while the state is rewritten, so a driver cannot start in between.
    Returns ``None`` when the mission was left alone."""
    try:
        async with mission_lease(deps.sessions, mission_id):
            mission = await deps.hunt.get_mission(mission_id)
            stuck = await deps.hunt.running_intents(mission_id)
            if mission.status not in ("running", "open", "queued") or (
                mission.status == "open" and not stuck
            ):
                return None
            for intent_id in stuck:
                await deps.hunt.finish_intent(
                    mission_id, intent_id, reason, failed=True, actor=RECOVERY
                )
            await deps.hunt.fail_mission(
                mission_id,
                f"Interrupted: the process driving this mission ended before it finished "
                f"({reason}). Resume it or start a follow-up mission.",
                RECOVERY,
            )
            return Recovered(mission_id, mission.operation_id, len(stuck))
    except MissionBusyError:
        return None  # someone is driving it


async def queued_to_restart(deps: Deps) -> list[tuple[uuid.UUID, uuid.UUID]]:
    """``(operation_id, mission_id)`` of the missions that were waiting in the gate when the
    previous process ended, oldest first. Alert-triage missions are not among them (see the
    module docstring); the caller starts these again through the gate."""
    async with deps.sessions() as session:
        rows = (
            await session.execute(
                select(MissionRow.operation_id, MissionRow.id)
                .where(MissionRow.status == "queued", MissionRow.input_kind != "alert")
                .order_by(MissionRow.created_at, MissionRow.id)
            )
        ).all()
    return [(op_id, mission_id) for op_id, mission_id in rows]


async def recover_interrupted(
    deps: Deps, operation_id: uuid.UUID | None = None, *, include_queued: bool = False
) -> list[Recovered]:
    """Mark every undriven unfinished mission interrupted (all operations, or one), and send
    the alert group each belonged to back to ``failed`` so it can be triaged again.

    ``include_queued``: also the alert-triage missions waiting in a gate. Only the server at
    its own startup says so: the queue lives in the memory of the process that owns it, so
    from another process (``ogar mission recover``) a queued mission looks the same as an
    orphaned one and is left alone."""
    from ogar.hunt import alert_queue  # local: alert_queue imports this module
    from ogar.services import operations

    async with deps.sessions() as session:
        wanted: ColumnElement[bool] = MissionRow.status.in_(("running", "open"))
        if include_queued:
            wanted = wanted | ((MissionRow.status == "queued") & (MissionRow.input_kind == "alert"))
        stmt = select(MissionRow.id).where(wanted)
        if operation_id is not None:
            stmt = stmt.where(MissionRow.operation_id == operation_id)
        ids = list((await session.execute(stmt)).scalars())
    done: list[Recovered] = []
    for mission_id in ids:
        try:
            recovered = await fail_interrupted_mission(deps, mission_id)
        except Exception:
            log.exception("recovering mission %s failed", mission_id)
            continue
        if recovered is not None:
            done.append(recovered)
            log.warning(
                "mission %s was interrupted (%d running intent(s) failed)",
                mission_id,
                recovered.intents_failed,
            )
    for recovered in done:
        try:
            async with deps.sessions() as session:
                operation = await operations.get_operation(session, recovered.operation_id)
            await alert_queue.fail_groups_of_mission(
                deps, operation, recovered.mission_id, INTERRUPTED
            )
        except Exception:
            log.exception("resetting the alert group of mission %s failed", recovered.mission_id)
    return done
