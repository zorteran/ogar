"""Operation phases and their checklists. Every item is a fact the program can check."""

from __future__ import annotations

from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.audit import log as audit
from ogar.db.models import ActionRequestRow, AuditLogRow, MissionRow, OperationRow, QueryLedgerRow
from ogar.domain.models import Actor, Operation, Phase
from ogar.graphs import store
from ogar.graphs.kinds import Graph

ORDER = [Phase.PREPARE, Phase.TERRAIN, Phase.HUNT, Phase.HANDOVER, Phase.AAR]
TITLES = {
    Phase.PREPARE: "Przygotowanie",
    Phase.TERRAIN: "Rozpoznanie terenu",
    Phase.HUNT: "Hunt",
    Phase.HANDOVER: "Ocena i przekazanie",
    Phase.AAR: "AAR",
}


class Item(BaseModel):
    phase: Phase
    key: str
    text: str
    done: bool
    detail: str = ""


class PhaseError(Exception):
    pass


async def _count(session: AsyncSession, stmt: object) -> int:
    return int(await session.scalar(stmt) or 0)  # type: ignore[call-overload]


async def checklist(session: AsyncSession, operation: Operation) -> list[Item]:
    scope_id = str(operation.id)

    async def nodes(kind: str) -> list[dict[str, object]]:
        return [
            n.props for n in await store.nodes(session, graph=Graph.ENV, scope=scope_id, kind=kind)
        ]

    focus = await nodes("threat_focus")
    sensors = await nodes("sensor")
    sources = await nodes("data_source")
    terrain = await nodes("key_terrain")
    baselines = await nodes("baseline")
    missions = (
        (await session.execute(select(MissionRow).where(MissionRow.operation_id == operation.id)))
        .scalars()
        .all()
    )
    hunts = [m for m in missions if m.input_kind != "ioc_sweep"]
    closed = [m for m in hunts if m.status == "closed"]
    audit_actions = set(
        (
            await session.execute(
                select(AuditLogRow.action)
                .where(AuditLogRow.operation_id == operation.id)
                .distinct()
            )
        ).scalars()
    )
    pending = await _count(
        session,
        select(func.count())
        .select_from(ActionRequestRow)
        .where(ActionRequestRow.operation_id == operation.id, ActionRequestRow.status == "pending"),
    )
    queries = await _count(
        session,
        select(func.count())
        .select_from(QueryLedgerRow)
        .where(QueryLedgerRow.operation_id == operation.id),
    )
    focus_set = bool(
        focus
        and (
            focus[0].get("actor_ids") or focus[0].get("report_ids") or focus[0].get("technique_ids")
        )
    )
    known_sensors = [s for s in sensors if s.get("direction") != "unknown"]
    s = operation.scope
    return [
        Item(phase=Phase.PREPARE, key="scope", text="Zakres/ROE zdefiniowany jako kod", done=True,
             detail=f"{', '.join(s.index_patterns)}; {s.time_from:%Y-%m-%d} – {s.time_to:%Y-%m-%d}; akcje: {', '.join(s.allowed_actions) or 'brak'}"),
        Item(phase=Phase.PREPARE, key="focus", text="Przygotowanie wywiadowcze: aktorzy/TTP/raporty w fokusie", done=focus_set,
             detail="ogar cti focus / ogar cti extract -o"),
        Item(phase=Phase.PREPARE, key="plan", text="Plan huntu: lista misji z priorytetami", done=bool(hunts),
             detail=f"{len(hunts)} misji; ogar coverage missions --create N"),
        Item(phase=Phase.TERRAIN, key="discovery", text="Discovery wykonane", done=bool(sources),
             detail=f"{len(sources)} źródeł danych"),
        Item(phase=Phase.TERRAIN, key="visibility", text="Mapa widoczności sond uzupełniona", done=bool(sensors) and len(known_sensors) == len(sensors),
             detail=f"{len(known_sensors)}/{len(sensors)} sond z określonym kierunkiem; ogar sensor set"),
        Item(phase=Phase.TERRAIN, key="key_terrain", text="Key terrain oznaczony", done=bool(terrain),
             detail=f"{len(terrain)} obiektów; ogar terrain import"),
        Item(phase=Phase.TERRAIN, key="baseline", text="Baseline policzony", done=bool(baselines),
             detail=f"{len(baselines)} baseline(ów); ogar baseline compute"),
        Item(phase=Phase.HUNT, key="missions_run", text="Misje huntingowe przeprowadzone", done=bool(closed),
             detail=f"{len(closed)}/{len(hunts)} zamkniętych; {queries} zapytań w ledgerze"),
        Item(phase=Phase.HUNT, key="missions_closed", text="Wszystkie misje zamknięte", done=bool(hunts) and len(closed) == len(hunts),
             detail=", ".join(m.title[:40] for m in hunts if m.status != "closed")[:200]),
        Item(phase=Phase.HANDOVER, key="actions", text="Brak akcji oczekujących na decyzję", done=pending == 0,
             detail=f"{pending} oczekujących; ogar action list"),
        Item(phase=Phase.HANDOVER, key="handover", text="Pakiet przekazania wygenerowany", done="dco.handover" in audit_actions,
             detail="ogar report handover"),
        Item(phase=Phase.AAR, key="aar", text="AAR zapisany (wnioski do pamięci huntów)", done="dco.aar" in audit_actions,
             detail="ogar report aar"),
    ]  # fmt: skip


async def advance(
    session: AsyncSession, operation: Operation, *, actor: Actor, force: bool = False
) -> Phase:
    """Move to the next phase. Refused while the current phase has open items, unless forced
    (the force and its reason are audited)."""
    operation.require_writable()
    index = ORDER.index(operation.phase)
    if index == len(ORDER) - 1:
        raise PhaseError("operation is already in its last phase")
    items = [i for i in await checklist(session, operation) if i.phase == operation.phase]
    open_items = [i.text for i in items if not i.done]
    if open_items and not force:
        raise PhaseError("open checklist items: " + "; ".join(open_items))
    new_phase = ORDER[index + 1]
    row = await session.get(OperationRow, operation.id)
    assert row is not None
    row.phase = new_phase.value
    audit.record(
        session,
        actor=actor,
        action="operation.phase",
        outcome="forced" if open_items else "ok",
        object_ref=f"operation:{operation.id}",
        operation_id=operation.id,
        detail={"from": operation.phase.value, "to": new_phase.value, "open_items": open_items},
    )
    return new_phase
