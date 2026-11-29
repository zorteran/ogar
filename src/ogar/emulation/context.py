"""Findings that overlap OGAR's own emulation: deterministic CONTEXT, never a verdict.

A hunt over a window in which OGAR itself ran an approved emulation will report that activity
as an attack. The executed ``emulation.run`` actions (host, start, finish, technique, test)
are in the action table; this module lines a finding up against them, in code, at read time.
Same spirit as the "known context" of ADR-016: it says "OGAR ran this here then", it does not
say the finding is benign. Nothing is stored and nothing is given to the LLM agents.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select

from ogar.agents.deps import Deps
from ogar.db.models import ActionRequestRow, MissionRow, OperationRow, as_utc
from ogar.domain.models import Operation, TimeRange
from ogar.graphs.kinds import normalise_host
from ogar.knowledge.subjects import parse_ip

EMULATION_RUN = "emulation.run"  # == ogar.emulation.service.EMULATION_RUN
_ASSET_CAP = 20_000


class EmulationContext(BaseModel):
    action_id: str
    operation: str
    host: str
    technique_id: str | None
    test_name: str | None
    started_at: str
    finished_at: str
    #: the request skipped the test's cleanup, so its artefacts may still be on the host
    kept_artifacts: bool


def mission_window(operation: Operation, mission: MissionRow) -> TimeRange:
    """The window the mission's queries effectively ran over: its own when narrower."""
    if mission.window_from and mission.window_to:
        return TimeRange(start=as_utc(mission.window_from), end=as_utc(mission.window_to))
    return TimeRange(start=operation.scope.time_from, end=operation.scope.time_to)


def _norm(value: str) -> str:
    return parse_ip(value) or normalise_host(value)


def _same_technique(finding_ids: Sequence[Any], run_id: Any) -> bool:
    """A run is context for a finding when they name the same technique, or one is the
    other's sub-technique. A side that names none cannot be narrowed, so it still matches."""
    run = str(run_id or "").strip().upper()
    ids = {str(t).strip().upper() for t in finding_ids or [] if str(t).strip()}
    if not ids or not run:
        return True
    for technique in ids:
        if technique == run or technique.startswith(run + ".") or run.startswith(technique + "."):
            return True
    return False


def _parse(value: Any) -> datetime | None:
    try:
        ts = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return as_utc(ts)


async def _aliases(deps: Deps, environment: str) -> dict[str, set[str]]:
    """Identifier -> every identifier of the same inventory asset (key, names, addresses)."""
    out: dict[str, set[str]] = {}
    for asset in await deps.knowledge.list_assets(environment, limit=_ASSET_CAP):
        group = {_norm(asset.key), *(_norm(n) for n in asset.names), *(_norm(i) for i in asset.ips)}
        for ident in group:
            out.setdefault(ident, set()).update(group)
    return out


_Run = tuple[ActionRequestRow, datetime, datetime, set[str]]


async def _executed_runs(
    deps: Deps, environment: str
) -> tuple[dict[Any, str], list[_Run], dict[str, set[str]]]:
    """The executed emulation actions of the ENVIRONMENT (any operation in it): operation names,
    ``(action, started, finished, identifiers of its host)`` per run and the asset aliases."""
    async with deps.sessions() as session:
        ops = {
            row.id: row.name
            for row in (
                await session.execute(
                    select(OperationRow).where(OperationRow.environment == environment)
                )
            ).scalars()
        }
        actions = list(
            (
                await session.execute(
                    select(ActionRequestRow)
                    .where(
                        ActionRequestRow.kind == EMULATION_RUN,
                        ActionRequestRow.status == "executed",
                        ActionRequestRow.operation_id.in_(list(ops)),
                    )
                    .order_by(ActionRequestRow.requested_at)
                )
            ).scalars()
        )
    runs: list[_Run] = []
    aliases: dict[str, set[str]] = {}
    if actions:
        aliases = await _aliases(deps, environment)
        configured = {h.name: h.entities for h in deps.settings.emulation.hosts}
        for action in actions:
            result = action.result or {}
            started, finished = _parse(result.get("started_at")), _parse(result.get("finished_at"))
            host = str(action.params.get("host") or "")
            if started is None or finished is None or not host:
                continue
            idents = {_norm(host), *(_norm(e) for e in configured.get(host, []))}
            for ident in list(idents):
                idents |= aliases.get(ident, set())
            runs.append((action, started, finished, idents))
    return ops, runs, aliases


def _context_of(
    action: ActionRequestRow, ops: Mapping[Any, str], started: datetime, finished: datetime
) -> EmulationContext:
    return EmulationContext(
        action_id=str(action.id),
        operation=ops[action.operation_id],
        host=str(action.params["host"]),
        technique_id=action.params.get("technique_id"),
        test_name=action.params.get("test_name"),
        started_at=started.isoformat(),
        finished_at=finished.isoformat(),
        kept_artifacts=bool(action.params.get("skipped_cleanup")),
    )


async def findings_emulation_context(
    deps: Deps,
    environment: str,
    findings: Sequence[tuple[str, Mapping[str, Any], TimeRange]],
) -> dict[str, list[EmulationContext]]:
    """For each ``(key, finding props, mission window)``: the executed emulation actions of the
    ENVIRONMENT (any operation in it) whose host is one of the finding's entities, whose
    execution overlaps the window, and whose technique is the finding's (or its parent or
    sub-technique). A finding or a run that names no technique is not narrowed that way.
    The host matches by name, or by address through the asset inventory (an asset's names
    and addresses are one identity). Keys without a match are absent from the result."""
    if not findings:
        return {}
    ops, runs, aliases = await _executed_runs(deps, environment)
    out: dict[str, list[EmulationContext]] = {}
    for key, props, window in findings:
        entities = {_norm(str(e)) for e in props.get("entities") or [] if str(e).strip()}
        for ident in list(entities):
            entities |= aliases.get(ident, set())
        techniques = props.get("technique_ids") or []
        for action, started, finished, idents in runs:
            if not entities & idents or finished < window.start or started > window.end:
                continue
            if not _same_technique(techniques, action.params.get("technique_id")):
                continue
            out.setdefault(key, []).append(_context_of(action, ops, started, finished))
    return out


#: an alert fires a little after the action that causes it, and a run's artefacts a little before
#: its recorded start: the window of a run is widened by this much on each side when it is
#: lined up against an alert group
RUN_LEAD = timedelta(minutes=1)
RUN_LAG = timedelta(minutes=5)


async def groups_emulation_context(
    deps: Deps,
    environment: str,
    groups: Sequence[tuple[str, str, datetime, datetime]],
) -> dict[str, list[EmulationContext]]:
    """For each ``(key, entity, first_seen, last_seen)`` of an alert group: the executed
    emulation actions of the environment on that host (by name, or by address through the asset
    inventory) with ``[started - 1 min, finished + 5 min]`` overlapping the group's alert window
    (ADR-026: the first sieve of the alert queue). Keys without a match are absent."""
    if not groups:
        return {}
    ops, runs, aliases = await _executed_runs(deps, environment)
    if not runs:
        return {}
    out: dict[str, list[EmulationContext]] = {}
    for key, entity, first, last in groups:
        if entity.strip() in ("", "-"):
            continue
        entities = {_norm(entity)}
        for ident in list(entities):
            entities |= aliases.get(ident, set())
        for action, started, finished, idents in runs:
            if not entities & idents:
                continue
            if finished + RUN_LAG < as_utc(first) or started - RUN_LEAD > as_utc(last):
                continue
            out.setdefault(key, []).append(_context_of(action, ops, started, finished))
    return out


async def mission_report_lines(
    deps: Deps, operation: Operation, mission: MissionRow, findings: Sequence[Any]
) -> dict[str, list[str]]:
    """Report line(s) per finding id for ``findings`` (hunt graph rows) of ``mission``."""
    window = mission_window(operation, mission)
    found = await findings_emulation_context(
        deps, operation.environment, [(str(f.id), f.props, window) for f in findings]
    )
    return {key: report_lines(items, deps.settings.language) for key, items in found.items()}


def report_lines(items: Sequence[EmulationContext], language: str) -> list[str]:
    """One line per overlapping emulation, for the mission report (context, not a verdict)."""
    label = "Kontekst emulacji OGAR" if language == "pl" else "OGAR emulation context"
    note = (
        "wykonane za zgodą analityka; to nie rozstrzyga oceny ustalenia"
        if language == "pl"
        else "approved and run by OGAR; context only, not a verdict on the finding"
    )
    return [
        f"- {label}: {i.technique_id or '?'} '{i.test_name or '?'}' on `{i.host}`, "
        f"{i.started_at} .. {i.finished_at} (action {i.action_id[:8]}, operation {i.operation}"
        f"{', artifacts kept' if i.kept_artifacts else ''}) - {note}"
        for i in items
    ]
