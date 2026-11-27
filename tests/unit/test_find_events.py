"""find_events, dataset field cards and the worker prompt (ADR-012)."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.loop import ToolError
from ogar.agents.worker_tools import (
    MAX_CARD_FIELDS,
    EventsArgs,
    FilterArg,
    WorkerContext,
    build_worker_tools,
    queryable,
    render_field_card,
)
from ogar.backends.base import FieldInfo
from ogar.db.models import QueryLedgerRow
from ogar.domain.models import SYSTEM, Operation
from ogar.hunt.service import short
from ogar.llm.client import ScriptedLLM, call

ZEEK = "zeek.connection"


async def _context(deps: Deps, operation: Operation, profile: str = "network") -> Any:
    mission = await deps.hunt.create_mission(operation, title="t", input_text="x", actor=SYSTEM)
    hyp_id, _ = await deps.hunt.add_hypothesis(
        mission.id, statement="s", technique_ids=[], data_sources=[ZEEK], actor=SYSTEM
    )
    intent_id = await deps.hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="d", profile=profile, actor=SYSTEM
    )
    ctx = WorkerContext(deps, operation, mission.id, intent_id)
    tools = {t.name: t for t in build_worker_tools(ctx, profile)}
    return ctx, tools, mission, intent_id


async def _ledger(deps: Deps, mission_id: Any) -> list[QueryLedgerRow]:
    async with deps.sessions() as session:
        rows = await session.execute(
            select(QueryLedgerRow).where(QueryLedgerRow.mission_id == mission_id)
        )
        return list(rows.scalars().all())


def test_field_card_skips_boilerplate_and_unqueryable_types() -> None:
    fields = {
        "source.ip": FieldInfo(name="source.ip", types=("ip",)),
        "process.name": FieldInfo(name="process.name", types=("keyword",)),
        "agent.version": FieldInfo(name="agent.version", types=("keyword",)),
        "labels": FieldInfo(name="labels", types=("flattened",)),
        "geo": FieldInfo(name="geo", types=("geo_point",)),
    }
    card = render_field_card(
        "x.y", ["agent.version", "geo", "labels", "process.name", "source.ip", "gone"], fields
    )
    assert card == "x.y: process.name source.ip(ip)"
    assert not queryable(fields["labels"]) and not queryable(fields["geo"])


def test_field_card_is_capped() -> None:
    names = [f"f{i}" for i in range(MAX_CARD_FIELDS + 5)]
    fields = {n: FieldInfo(name=n, types=("keyword",)) for n in names}
    card = render_field_card("d", names, fields)
    assert (
        card.endswith("(+5 more: find_fields)")
        and f"f{MAX_CARD_FIELDS + 1}" not in card.split("(+")[0].split()
    )


async def test_stack_values_is_replaced_by_find_events(deps: Deps, operation: Operation) -> None:
    _, tools, _, _ = await _context(deps, operation)
    assert "find_events" in tools and "stack_values" not in tools


async def test_find_events_groups_and_lists(deps: Deps, operation: Operation) -> None:
    ctx, tools, mission, _ = await _context(deps, operation)
    populated = await ctx.populated(ZEEK)
    assert "destination.ip" in populated
    out = await tools["find_events"].handler(EventsArgs(dataset=ZEEK, group_by=["destination.ip"]))
    assert "status: ok" in out and "count=" in out and "NOTE" not in out
    out = await tools["find_events"].handler(
        EventsArgs(
            dataset=ZEEK,
            filters=[FilterArg(field="destination.port", op="eq", values=["443"])],
        )
    )
    assert "status: ok" in out
    rows = await _ledger(deps, mission.id)
    assert len(rows) == 2 and all(r.status == "ok" for r in rows)
    assert (
        "MATCH(destination.port, 443)" in rows[-1].query_text
        or "MATCH(destination.port, 443)" in rows[0].query_text
    )


async def test_unknown_field_fails_before_the_backend(deps: Deps, operation: Operation) -> None:
    _, tools, mission, _ = await _context(deps, operation)
    with pytest.raises(ToolError, match=r"Unknown field 'destination_port'.*destination\.port"):
        await tools["find_events"].handler(
            EventsArgs(dataset=ZEEK, filters=[FilterArg(field="destination_port", values=["443"])])
        )
    assert await _ledger(deps, mission.id) == []  # nothing was sent, nothing was rejected


async def test_filter_on_a_field_without_data_is_flagged(deps: Deps, operation: Operation) -> None:
    """An empty answer over a never-populated field must not read as absence."""
    ctx, tools, _, _ = await _context(deps, operation)
    assert "process.name" not in await ctx.populated(ZEEK)
    out = await tools["find_events"].handler(
        EventsArgs(dataset=ZEEK, filters=[FilterArg(field="process.name", values=["x.exe"])])
    )
    assert "NOTE: process.name had no values" in out and "does not show absence" in out


async def test_worker_prompt_carries_the_field_card(deps: Deps, operation: Operation) -> None:
    _, _, mission, intent_id = await _context(deps, operation)
    claimed = await deps.hunt.claim_intent(mission.id)
    assert claimed is not None
    seen: list[str] = []

    def script(messages: list[dict[str, Any]], _tools: Any) -> Any:
        seen.append(messages[1]["content"])
        return call("finish", outcome="done")

    deps.llm = ScriptedLLM(script)
    await roles.run_worker(deps, operation, mission.id, intent_id, claimed[1])
    assert "FIELDS WITH DATA" in seen[0]
    card = next(line for line in seen[0].splitlines() if line.startswith(f"{ZEEK}: "))
    assert "destination.port(long)" in card and "process.name" not in card
