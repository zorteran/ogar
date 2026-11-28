"""MCP server: OGAR as a tool provider for other agent clients (stdio transport).

Four tools, all bound by the same rules as everything else: queries go through the guard,
missions are created inside an existing operation, nothing here can write to external systems.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

from mcp.server.mcpserver import MCPServer

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.agents.reporter import build_report
from ogar.analytics.render import render_outcome
from ogar.backends.base import QueryLanguage
from ogar.config import Settings
from ogar.coverage import engine as coverage_engine
from ogar.domain.models import Actor, QueryContext
from ogar.hunt.service import short
from ogar.services import operations
from ogar.services.runtime import runtime

MCP_ACTOR = Actor(type="agent", id="mcp-client")


async def tool_list_operations(deps: Deps, include_archived: bool = False) -> list[dict[str, Any]]:
    async with deps.sessions() as session:
        ops = await operations.list_operations(session, "all" if include_archived else "active")
    return [
        {
            "id": str(o.id),
            "name": o.name,
            "phase": o.phase.value,
            "classification": o.classification,
            "environment": o.environment,
            "index_patterns": o.scope.index_patterns,  # the primary source
            "sources": o.scope.sources,  # patterns of the other sources
            "window": [o.scope.time_from.isoformat(), o.scope.time_to.isoformat()],
            "archived": o.archived,
        }
        for o in ops
    ]


async def tool_create_mission(
    deps: Deps, operation: str, input_text: str, run: bool = False
) -> dict[str, Any]:
    async with deps.sessions() as session:
        op = await operations.get_operation(session, operation)
    mission = await deps.hunt.create_mission(
        op, title=input_text[:80], input_text=input_text, input_kind="mcp", actor=MCP_ACTOR
    )
    result: dict[str, Any] = {"mission_id": str(mission.id), "status": "open"}
    if run:
        async with deps.mission_gate.slot(deps.hunt, mission.id):
            await roles.run_intake(deps, op, mission.id)
            stats = await run_mission(deps, op, mission.id)
            await build_report(deps, op, mission.id)
        result |= {
            "status": "closed",
            "planner_wakes": stats.planner_wakes,
            "intents": stats.intents_run,
        }
        result["findings"] = (await tool_get_findings(deps, str(mission.id)))["findings"]
    return result


async def tool_get_findings(deps: Deps, mission_id: str) -> dict[str, Any]:
    snapshot = await deps.hunt.snapshot(uuid.UUID(mission_id))
    observations = {str(o.id): o.props for o in snapshot.of("observation")}
    return {
        "mission": snapshot.mission.title,
        "status": snapshot.mission.status,
        "hypotheses": [
            {
                "id": short(h.id),
                "status": h.props["status"],
                "statement": h.props["statement"],
                "reason": h.props.get("conclusion_reason"),
            }
            for h in snapshot.of("hypothesis")
        ],
        "findings": [
            {
                "id": short(f.id),
                "title": f.props["title"],
                "severity": f.props["severity"],
                "description": f.props["description"],
                "technique_ids": f.props["technique_ids"],
                "entities": f.props["entities"],
                "evidence": [
                    {
                        "observation": observations[o]["text"],
                        "sha256": observations[o]["evidence_ref"],
                    }
                    for o in f.props["observation_ids"]
                    if o in observations
                ],
            }
            for f in snapshot.of("finding")
        ],
        "gaps": [g.props["description"] for g in snapshot.of("gap")],
    }


async def tool_coverage(
    deps: Deps, operation: str, only_focus: bool = True, limit: int = 40
) -> list[dict[str, Any]]:
    async with deps.sessions() as session:
        op = await operations.get_operation(session, operation)
        rows = await coverage_engine.compute(
            session, op, only_focus=only_focus, reviews=deps.reviews
        )
    return [
        {
            "technique": f"{r.technique_id} {r.name}",
            "host_telemetry": r.host.available,
            "network_telemetry": r.network.available,
            "sensors": r.network.sensors,
            "rules": len(r.rules) + len(r.detection_candidates),
            "hunt_result": r.result,
            "priority": r.priority,
            "gaps": r.gaps,
        }
        for r in rows[:limit]
    ]


async def tool_run_query(deps: Deps, operation: str, esql: str) -> str:
    """One ES|QL query through the guard. Returns the bounded summary, never raw rows."""
    async with deps.sessions() as session:
        op = await operations.get_operation(session, operation)
    outcome = await deps.query.run(
        QueryContext(operation=op, actor=MCP_ACTOR), language=QueryLanguage.ESQL, text=esql
    )
    return render_outcome(outcome)


def build_server(settings: Settings) -> MCPServer:
    server = MCPServer(
        "ogar", instructions="OGAR threat hunting: read-only, scope-enforced.", log_level="WARNING"
    )

    @server.tool()
    async def list_operations(include_archived: bool = False) -> list[dict[str, Any]]:
        """List operations (scope, phase, classification); archived ones only on request."""
        async with runtime(settings) as deps:
            return await tool_list_operations(deps, include_archived)

    @server.tool()
    async def create_mission(operation: str, input_text: str, run: bool = False) -> dict[str, Any]:
        """Create a hunt mission in an operation from a hypothesis, technique or alert text.
        With run=true the mission is executed to closure (takes minutes)."""
        async with runtime(settings) as deps:
            return await tool_create_mission(deps, operation, input_text, run)

    @server.tool()
    async def get_findings(mission_id: str) -> dict[str, Any]:
        """Hypothesis verdicts, findings with evidence references, and telemetry gaps of a mission."""
        async with runtime(settings) as deps:
            return await tool_get_findings(deps, mission_id)

    @server.tool()
    async def coverage(operation: str, only_focus: bool = True) -> list[dict[str, Any]]:
        """ATT&CK coverage of an operation: telemetry, rules, hunts and gaps per technique."""
        async with runtime(settings) as deps:
            return await tool_coverage(deps, operation, only_focus)

    @server.tool()
    async def run_query(operation: str, esql: str) -> str:
        """Run one ES|QL query inside the operation scope (guarded, ledgered). Summary only."""
        async with runtime(settings) as deps:
            return await tool_run_query(deps, operation, esql)

    return server


def serve(settings: Settings) -> None:
    asyncio.run(build_server(settings).run_stdio_async())
