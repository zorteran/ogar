"""mainagent: human-in-the-loop chat inside one mission.

It reads the mission state and can do exactly what an analyst may do through the UI: add a
hypothesis, pass a hint to the planner, triage a lead. Everything it writes is attributed to
the analyst who asked, via the mainagent.
"""

from __future__ import annotations

import uuid
from typing import Literal

from pydantic import BaseModel, Field

from ogar.agents import prompts
from ogar.agents.deps import Deps
from ogar.agents.loop import Tool, ToolError, run_agent
from ogar.agents.roles import ProposeHypothesisArgs, render_state
from ogar.domain.models import Actor, Operation
from ogar.graphs.kinds import Traffic
from ogar.hunt.service import HuntError, short


class HintArgs(BaseModel):
    text: str = Field(description="Hint for the planner, in the analyst's words.")


class LeadArgs(BaseModel):
    lead_id: str
    status: Literal["accepted", "rejected", "open"]
    assignee: str | None = None


class AnswerArgs(BaseModel):
    text: str = Field(description="Reply to the analyst.")


async def chat(
    deps: Deps, operation: Operation, mission_id: uuid.UUID, message: str, *, analyst: Actor
) -> tuple[str, list[str]]:
    """One chat turn. Returns ``(reply, actions taken)``."""
    actor = Actor(type="agent", id=f"mainagent:for:{analyst.id}")
    actions: list[str] = []
    reply: list[str] = []
    hunt = deps.hunt

    async def add_hypothesis(args: ProposeHypothesisArgs) -> str:
        try:
            node_id, note = await hunt.add_hypothesis(
                mission_id,
                statement=args.statement,
                technique_ids=args.technique_ids,
                data_sources=args.data_sources,
                traffic=Traffic(**args.traffic.model_dump()) if args.traffic else None,
                hosts=args.hosts,
                missing_telemetry=args.missing_telemetry,
                actor=actor,
            )
        except HuntError as exc:
            raise ToolError(str(exc)) from exc
        actions.append(f"hypothesis {short(node_id)} added")
        return f"hypothesis {short(node_id)}: {note}"

    async def add_hint(args: HintArgs) -> str:
        node_id = await hunt.add_note(mission_id, text=args.text, actor=actor, hint=True)
        actions.append(f"hint {short(node_id)} sent to the planner")
        return "hint recorded; the planner sees it on its next wake"

    async def set_lead(args: LeadArgs) -> str:
        try:
            await hunt.update_lead(
                mission_id, args.lead_id, status=args.status, assignee=args.assignee, actor=actor
            )
        except HuntError as exc:
            raise ToolError(str(exc)) from exc
        actions.append(f"lead {args.lead_id} -> {args.status}")
        return "lead updated"

    async def answer(args: AnswerArgs) -> str:
        reply.append(args.text)
        return "sent"

    state = render_state(await hunt.snapshot(mission_id))
    env = (await deps.env_overview(operation)).render()
    result = await run_agent(
        deps.llm,
        model=deps.settings.llm.model_for("mainagent"),
        llm_params=deps.settings.llm.params_for("mainagent"),
        system=prompts.load("mainagent") + deps.language_directive(),
        user=f"{state}\n\n{env}\n\nANALYST ({analyst.id}): {message}",
        tools=[
            Tool(
                "add_hypothesis",
                "Add a hypothesis the analyst wants tested.",
                ProposeHypothesisArgs,
                add_hypothesis,
            ),
            Tool("add_hint", "Pass a hint to the planner.", HintArgs, add_hint),
            Tool("set_lead", "Accept, reject or assign a lead.", LeadArgs, set_lead),
            Tool(
                "answer",
                "Reply to the analyst and end the turn.",
                AnswerArgs,
                answer,
                terminal=True,
            ),
        ],
        max_steps=6,
        context_budget=deps.settings.llm.context_budget,
        recorder=deps.recorder(role="mainagent", mission_id=mission_id, operation_id=operation.id),
    )
    return (reply[-1] if reply else result.final_text or "(no reply)"), actions
