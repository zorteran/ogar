"""mainagent: human-in-the-loop chat inside one mission.

It reads the mission state and can do exactly what an analyst may do through the UI: add a
hypothesis, pass a hint to the planner, triage a lead. Everything it writes is attributed to
the analyst who asked, via the mainagent.

On a closed (or failed) mission nobody reads planner hints and no worker will test a new
hypothesis, so those tools are not offered. Anything that needs checking is proposed as a
follow-up mission instead (``suggest_follow_up``): a structured action the UI turns into a new
mission, linked to this one, with one click.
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


class FollowUpArgs(BaseModel):
    title: str = Field(max_length=120, description="Short title of the follow-up mission.")
    input_text: str = Field(
        min_length=5,
        max_length=800,
        description="The mission request in the analyst's terms: what to check, on which hosts, "
        "which activity. Self-contained: the new mission does not see this chat.",
    )


class AnswerArgs(BaseModel):
    text: str = Field(description="Reply to the analyst.")


#: statuses of a mission nobody drives any more
FINISHED = ("closed", "failed")
MAX_FOLLOW_UPS = 3

_FINISHED_NOTE = (
    "\n\nMISSION IS FINISHED: it is {status}; no planner or worker will run again. Do not "
    "promise that anything will be checked in it. If the analyst wants something checked, call "
    "suggest_follow_up (a new mission is started from it) and say plainly in your answer that "
    "this mission is {status} and a follow-up mission is needed. You may still answer from the "
    "state and update leads."
)
_FOLLOW_UP_NOTICE = {
    "pl": "Ta misja jest {status}, więc nic w niej już nie zostanie sprawdzone. Aby to "
    "zweryfikować, potrzebna jest misja uzupełniająca: propozycja jest w akcjach tej odpowiedzi.",
    "en": "This mission is {status}, so nothing more will be checked in it. A follow-up mission "
    "is needed to verify this: the proposal is in the actions of this response.",
}
_STATUS_WORD = {
    "pl": {"closed": "zamknięta", "failed": "przerwana"},
    "en": {"closed": "closed", "failed": "failed"},
}


async def chat(
    deps: Deps, operation: Operation, mission_id: uuid.UUID, message: str, *, analyst: Actor
) -> tuple[str, list[str | dict[str, str]]]:
    """One chat turn. Returns ``(reply, actions taken)``.

    Actions are strings (``"hypothesis ab12cd34 added"``) except on a finished mission, where a
    proposed follow-up is the dict ``{"kind": "follow_up", "title": ..., "input_text": ...}``.
    """
    actor = Actor(type="agent", id=f"mainagent:for:{analyst.id}")
    actions: list[str | dict[str, str]] = []
    reply: list[str] = []
    hunt = deps.hunt
    status = (await hunt.get_mission(mission_id)).status
    finished = status in FINISHED
    follow_ups: list[FollowUpArgs] = []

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

    async def suggest_follow_up(args: FollowUpArgs) -> str:
        if len(follow_ups) >= MAX_FOLLOW_UPS:
            raise ToolError(f"at most {MAX_FOLLOW_UPS} follow-ups per answer")
        title, text = " ".join(args.title.split()), " ".join(args.input_text.split())
        if any(f.input_text == text for f in follow_ups):
            return "already proposed"
        follow_ups.append(FollowUpArgs(title=title or text[:80], input_text=text))
        actions.append({"kind": "follow_up", "title": title or text[:80], "input_text": text})
        return "proposed to the analyst as a follow-up mission"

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
    language = deps.settings.language
    word = _STATUS_WORD[language].get(status, status)
    workable = (
        [Tool("suggest_follow_up", "Propose a follow-up mission.", FollowUpArgs, suggest_follow_up)]
        if finished
        else [
            Tool(
                "add_hypothesis",
                "Add a hypothesis the analyst wants tested.",
                ProposeHypothesisArgs,
                add_hypothesis,
            ),
            Tool("add_hint", "Pass a hint to the planner.", HintArgs, add_hint),
        ]
    )
    result = await run_agent(
        deps.llm,
        model=deps.settings.llm.model_for("mainagent"),
        llm_params=deps.settings.llm.params_for("mainagent"),
        system=prompts.load("mainagent")
        + (_FINISHED_NOTE.format(status=status) if finished else "")
        + deps.language_directive(),
        user=f"{state}\n\nMISSION STATUS: {status}\n\n{env}\n\nANALYST ({analyst.id}): {message}",
        tools=[
            *workable,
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
    text = reply[-1] if reply else result.final_text or "(no reply)"
    if follow_ups:  # said by the program, whatever the model wrote: no hint will be read
        text = f"{text}\n\n{_FOLLOW_UP_NOTICE[language].format(status=word)}"
    return text, actions
