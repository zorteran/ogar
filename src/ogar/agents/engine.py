"""Mission engine: one planner loop plus N workers, driven by graph-change events.

    intake -> [planner wake -> workers run intents -> graph changes -> debounce -> planner wake]*
           -> mission closed -> report

The planner is woken only when something it cares about changed, after a debounce, and each
wake is a fresh LLM session over the current state. Workers claim one intent each.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid
from dataclasses import dataclass, field

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.fact_proposals import propose_facts_for_mission
from ogar.agents.loop import AgentResult
from ogar.domain.models import SYSTEM, Operation
from ogar.graphs.kinds import Intent
from ogar.hunt.events import GRAPH_CHANGES
from ogar.hunt.lease import mission_lease
from ogar.hunt.service import HuntError
from ogar.llm.client import LLMError

log = logging.getLogger("ogar.engine")


@dataclass
class MissionRun:
    mission_id: uuid.UUID
    planner_wakes: int = 0
    intents_run: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    invalid_tool_calls: int = 0
    forced_close: bool = False
    errors: list[str] = field(default_factory=list)

    def add(self, result: AgentResult) -> None:
        self.prompt_tokens += result.prompt_tokens
        self.completion_tokens += result.completion_tokens
        self.cached_tokens += result.cached_tokens
        self.invalid_tool_calls += result.invalid_tool_calls


async def _drain(queue: asyncio.Queue[str]) -> bool:
    relevant = False
    while not queue.empty():
        relevant |= queue.get_nowait() in GRAPH_CHANGES
    return relevant


async def run_mission(deps: Deps, operation: Operation, mission_id: uuid.UUID) -> MissionRun:
    """Run a mission to closure. Assumes intake already produced hypotheses.

    One driver per mission: raises ``MissionBusyError`` (before touching the mission) when
    another process or task is already running it. Not on an archived operation."""
    operation.require_writable()
    async with mission_lease(deps.sessions, mission_id):
        return await _run_mission(deps, operation, mission_id)


async def _run_mission(deps: Deps, operation: Operation, mission_id: uuid.UUID) -> MissionRun:
    cfg = deps.settings.engine
    hunt = deps.hunt
    run = MissionRun(mission_id=mission_id)
    queue = hunt.bus.subscribe(mission_id)
    await hunt.set_status(mission_id, "running")
    running: set[asyncio.Task[None]] = set()
    slots = asyncio.Semaphore(cfg.workers)

    async def work(intent_id: uuid.UUID, intent: Intent) -> None:
        async with slots:
            try:
                run.add(await roles.run_worker(deps, operation, mission_id, intent_id, intent))
            except (LLMError, HuntError) as exc:
                run.errors.append(f"worker {intent_id}: {exc}")
                await hunt.finish_intent(
                    mission_id, intent_id, f"worker crashed: {exc}", failed=True, actor=SYSTEM
                )
            run.intents_run += 1

    async def start_pending() -> None:
        while (claimed := await hunt.claim_intent(mission_id)) is not None:
            task = asyncio.create_task(work(*claimed))
            running.add(task)
            task.add_done_callback(running.discard)

    async def closed() -> bool:
        return (await hunt.get_mission(mission_id)).status == "closed"

    try:
        while run.planner_wakes < cfg.max_planner_wakes and not await closed():
            await _drain(queue)
            run.planner_wakes += 1
            try:
                result, created = await roles.run_planner(deps, operation, mission_id)
                run.add(result)
            except LLMError as exc:
                run.errors.append(f"planner: {exc}")
                break
            await start_pending()
            if await closed():
                break
            if not running and created == 0:
                break  # nothing in flight and the planner wants nothing more
            # Let the round settle: small models plan best on a state that is not moving.
            # A burst of results then wakes the planner once (debounce), not once per event.
            if running:
                await asyncio.wait(set(running))
            await asyncio.sleep(cfg.planner_debounce_s)
            if not await _drain(queue) and created == 0:
                break

        if running:
            await asyncio.wait(running)
        if not await closed():
            # the planner ran out of wakes or stopped assigning: make it conclude
            with contextlib.suppress(LLMError):
                result, _ = await roles.run_planner(deps, operation, mission_id, must_conclude=True)
                run.add(result)
        if not await closed():
            run.forced_close = True
            snapshot = await hunt.snapshot(mission_id)
            for ref in roles.open_hypotheses(snapshot):
                with contextlib.suppress(HuntError):
                    await hunt.conclude_hypothesis(
                        mission_id,
                        ref,
                        "inconclusive",
                        "planner did not reach a verdict within its budget",
                        SYSTEM,
                    )
            await hunt.close_mission(
                mission_id, "Closed by the engine: planner budget exhausted.", SYSTEM
            )
    finally:
        for task in running:
            task.cancel()
    # proposals never fail the mission (the function logs and audits its own errors)
    await propose_facts_for_mission(deps, operation, mission_id)
    return run
