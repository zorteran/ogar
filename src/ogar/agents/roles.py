"""Agent roles for stage 1: mission_intake, planner, worker, reporter."""

from __future__ import annotations

import logging
import re
import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field

from ogar.agents import prompts
from ogar.agents.deps import Deps
from ogar.agents.loop import AgentResult, Tool, ToolError, run_agent
from ogar.agents.worker_tools import WorkerContext, build_worker_tools
from ogar.domain.models import Actor, Operation, TimeRange
from ogar.graphs.kinds import GLOBAL_SCOPE, Graph, Intent, Traffic
from ogar.graphs.store import find_node
from ogar.hunt.service import (
    CLOSED,
    ConclusionChallenge,
    EvidenceChallenge,
    HuntError,
    Snapshot,
    mission_window,
    short,
)
from ogar.knowledge.context import host_table_block, render_known_assets
from ogar.playbooks import load_playbooks, render_playbooks
from ogar.playbooks import select as select_playbooks

log = logging.getLogger("ogar.roles")

TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)

INTAKE = Actor(type="agent", id="mission_intake")
PLANNER = Actor(type="agent", id="planner")


async def _backend_fragment(deps: Deps, operation: Operation) -> str:
    """Query-language notes of the operation's primary source."""
    caps = await deps.query.backend_capabilities(deps.query.primary_of(operation))
    return prompts.backend_fragment(caps.backend, tuple(lang.value for lang in caps.languages))


# ------------------------------------------------------------------ mission_intake


class TrafficArgs(BaseModel):
    direction: Literal["north-south", "east-west", "any"] = "any"
    needs_decryption: bool = False


#: hypotheses one intake run may create (the prompt asks for 1-2; a chain of up to 4 steps may need one each)
MAX_INTAKE_HYPOTHESES = 4


class ProposeHypothesisArgs(BaseModel):
    statement: str = Field(description="If ..., then in <data source> we will see ... in <fields>.")
    technique_ids: list[str] = Field(default_factory=list)
    data_sources: list[str] = Field(
        default_factory=list, description="Exact dataset names from the list; [] if none fits."
    )
    missing_telemetry: str | None = Field(
        default=None, description="Needed telemetry that is not available (when data_sources=[])."
    )
    traffic: TrafficArgs | None = Field(
        default=None,
        description="Only for network hypotheses; omitted or null means any direction, "
        "no decryption.",
    )
    hosts: list[str] = Field(
        default_factory=list,
        description="Only hosts the request itself names; empty = whole environment.",
    )


class DoneArgs(BaseModel):
    note: str = Field(default="", description="Optional one-line note.")


async def _technique_context(deps: Deps, text: str) -> str:
    """Deterministic lookup of technique IDs mentioned in the input (no guessing by the LLM)."""
    lines = []
    async with deps.sessions() as session:
        for tid in sorted({m.upper() for m in TECHNIQUE_RE.findall(text)})[:6]:
            node = await find_node(
                session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="technique", dedup_key=tid
            )
            if node is None:
                lines.append(f"- {tid}: NOT in the local ATT&CK bundle (do not use this id)")
            else:
                p = node.props
                lines.append(
                    f"- {tid} {p['name']} | tactics: {', '.join(p['tactics'])} | "
                    f"data sources: {', '.join(p['data_sources'][:6]) or 'n/a'}"
                )
    return "\n".join(lines)


async def run_intake(deps: Deps, operation: Operation, mission_id: uuid.UUID) -> AgentResult:
    mission = await deps.hunt.get_mission(mission_id)
    env = await deps.env_overview(operation)

    created = 0
    challenged: set[str] = set()
    populated = [
        str(s["dataset"]) for s in env.sources if s.get("doc_count", 0) > 0 and s.get("dataset")
    ]

    async def propose(args: ProposeHypothesisArgs) -> str:
        nonlocal created
        claim = " ".join(args.technique_ids) or args.statement[:80]
        # hard rule: a hypothesis is about one technique family, so its verdict and the
        # coverage credit are about that technique; a chain is several hypotheses.
        # Alert triage is exempt: its one hypothesis is "this alert is a true positive" and
        # carries the rule's own techniques (coverage still credits only evidenced ones).
        families = {t.strip().upper().split(".", 1)[0] for t in args.technique_ids}
        if len(families) > 1 and mission.input_kind != "alert":
            raise ToolError(
                "one hypothesis per technique; propose a separate hypothesis for each of: "
                f"{', '.join(args.technique_ids)}. Each statement must predict only what "
                "that one technique shows."
            )
        # "the telemetry does not exist" decided from dataset NAMES alone is a guess: a name
        # does not list the event types inside (Kerberos ticket requests live in a Windows
        # security-log dataset). The first such claim is sent back once; repeating it is
        # accepted, so a real gap stays a result.
        unverified = args.missing_telemetry and not args.data_sources and populated
        if unverified and claim not in challenged:
            challenged.add(claim)
            raise ToolError(
                "You declared the telemetry missing without looking at the data. A dataset "
                "name does not list the event types it holds: a Windows event-log dataset "
                "holds every event ID of its channel (logons, Kerberos tickets, account "
                "changes ...), a network dataset every protocol the sensor parses. "
                f"Datasets with data here: {', '.join(populated[:14])}. If one of them MAY "
                "hold the events, call propose_hypothesis again with it in data_sources - "
                "the workers check the fields and report a gap if they are absent. If none "
                "can, repeat this call unchanged."
            )
        if created >= MAX_INTAKE_HYPOTHESES:
            # the prompt says 1-2 (3 for clearly separate behaviours); a model that pads past
            # that multiplies the whole mission, so the program stops it
            raise ToolError(
                f"this mission already has {created} hypotheses, which is the maximum. "
                "Do not propose variants of the same behaviour. Call done now."
            )
        try:
            node_id, note = await deps.hunt.add_hypothesis(
                mission_id,
                statement=args.statement,
                technique_ids=args.technique_ids,
                data_sources=args.data_sources,
                traffic=Traffic(**args.traffic.model_dump()) if args.traffic else None,
                hosts=args.hosts,
                missing_telemetry=args.missing_telemetry,
                actor=INTAKE,
            )
        except HuntError as exc:
            raise ToolError(str(exc)) from exc
        created += 1
        return f"hypothesis {short(node_id)}: {note}"

    async def done(args: DoneArgs) -> str:
        if not (await deps.hunt.snapshot(mission_id)).of("hypothesis"):
            raise ToolError("no hypothesis proposed yet; call propose_hypothesis first")
        return "ok"

    techniques = await _technique_context(deps, mission.input_text)
    from ogar.memory import store as memory  # local import: memory depends on agents.deps

    past = memory.render(await memory.recall(deps, mission.input_text, k=4))
    try:
        known = render_known_assets(
            await deps.knowledge.facts_in_text(operation.environment, mission.input_text)
        )
    except Exception:
        log.warning("known-assets lookup failed for the mission request", exc_info=True)
        known = ""
    hosts = await host_table_block(deps.knowledge, operation.environment)
    own = mission_window(mission)
    user = (
        f"MISSION INPUT ({mission.input_kind}):\n{mission.input_text}\n\n"
        + (f"{_window_line(own)}\n\n" if own else "")
        + (f"ATT&CK CONTEXT:\n{techniques}\n\n" if techniques else "")
        + (f"{known}\n\n" if known else "")
        + (f"{past}\n\n" if past else "")
        + env.render()
        + (f"\n\n{hosts}" if hosts else "")
    )
    return await run_agent(
        deps.llm,
        model=deps.settings.llm.model_for("intake"),
        llm_params=deps.settings.llm.params_for("intake"),
        system=prompts.load("mission_intake") + deps.language_directive(),
        user=user,
        tools=[
            Tool(
                "propose_hypothesis",
                "Create one testable hypothesis.",
                ProposeHypothesisArgs,
                propose,
            ),
            Tool("done", "Finish intake.", DoneArgs, done, terminal=True),
        ],
        max_steps=10,
        context_budget=deps.settings.llm.context_budget,
        recorder=deps.recorder(role="intake", mission_id=mission_id, operation_id=operation.id),
    )


# ------------------------------------------------------------------ planner


# Length caps on the planner's texts (see the note in worker_tools.py: target in the
# description, looser cap in the schema).
INTENT_CHARS = 800
REASON_CHARS = 700
SUMMARY_CHARS = 1000


class AssignIntentArgs(BaseModel):
    hypothesis_id: str = Field(description="8-char hypothesis id from the state.")
    description: str = Field(
        max_length=INTENT_CHARS,
        description="One concrete question for a worker, with datasets to use. About 450 "
        "characters: the question and where to look, not how to query.",
    )
    profile: Literal["host", "network", "pcap", "cti"]


class ConcludeArgs(BaseModel):
    hypothesis_id: str
    verdict: Literal["supported", "refuted", "inconclusive"]
    reason: str = Field(
        max_length=REASON_CHARS,
        description="Why, citing findings/observations by id. 1-3 sentences, about 400 "
        "characters; the cited records hold the detail.",
    )


class TodoAddArgs(BaseModel):
    text: str
    depends_on: list[int] = Field(default_factory=list)


class TodoDoneArgs(BaseModel):
    todo_id: int


class CloseArgs(BaseModel):
    summary: str = Field(
        max_length=SUMMARY_CHARS,
        description="2-3 sentences, about 500 characters, for the mission record.",
    )
    link_observations: list[str] = Field(
        default_factory=list,
        description="Only when the summary says one event caused or enabled another, or that an "
        "account or host was compromised: ids of the observations that show that link.",
    )


def _window_line(window: TimeRange) -> str:
    """The mission's own time window (narrower than the operation's); every query is cut to
    it by the guard, so the model should plan inside it."""
    return (
        f"MISSION TIME WINDOW (enforced on every query): {window.start.isoformat()} .. "
        f"{window.end.isoformat()}"
    )


def render_state(snapshot: Snapshot, *, limit_chars: int = 9000) -> str:
    """The planner's whole world: bounded, id-first, newest facts last."""
    lines = [
        f"MISSION: {snapshot.mission.title}",
        f"INPUT: {snapshot.mission.input_text[:600]}",
        *([_window_line(w)] if (w := mission_window(snapshot.mission)) else []),
        "",
    ]
    intents = snapshot.of("intent")
    observations = snapshot.of("observation")
    findings = snapshot.of("finding")
    for hyp in snapshot.of("hypothesis"):
        p = hyp.props
        lines.append(f"HYPOTHESIS {short(hyp.id)} [{p['status']}] {p['statement']}")
        lines.append(
            f"  data sources: {', '.join(p['data_sources']) or 'NONE'}"
            + (f" | traffic: {p['traffic']['direction']}" if p.get("traffic") else "")
            + (f" | hosts: {', '.join(p['hosts'][:5])}" if p.get("hosts") else "")
            + (f" | reason: {p['conclusion_reason']}" if p.get("conclusion_reason") else "")
        )
        for intent in (i for i in intents if i.props["hypothesis_id"] == str(hyp.id)):
            ip = intent.props
            lines.append(
                f"  INTENT {short(intent.id)} [{ip['status']}/{ip['profile']}] {ip['description']}"
            )
            if ip.get("outcome"):
                lines.append(f"    outcome: {ip['outcome'][:500]}")
            for obs in (o for o in observations if o.props["intent_id"] == str(intent.id)):
                op = obs.props
                lines.append(
                    f"    OBSERVATION {short(obs.id)} ({op['stance']}): {op['text'][:300]}"
                )
                if op.get("data_line"):
                    lines.append(f"      {op['data_line'][:400]}")
        for finding in (f for f in findings if f.props.get("hypothesis_id") == str(hyp.id)):
            fp = finding.props
            lines.append(f"  FINDING {short(finding.id)} [{fp['severity']}] {fp['title']}")
    for kind, label in (("lead", "LEAD"), ("gap", "GAP"), ("note", "ANALYST NOTE")):
        for node in snapshot.of(kind):
            text = node.props.get("text") or node.props.get("description", "")
            status = f" [{node.props['status']}]" if "status" in node.props else ""
            tech = f" ({node.props['technique_id']})" if node.props.get("technique_id") else ""
            lines.append(f"{label} {short(node.id)}{status}{tech}: {text[:300]}")
    todos = [t for t in snapshot.todos if t.status == "pending"]
    if todos:
        lines.append("TODO:")
        lines += [f"  {t.id}. {t.text}" for t in todos]
    text = "\n".join(lines)
    return text if len(text) <= limit_chars else text[:limit_chars] + "\n[state truncated]"


async def run_planner(
    deps: Deps, operation: Operation, mission_id: uuid.UUID, *, must_conclude: bool = False
) -> tuple[AgentResult, int]:
    """One planner wake (a fresh session). Returns the result and how many intents it created."""
    created = 0
    hunt = deps.hunt

    async def assign(args: AssignIntentArgs) -> str:
        nonlocal created
        try:
            node_id = await hunt.add_intent(
                mission_id,
                hypothesis_ref=args.hypothesis_id,
                description=args.description,
                profile=args.profile,
                actor=PLANNER,
                max_per_hypothesis=deps.settings.engine.max_intents_per_hypothesis,
            )
        except HuntError as exc:
            raise ToolError(str(exc)) from exc
        created += 1
        return f"intent {short(node_id)} queued for a {args.profile} worker"

    #: (hypothesis, verdict) already sent back once in this planner run
    challenged_verdicts: set[tuple[str, str]] = set()
    #: texts whose numbers / causal wording were already sent back once (a repeat is accepted)
    challenged_texts: set[str] = set()

    async def conclude(args: ConcludeArgs) -> str:
        key = (args.hypothesis_id, args.verdict)
        try:
            return await hunt.conclude_hypothesis(
                mission_id,
                args.hypothesis_id,
                args.verdict,
                args.reason,
                PLANNER,
                challenge=key not in challenged_verdicts,
                claims_challenge=f"conclude:{args.hypothesis_id}" not in challenged_texts,
            )
        except ConclusionChallenge as exc:
            challenged_verdicts.add(key)
            raise ToolError(str(exc)) from exc
        except EvidenceChallenge as exc:
            challenged_texts.add(f"conclude:{args.hypothesis_id}")
            raise ToolError(str(exc)) from exc
        except HuntError as exc:
            raise ToolError(str(exc)) from exc

    async def todo_add(args: TodoAddArgs) -> str:
        return f"todo {await hunt.todo_add(mission_id, args.text, args.depends_on)} added"

    async def todo_done(args: TodoDoneArgs) -> str:
        try:
            await hunt.todo_set(mission_id, args.todo_id, "done")
        except HuntError as exc:
            raise ToolError(str(exc)) from exc
        return "ok"

    async def close(args: CloseArgs) -> str:
        try:
            await hunt.close_mission(
                mission_id,
                args.summary,
                PLANNER,
                link_observations=args.link_observations,
                challenge="close" not in challenged_texts,
            )
        except EvidenceChallenge as exc:
            challenged_texts.add("close")
            raise ToolError(str(exc)) from exc
        except HuntError as exc:
            raise ToolError(str(exc)) from exc
        return "mission closed"

    async def done(args: DoneArgs) -> str:
        return "ok"

    tools = [
        Tool("assign_intent", "Queue one intent for a worker.", AssignIntentArgs, assign),
        Tool("conclude_hypothesis", "Set the verdict of a hypothesis.", ConcludeArgs, conclude),
        Tool("todo_add", "Remember a planned step for later wakes.", TodoAddArgs, todo_add),
        Tool("todo_done", "Mark a todo as done.", TodoDoneArgs, todo_done),
        Tool(
            "close_mission",
            "Close the mission (all hypotheses concluded).",
            CloseArgs,
            close,
            terminal=True,
        ),
        Tool("done", "End this wake without closing the mission.", DoneArgs, done, terminal=True),
    ]
    if must_conclude:
        tools = [t for t in tools if t.name not in ("assign_intent", "todo_add")]
    env = await deps.env_overview(operation)
    state = render_state(await hunt.snapshot(mission_id))
    hosts = await host_table_block(deps.knowledge, operation.environment)
    hosts_block = f"\n\n{hosts}" if hosts else ""
    extra = (
        "\n\nNo more work can be assigned. Conclude every hypothesis that is still open or "
        "testing, then call close_mission."
        if must_conclude
        else ""
    )
    result = await run_agent(
        deps.llm,
        model=deps.settings.llm.model_for("planner"),
        llm_params=deps.settings.llm.params_for("planner"),
        system=prompts.load("planner") + deps.language_directive(),
        user=f"{state}\n\n{env.render()}{hosts_block}{extra}",
        tools=tools,
        max_steps=deps.settings.engine.max_planner_steps,
        context_budget=deps.settings.llm.context_budget,
        recorder=deps.recorder(role="planner", mission_id=mission_id, operation_id=operation.id),
    )
    return result, created


# ------------------------------------------------------------------ worker


async def _playbook_block(
    deps: Deps, operation: Operation, ctx: WorkerContext, hyp_props: dict[str, Any], intent: Intent
) -> tuple[str, list[str], list[str]]:
    """Playbooks for this worker, chosen and rendered by code: (prompt block, names, their
    ATT&CK ids)."""
    cfg = deps.settings.playbooks
    technique_ids = list(hyp_props.get("technique_ids") or [])
    if not cfg.enabled or cfg.max_per_intent < 1 or not technique_ids:
        return "", [], []
    loaded = load_playbooks(cfg.path)
    # datasets that exist for this worker: the hypothesis' own list, else what discovery found
    datasets = list(hyp_props.get("data_sources") or []) or [
        str(s.get("dataset", "")) for s in (await deps.env_overview(operation)).sources
    ]
    chosen = select_playbooks(
        loaded.playbooks, technique_ids, [d for d in datasets if d], intent.profile,
        cfg.max_per_intent,
    )  # fmt: skip
    if not chosen:
        return "", [], []
    fields_by_dataset: dict[str, set[str]] = {}
    for dataset in {q.args.dataset for pb in chosen for q in pb.queries}:
        if dataset.lower() not in {d.lower() for d in datasets}:
            continue
        try:
            source = await ctx.pick_source(dataset, None)
        except ToolError:
            source = ctx.primary
        try:
            fields_by_dataset[dataset.lower()] = set(await ctx.fields(source))
        except ToolError:
            fields_by_dataset[dataset.lower()] = set()
    text, used = render_playbooks(chosen, datasets, fields_by_dataset)
    return text, [pb.name for pb in used], sorted({t for pb in used for t in pb.techniques})


def _alert_index_note(deps: Deps, operation: Operation, ctx: WorkerContext) -> str:
    """One line when the scope holds SIEM alert indices: they are kept out of the FROM targets
    above because alert documents are copies of events (counting both double-counts)."""
    alerts = [a for src in ctx.sources for a in deps.query.alert_targets_for(operation, src)]
    if not alerts:
        return ""
    return (
        f"ALERT INDEX in scope: {', '.join(alerts)} holds copies of events that fired a rule, "
        "so it is NOT in the FROM targets above; name it explicitly only when the question "
        "is about the alerts themselves.\n"
    )


async def run_worker(
    deps: Deps, operation: Operation, mission_id: uuid.UUID, intent_id: uuid.UUID, intent: Intent
) -> AgentResult:
    snapshot = await deps.hunt.snapshot(mission_id)
    mission = snapshot.mission
    window = mission_window(mission)
    ctx = WorkerContext(deps, operation, mission_id, intent_id, window)
    hyp = next(h for h in snapshot.of("hypothesis") if str(h.id) == intent.hypothesis_id)
    ctx.hypothesis_hosts = [str(h) for h in hyp.props.get("hosts") or []]
    scope = operation.scope
    cards = await ctx.field_cards(list(hyp.props["data_sources"]))
    query_from = ctx.source
    tail = '| WHERE event.dataset == "<dataset>" AND <condition> | ... | LIMIT 20\n'
    if ctx.multi:  # one FROM line per source: a query goes to exactly one of them
        template = (
            "QUERY TEMPLATE (esql_query goes to ONE source; pass source=<name>):\n"
            + "".join(
                f"  source {name}{' (primary, default)' if name == ctx.primary else ''}: "
                f"FROM {ctx.from_for(name)} {tail}"
                for name in ctx.sources
            )
        )
        query_from = ", ".join(ctx.from_for(n) for n in ctx.sources)
    else:
        template = f"QUERY TEMPLATE: FROM {query_from} {tail}"
    user = (
        f"INTENT: {intent.description}\n"
        f"HYPOTHESIS: {hyp.props['statement']}\n"
        f"DATASETS TO USE: {', '.join(hyp.props['data_sources']) or '(none listed)'}\n"
        + template
        + "(FROM takes the index patterns above, never a dataset name"
        + ("; alias:index entries are remote clusters/sensors" if ":" in query_from else "")
        + ")\n"
        + _alert_index_note(deps, operation, ctx)
        + f"TIME WINDOW (applied automatically): {(window.start if window else scope.time_from).isoformat()} .. "
        f"{(window.end if window else scope.time_to).isoformat()}\n"
        + (f"FIELDS WITH DATA (exact names; name(type) when not text):\n{cards}\n" if cards else "")
        + "\n"
        + (await deps.env_overview(operation)).render()
    )
    system = (
        "\n\n".join([prompts.load("worker"), await _backend_fragment(deps, operation)])
        + deps.language_directive()
    )
    playbook_text, playbook_names, playbook_techniques = await _playbook_block(
        deps, operation, ctx, hyp.props, intent
    )
    if playbook_names:
        await deps.hunt.record_playbooks(
            mission_id, intent_id, playbook_names, ctx.actor, playbook_techniques
        )
    # the closed list of technique ids a finding may carry: computed by code (tool schema + prompt)
    allowed = await deps.hunt.allowed_techniques_for(mission_id, intent_id)
    ctx.allowed_techniques = allowed
    if allowed is not None:
        user += "\n" + (
            f"TECHNIQUES you may tag a finding with: {allowed.describe()}\n"
            if allowed.ids
            else "TECHNIQUES you may tag a finding with: none (leave technique_ids empty)\n"
        )
    result = await run_agent(
        deps.llm,
        model=deps.settings.llm.model_for("worker"),
        llm_params=deps.settings.llm.params_for("worker"),
        system=system,
        user=f"{user}\n\n{playbook_text}" if playbook_text else user,
        tools=build_worker_tools(ctx, intent.profile),
        max_steps=deps.settings.engine.max_worker_steps,
        context_budget=deps.settings.llm.context_budget,
        recorder=deps.recorder(
            role="worker", mission_id=mission_id, operation_id=operation.id, intent_id=intent_id
        ),
        announce_budget=True,
    )
    if result.stop_reason == "max_steps":
        # Out of steps with evidence possibly on the table: one short wrap-up turn in which the
        # worker can only record what it already established and finish.
        mine = [
            o
            for o in (await deps.hunt.snapshot(mission_id)).of("observation")
            if o.props["intent_id"] == str(intent_id)
        ]
        recorded = "\n".join(
            f"- observation {short(o.id)} ({o.props['stance']}): {o.props['text'][:400]}"
            + (f"\n  {o.props['data_line'][:400]}" if o.props.get("data_line") else "")
            for o in mine
        )
        wrap = await run_agent(
            deps.llm,
            model=deps.settings.llm.model_for("worker"),
            llm_params=deps.settings.llm.params_for("worker"),
            system=prompts.load("worker_wrapup") + deps.language_directive(),
            user=f"{user}\n\nOBSERVATIONS YOU RECORDED:\n{recorded or '(none)'}",
            tools=[
                t
                for t in build_worker_tools(ctx, intent.profile)
                if t.name in ("record_finding", "record_gap", "record_lead", "finish")
            ],
            max_steps=4,
            context_budget=deps.settings.llm.context_budget,
            recorder=deps.recorder(
                role="worker", mission_id=mission_id, operation_id=operation.id, intent_id=intent_id
            ),
        )
        result.steps += wrap.steps
        result.prompt_tokens += wrap.prompt_tokens
        result.completion_tokens += wrap.completion_tokens
        result.cached_tokens += wrap.cached_tokens
        result.invalid_tool_calls += wrap.invalid_tool_calls
    finish = next((s for s in reversed(result.steps) if s.tool_name == "finish" and s.ok), None)
    outcome = finish.text if finish else f"worker stopped without finishing ({result.stop_reason})"
    await deps.hunt.finish_intent(
        mission_id, intent_id, outcome, failed=finish is None, actor=ctx.actor
    )
    return result


def open_hypotheses(snapshot: Snapshot) -> list[str]:
    return [short(h.id) for h in snapshot.of("hypothesis") if h.props["status"] not in CLOSED]
