"""Agents on a scripted LLM: loop mechanics, hunt-graph rules, and a whole mission."""

from __future__ import annotations

import json
import re
import uuid
from datetime import timedelta
from typing import Any

import pytest
from pydantic import BaseModel
from sqlalchemy import select

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.agents.loop import ELIDED, Tool, ToolError, run_agent
from ogar.agents.reporter import build_report, mission_usage
from ogar.analytics import primitives
from ogar.backends.base import QueryLanguage
from ogar.db.models import AgentStepRow, MissionEventRow, OperationRow, QueryLedgerRow
from ogar.domain.models import Operation, QueryContext
from ogar.graphs import store
from ogar.graphs.kinds import Graph, Sensor, Traffic
from ogar.hunt.service import HuntError, sensor_sees, short
from ogar.llm.client import LLMResponse, Message, OpenAIChatClient, ScriptedLLM, ToolCall, call
from tests.conftest import ANALYST, T0
from tests.helpers import C2, scripted_team

# ------------------------------------------------------------------ loop


class AddArgs(BaseModel):
    a: int
    b: int


async def test_loop_feeds_validation_errors_back_and_stops_on_terminal_tool() -> None:
    seen: list[int] = []

    async def add(args: AddArgs) -> str:
        if args.a < 0:
            raise ToolError("a must not be negative")
        seen.append(args.a + args.b)
        return str(args.a + args.b)

    llm = ScriptedLLM(
        [
            LLMResponse(tool_calls=[ToolCall(id="1", name="add", arguments='{"a": "x"}')]),
            LLMResponse(tool_calls=[ToolCall(id="2", name="add", arguments="not json")]),
            call("nope"),
            call("add", a=-1, b=1),
            LLMResponse(content="thinking out loud"),
            call("add", a=2, b=3),
        ]
    )
    result = await run_agent(
        llm,
        model="m",
        system="s",
        user="u",
        tools=[Tool("add", "add", AddArgs, add, terminal=True)],
    )
    assert seen == [5] and result.terminal_tool == "add" and result.stop_reason == "terminal"
    assert result.invalid_tool_calls == 4
    tool_texts = [s.text for s in result.steps if s.kind == "tool"]
    assert "invalid arguments" in tool_texts[0] and "b:" in tool_texts[0]
    assert "not valid JSON" in tool_texts[1]
    assert "unknown tool" in tool_texts[2] and "a must not be negative" in tool_texts[3]
    # the nudge after a text-only reply
    assert llm.calls[-1][1][-1]["content"].startswith("Reply with a tool call")
    assert result.prompt_tokens == 300


async def test_loop_respects_step_limit_and_context_budget() -> None:
    async def big(args: AddArgs) -> str:
        return "x" * 4000

    llm = ScriptedLLM(lambda messages, tools: call("big", a=1, b=1))
    result = await run_agent(
        llm,
        model="m",
        system="s",
        user="u",
        tools=[Tool("big", "big", AddArgs, big)],
        max_steps=8,
        context_budget=3000,
    )
    assert result.stop_reason == "max_steps" and len(llm.calls) == 8
    last_messages = llm.calls[-1][1]
    tool_msgs = [m for m in last_messages if m["role"] == "tool"]
    assert tool_msgs[0]["content"] == ELIDED and tool_msgs[-1]["content"].startswith("xxx")


def test_tool_schema_is_plain_json_schema() -> None:
    schema = Tool("add", "adds", AddArgs, None).schema()  # type: ignore[arg-type]
    assert schema["function"]["parameters"]["required"] == ["a", "b"]
    assert "title" not in schema["function"]["parameters"]


# ------------------------------------------------------------------ primitives


def test_beacon_stats_ranks_regular_traffic_first() -> None:
    import random

    rng = random.Random(1)
    events: list[tuple[Any, str, str, int | None]] = [
        ((T0 + timedelta(seconds=60 * i + rng.uniform(-2, 2))).isoformat(), "10.0.0.1", C2, 443)
        for i in range(40)
    ]
    events += [
        (
            (T0 + timedelta(seconds=rng.uniform(0, 3600))).isoformat(),
            "10.0.0.1",
            "198.51.100.1",
            443,
        )
        for _ in range(40)
    ]
    events += [
        ((T0 + timedelta(seconds=i)).isoformat(), "10.0.0.2", "198.51.100.2", 80) for i in range(3)
    ]
    found = primitives.beacon_stats(events)
    assert [c.destination for c in found] == [C2, "198.51.100.1"]
    assert found[0].score > 0.9 and 58 < found[0].median_interval_s < 62
    assert found[1].score < 0.5


def test_beacon_stats_counts_a_connect_and_its_disconnect_as_one_session() -> None:
    """62 connection attempts and 61 disconnects are 62 sessions, about 68 s apart."""
    events: list[tuple[Any, ...]] = []
    for i in range(62):
        start = T0 + timedelta(seconds=68 * i)
        events.append((start.isoformat(), "192.0.2.10", "192.0.2.20", 3389, "start"))
        if i < 61:
            events.append(
                (
                    (start + timedelta(seconds=1)).isoformat(),
                    "192.0.2.10",
                    "192.0.2.20",
                    3389,
                    "end",
                )
            )
    (found,) = primitives.beacon_stats(events)
    assert found.connections == 62 and found.events == 123
    assert 67 < found.median_interval_s < 69
    assert primitives.beacon_count(found) == "sessions=62 events=123"
    assert "counts below are sessions" in primitives.beacon_head(123, [found])


def test_event_role_pairs_logon_with_logoff_and_leaves_a_zeek_row_alone() -> None:
    assert primitives.event_role("connection-attempt", None) == "start"
    assert primitives.event_role("rdp_disconnect", None) == "end"
    assert primitives.event_role(None, 4624) == "start"
    assert primitives.event_role(None, "4634") == "end"
    assert primitives.event_role("SF", None) == "event"


async def test_beacon_tool_tells_the_model_the_session_count(
    deps: Deps, operation: Operation
) -> None:
    from ogar.agents.worker_tools import BeaconArgs, WorkerContext, build_worker_tools
    from ogar.backends.memory import MemorySiemBackend
    from ogar.discovery.job import run_discovery
    from ogar.domain.models import SYSTEM

    docs: list[dict[str, Any]] = []
    for i in range(62):
        start = T0 + timedelta(seconds=68 * i)
        docs.append(
            {
                "@timestamp": start.isoformat(),
                "event.dataset": "zeek.connection",
                "event.action": "connection-attempt",
                "source.ip": "192.0.2.10",
                "destination.ip": "192.0.2.20",
                "destination.port": 3389,
            }
        )
        if i < 61:
            docs.append(
                {
                    "@timestamp": (start + timedelta(seconds=1)).isoformat(),
                    "event.dataset": "zeek.connection",
                    "event.action": "disconnect",
                    "source.ip": "192.0.2.10",
                    "destination.ip": "192.0.2.20",
                    "destination.port": 3389,
                }
            )
    backend = deps.query.backends()[0]
    assert isinstance(backend, MemorySiemBackend)
    backend.indices["logs-zeek.connection-default"] = docs
    await run_discovery(deps.sessions, backend, operation, actor=SYSTEM)
    mission = await deps.hunt.create_mission(
        operation, title="rdp", input_text="Look for RDP sessions.", actor=ANALYST
    )
    hyp_id, _ = await deps.hunt.add_hypothesis(
        mission.id,
        statement="If RDP beaconing happens, port 3389 is regular",
        technique_ids=[],
        data_sources=["zeek.connection"],
        actor=ANALYST,
    )
    intent_id = await deps.hunt.add_intent(
        mission.id,
        hypothesis_ref=short(hyp_id),
        description="time the sessions",
        profile="network",
        actor=ANALYST,
    )
    ctx = WorkerContext(deps, operation, mission.id, intent_id)
    tool = next(t for t in build_worker_tools(ctx, "network") if t.name == "beacon_stats")
    out = await tool.handler(BeaconArgs(dataset="zeek.connection"))
    assert "sessions=62 events=123" in out
    assert "median_interval=68" in out
    assert "counts below are sessions" in out


def test_dns_stats_flags_tunnelling_like_domains() -> None:
    import random

    rng = random.Random(2)
    names: list[tuple[str, int, str | None]] = [
        (
            "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=48)) + ".t.evil.test",
            1,
            None,
        )
        for _ in range(100)
    ]
    names += [(f"www{i % 5}.example.test", 20, "example.test") for i in range(5)]
    found = primitives.dns_stats(names)
    assert found[0].domain == "evil.test" and found[0].unique_names == 100
    assert found[0].score > 0.8 > found[1].score
    assert found[0].max_label_len == 48 and found[0].avg_entropy > 4


def test_sensor_visibility_is_a_model_not_an_assumption() -> None:
    ns = Traffic(direction="north-south")
    assert not sensor_sees(Sensor(name="s"), ns)  # unknown never sees
    assert sensor_sees(Sensor(name="s", direction="north-south"), ns)
    assert sensor_sees(Sensor(name="s", direction="both"), Traffic(direction="east-west"))
    assert not sensor_sees(
        Sensor(name="s", direction="north-south"), Traffic(direction="east-west")
    )
    tls = Traffic(direction="any", needs_decryption=True)
    assert not sensor_sees(Sensor(name="s", direction="both", tls_visibility="metadata"), tls)
    assert sensor_sees(Sensor(name="s", direction="both", tls_visibility="decrypted"), tls)


# ------------------------------------------------------------------ fixtures


async def _mission(deps: Deps, operation: Operation) -> uuid.UUID:
    mission = await deps.hunt.create_mission(
        operation, title="C2 beaconing", input_text="Look for C2 beaconing", actor=ANALYST
    )
    return mission.id


# ------------------------------------------------------------------ hunt-graph rules


async def test_a_hypothesis_statement_cannot_contain_chinese(
    deps: Deps, operation: Operation
) -> None:
    mission_id = await _mission(deps, operation)
    with pytest.raises(HuntError, match="Chinese"):
        await deps.hunt.add_hypothesis(
            mission_id,
            statement="如果发生横向移动，我们将在 zeek.connection 看到流量",
            technique_ids=[],
            data_sources=["zeek.connection"],
            actor=ANALYST,
        )
    node_id, _note = await deps.hunt.add_hypothesis(
        mission_id,
        statement="Jeśli jest ruch boczny, w zeek.connection zobaczymy połączenia.",
        technique_ids=[],
        data_sources=["zeek.connection"],
        actor=ANALYST,
    )
    stored = next(
        h for h in (await deps.hunt.snapshot(mission_id)).of("hypothesis") if h.id == node_id
    )
    assert stored.props["statement"].startswith("Jeśli jest ruch boczny")


async def test_hypothesis_validation_and_missing_telemetry(
    deps: Deps, operation: Operation
) -> None:
    mission_id = await _mission(deps, operation)
    hunt = deps.hunt
    with pytest.raises(HuntError, match="T9999"):
        await hunt.add_hypothesis(
            mission_id, statement="x", technique_ids=["T9999"], data_sources=["zeek.connection"],
            actor=ANALYST,
        )  # fmt: skip
    with pytest.raises(HuntError, match=r"zeek\.smb.*Available: .*zeek\.connection"):
        await hunt.add_hypothesis(
            mission_id, statement="x", technique_ids=[], data_sources=["zeek.smb"], actor=ANALYST
        )
    node_id, note = await hunt.add_hypothesis(
        mission_id,
        statement="If SMB lateral movement happens we will see it in zeek.smb",
        technique_ids=["T1059.001"],
        data_sources=[],
        missing_telemetry="zeek.smb (east-west SMB)",
        actor=ANALYST,
    )
    assert "INCONCLUSIVE" in note
    snap = await hunt.snapshot(mission_id)
    (hyp,) = snap.of("hypothesis")
    (gap,) = snap.of("gap")
    assert hyp.props["status"] == "inconclusive" and gap.props["missing"] == "data_source"
    assert gap.props["subject"] == "zeek.smb"
    assert (gap.id, node_id, "derived_from") in snap.edges
    async with deps.sessions() as session:
        anchors = await store.anchors_of(session, [node_id])
    assert [a.kind for a in anchors] == ["technique"]


async def test_a_gap_needs_a_discovery_result_or_a_query(deps: Deps, operation: Operation) -> None:
    """A sentence is not a gap. Discovery or a ledger row is (ADR-029)."""
    mission_id = await _mission(deps, operation)
    hunt = deps.hunt
    with pytest.raises(HuntError, match="must name a dataset"):
        await hunt.add_hypothesis(
            mission_id,
            statement="windows auth events are absent",
            technique_ids=[],
            data_sources=[],
            missing_telemetry="Brak zdarzeń uwierzytelniania Windows",
            actor=ANALYST,
        )
    bare = Operation(id=uuid.uuid4(), name="bare", classification="JAWNE", scope=operation.scope)
    async with deps.sessions() as session, session.begin():
        session.add(
            OperationRow(
                id=bare.id,
                name=bare.name,
                phase=bare.phase.value,
                classification=bare.classification,
                scope=bare.scope.model_dump(mode="json"),
            )
        )
    bare_mission = await hunt.create_mission(bare, title="x", input_text="x", actor=ANALYST)
    with pytest.raises(HuntError, match="no data source"):
        await hunt.add_hypothesis(
            bare_mission.id,
            statement="smb is absent",
            technique_ids=[],
            data_sources=[],
            missing_telemetry="zeek.smb",
            actor=ANALYST,
        )
    with pytest.raises(HuntError, match="has documents"):
        await hunt.record_gap(
            mission_id,
            description="endpoint is missing",
            missing="data_source",
            technique_ids=[],
            subject="endpoint.events.process",
            actor=ANALYST,
        )
    await hunt.record_gap(
        mission_id,
        description="no smb sensor",
        missing="data_source",
        technique_ids=[],
        subject="zeek.smb",
        actor=ANALYST,
    )
    with pytest.raises(HuntError, match="reports endpoint"):
        await hunt.record_gap(
            mission_id,
            description="no agent on the workstation",
            missing="host_coverage",
            technique_ids=[],
            subject="ws-01",
            actor=ANALYST,
        )
    await hunt.record_gap(
        mission_id,
        description="host sends nothing",
        missing="host_coverage",
        technique_ids=[],
        subject="lonely-host",
        actor=ANALYST,
    )
    with pytest.raises(HuntError, match="needs a query on this mission"):
        await hunt.record_gap(
            mission_id,
            description="event 4625 is absent",
            missing="field",
            technique_ids=[],
            subject="event.code",
            actor=ANALYST,
        )
    await hunt.record_gap(
        mission_id,
        description="no sensor can see this",
        missing="sensor_visibility",
        technique_ids=[],
        subject="sonda-north",
        actor=ANALYST,
    )
    await deps.query.run(
        QueryContext(operation=operation, actor=ANALYST, mission_id=mission_id),
        language=QueryLanguage.ESQL,
        text="FROM logs-zeek* | STATS n = COUNT(*)",
    )
    await hunt.record_gap(
        mission_id,
        description="the window is shorter than the logs",
        missing="retention",
        technique_ids=[],
        subject=None,
        actor=ANALYST,
    )
    with pytest.raises(HuntError, match="needs a query on this intent"):
        await hunt.record_gap(
            mission_id,
            description="something else",
            missing="other",
            technique_ids=[],
            subject=None,
            actor=ANALYST,
            intent_id=uuid.uuid4(),
        )


async def test_verdict_may_not_contradict_the_findings(deps: Deps, operation: Operation) -> None:
    """A finding that supports a hypothesis rules out `refuted`; `inconclusive` is sent back
    once when the finding carries the hypothesis's technique."""
    from ogar.hunt.service import ConclusionChallenge

    mission_id = await _mission(deps, operation)
    hunt = deps.hunt
    hyp_id, _ = await hunt.add_hypothesis(
        mission_id,
        statement="If encoded PowerShell runs, zeek.connection shows the download",
        technique_ids=["T1059.001"],
        data_sources=["zeek.connection"],
        traffic=Traffic(direction="north-south"),
        actor=ANALYST,
    )
    intent_id = await hunt.add_intent(
        mission_id, hypothesis_ref=short(hyp_id), description="check", profile="network",
        actor=ANALYST,
    )  # fmt: skip
    await hunt.claim_intent(mission_id)
    ctx = roles.WorkerContext(deps, operation, mission_id, intent_id)
    good = await ctx.esql("FROM logs-zeek* | STATS n = COUNT(*)")
    obs_id = await hunt.record_observation(
        mission_id, intent_id=intent_id, text="seen", ledger_ref=short(good.ledger_id),
        stance="supports", actor=ANALYST,
    )  # fmt: skip
    await hunt.record_finding(
        mission_id, title="t", description="d", severity="high", technique_ids=["T1059.001"],
        observation_refs=[short(obs_id)], entities=[], intent_id=intent_id, actor=ANALYST,
    )  # fmt: skip
    await hunt.finish_intent(mission_id, intent_id, "found", failed=False, actor=ANALYST)
    ref = short(hyp_id)
    with pytest.raises(HuntError, match="cannot conclude refuted: finding"):
        await hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)
    with pytest.raises(ConclusionChallenge, match="records this hypothesis's technique"):
        await hunt.conclude_hypothesis(
            mission_id, ref, "inconclusive", "unsure", ANALYST, challenge=True
        )
    assert "inconclusive" in await hunt.conclude_hypothesis(
        mission_id, ref, "inconclusive", "the finding does not show it", ANALYST
    )


async def test_refuted_is_refused_while_a_lead_records_the_same_technique(
    deps: Deps, operation: Operation
) -> None:
    """Seen on the pilot: the hypothesis looked at the domain controllers, the worker found the
    technique on a member server and recorded a lead, and the planner concluded `refuted`."""
    mission_id = await _mission(deps, operation)
    hunt = deps.hunt
    hyp_id, _ = await hunt.add_hypothesis(
        mission_id,
        statement="If encoded PowerShell runs on the servers, zeek.connection shows it",
        technique_ids=["T1059.001"],
        data_sources=["zeek.connection"],
        traffic=Traffic(direction="north-south"),
        actor=ANALYST,
    )
    intent_id = await hunt.add_intent(
        mission_id, hypothesis_ref=short(hyp_id), description="check", profile="network",
        actor=ANALYST,
    )  # fmt: skip
    await hunt.claim_intent(mission_id)
    ctx = roles.WorkerContext(deps, operation, mission_id, intent_id)
    good = await ctx.esql("FROM logs-zeek* | STATS n = COUNT(*)")
    await hunt.record_observation(
        mission_id, intent_id=intent_id, text="nothing here", ledger_ref=short(good.ledger_id),
        stance="refutes", actor=ANALYST,
    )  # fmt: skip
    lead_id = await hunt.record_lead(
        mission_id, text="seen on another host", actor=ANALYST, technique_id="T1059.001"
    )
    await hunt.finish_intent(mission_id, intent_id, "looked", failed=False, actor=ANALYST)
    async with deps.sessions() as session, session.begin():
        await store.upsert_node(
            session, graph=Graph.ENV, scope=str(operation.id), kind="sensor",
            props=Sensor(name="sonda-dmz", sensor_kind="zeek", direction="north-south"),
            classification="JAWNE", actor=ANALYST,
        )  # fmt: skip
    with pytest.raises(HuntError, match=f"cannot conclude refuted: lead {short(lead_id)}"):
        await hunt.conclude_hypothesis(mission_id, short(hyp_id), "refuted", "nothing", ANALYST)
    assert "inconclusive" in await hunt.conclude_hypothesis(
        mission_id, short(hyp_id), "inconclusive", "seen outside the scope", ANALYST
    )


async def test_evidence_chain_and_visibility_rules(deps: Deps, operation: Operation) -> None:
    mission_id = await _mission(deps, operation)
    hunt = deps.hunt
    hyp_id, _ = await hunt.add_hypothesis(
        mission_id,
        statement="If C2 beacons, zeek.connection shows regular connections",
        technique_ids=[],
        data_sources=["zeek.connection"],
        traffic=Traffic(direction="north-south"),
        actor=ANALYST,
    )
    intent_id = await hunt.add_intent(
        mission_id,
        hypothesis_ref=short(hyp_id),
        description="check",
        profile="network",
        actor=ANALYST,
    )
    claimed = await hunt.claim_intent(mission_id)
    assert claimed is not None and claimed[0] == intent_id
    assert await hunt.claim_intent(mission_id) is None  # one worker per intent

    ctx = roles.WorkerContext(deps, operation, mission_id, intent_id)
    rejected = await ctx.esql("FROM secret-hr | LIMIT 1")
    good = await ctx.esql("FROM logs-zeek* | STATS n = COUNT(*)")
    with pytest.raises(HuntError, match="did not succeed"):
        await hunt.record_observation(
            mission_id, intent_id=intent_id, text="x", ledger_ref=short(rejected.ledger_id),
            stance="supports", actor=ANALYST,
        )  # fmt: skip
    with pytest.raises(HuntError, match="not a query of this mission"):
        await hunt.record_observation(
            mission_id, intent_id=intent_id, text="x", ledger_ref="deadbeef", stance="supports",
            actor=ANALYST,
        )  # fmt: skip
    with pytest.raises(HuntError, match="at least one observation"):
        await hunt.record_finding(
            mission_id, title="t", description="d", severity="high", technique_ids=[],
            observation_refs=[], entities=[], actor=ANALYST,
        )  # fmt: skip
    with pytest.raises(HuntError, match="still pending or running"):
        await hunt.conclude_hypothesis(mission_id, short(hyp_id), "inconclusive", "r", ANALYST)

    obs_id = await hunt.record_observation(
        mission_id, intent_id=intent_id, text="nothing regular", ledger_ref=short(good.ledger_id),
        stance="refutes", actor=ANALYST,
    )  # fmt: skip
    await hunt.finish_intent(mission_id, intent_id, "looked, nothing", failed=False, actor=ANALYST)
    with pytest.raises(HuntError, match="cannot conclude supported"):
        await hunt.conclude_hypothesis(mission_id, short(hyp_id), "supported", "r", ANALYST)
    # the sensor's direction is unknown -> absence of evidence proves nothing
    with pytest.raises(HuntError, match="no sensor is known to see"):
        await hunt.conclude_hypothesis(
            mission_id, short(hyp_id), "refuted", "nothing found", ANALYST
        )
    with pytest.raises(HuntError, match="still open"):
        await hunt.close_mission(mission_id, "s", ANALYST)
    msg = await hunt.conclude_hypothesis(
        mission_id, short(hyp_id), "inconclusive", "no view", ANALYST
    )
    assert "gap was recorded" in msg
    snap = await hunt.snapshot(mission_id)
    assert [g.props["missing"] for g in snap.of("gap")] == ["sensor_visibility"]
    assert (obs_id, hyp_id, "refutes") in snap.edges

    # once an analyst states what the probe sees, the same evidence is enough to refute
    async with deps.sessions() as session, session.begin():
        await store.upsert_node(
            session, graph=Graph.ENV, scope=str(operation.id), kind="sensor",
            props=Sensor(name="sonda-dmz", sensor_kind="zeek", direction="north-south"),
            classification="JAWNE", actor=ANALYST,
        )  # fmt: skip
    assert "refuted" in await hunt.conclude_hypothesis(
        mission_id, short(hyp_id), "refuted", "looked, nothing", ANALYST
    )
    await hunt.close_mission(mission_id, "done", ANALYST)


# ------------------------------------------------------------------ whole mission


async def test_mission_end_to_end_on_mock_llm(deps: Deps, operation: Operation) -> None:
    deps.llm = scripted_team()
    deps.settings.engine.planner_debounce_s = 0.0
    mission_id = await _mission(deps, operation)
    intake = await roles.run_intake(deps, operation, mission_id)
    assert intake.terminal_tool == "done"
    run = await run_mission(deps, operation, mission_id)
    assert run.intents_run == 1 and not run.forced_close and not run.errors

    snap = await deps.hunt.snapshot(mission_id)
    assert snap.mission.status == "closed"
    statuses = sorted(h.props["status"] for h in snap.of("hypothesis"))
    assert statuses == ["inconclusive", "supported"]
    (finding,) = snap.of("finding")
    (obs,) = snap.of("observation")
    assert finding.props["observation_ids"] == [str(obs.id)]
    assert [g.props["subject"] for g in snap.of("gap")] == ["zeek.smb"]

    async with deps.sessions() as session:
        ledger = (await session.execute(select(QueryLedgerRow))).scalars().all()
        mine = [r for r in ledger if r.mission_id == mission_id]
        assert len(mine) == 1 and mine[0].intent_id is not None
        assert str(mine[0].id) == obs.props["ledger_id"]
        assert mine[0].evidence_ref == obs.props["evidence_ref"]
        steps = (await session.execute(select(AgentStepRow))).scalars().all()
        assert {s.role for s in steps} == {"intake", "planner", "worker"}
        kinds = [e.kind for e in (await session.execute(select(MissionEventRow))).scalars()]
    assert kinds[0] == "mission.created" and kinds[-1] == "mission.closed"
    assert "finding.recorded" in kinds and "gap.recorded" in kinds

    report = await build_report(deps, operation, mission_id)
    assert "## 1. Prepare" in report and "## 4. Knowledge" in report
    assert "Summary: beaconing" in report and "SUPPORTED" in report and "INCONCLUSIVE" in report
    assert obs.props["evidence_ref"] in report and "zeek.smb" in report
    assert (await deps.hunt.get_mission(mission_id)).report_md == report


async def test_worker_sees_summaries_not_raw_rows(deps: Deps, operation: Operation) -> None:
    deps.llm = scripted_team()
    deps.settings.engine.planner_debounce_s = 0.0
    mission_id = await _mission(deps, operation)
    await roles.run_intake(deps, operation, mission_id)
    await run_mission(deps, operation, mission_id)
    llm = deps.llm
    assert isinstance(llm, ScriptedLLM)
    worker_calls = [
        c for c in llm.calls if c[1][0]["content"].startswith("You are a threat-hunting")
    ]
    biggest = max(len(json.dumps(c[1])) for c in worker_calls)
    assert biggest < 12_000
    assert "OUTPUT LANGUAGE" in worker_calls[0][1][0]["content"]
    assert "tiny ES|QL subset" in worker_calls[0][1][0]["content"]  # backend fragment by capability
    tool_names = [t["function"]["name"] for t in worker_calls[0][2]]
    # 14 before asset_profile joined the network profile
    assert (
        "beacon_stats" in tool_names and "process_tree" not in tool_names and len(tool_names) <= 15
    )


async def test_worker_out_of_steps_gets_one_wrapup_turn_to_record_its_finding(
    deps: Deps, operation: Operation
) -> None:
    """A worker that keeps querying until its budget is gone must still be able to conclude."""
    deps.settings.engine.max_worker_steps = 3
    mission = await deps.hunt.create_mission(operation, title="C2", input_text="C2", actor=ANALYST)
    hyp_id, _ = await deps.hunt.add_hypothesis(
        mission.id,
        statement="beacon",
        technique_ids=[],
        data_sources=["zeek.connection"],
        actor=ANALYST,
    )
    intent_id = await deps.hunt.add_intent(
        mission.id,
        hypothesis_ref=short(hyp_id),
        description="check",
        profile="network",
        actor=ANALYST,
    )
    claimed = await deps.hunt.claim_intent(mission.id)
    assert claimed is not None

    def script(messages: list[Message], tools: list[dict[str, Any]]) -> LLMResponse:
        names = [t["function"]["name"] for t in tools]
        last = next((m["content"] for m in reversed(messages) if m["role"] == "tool"), "")
        done = [
            c["function"]["name"]
            for m in messages
            if m["role"] == "assistant"
            for c in m.get("tool_calls", [])
        ]
        if "beacon_stats" not in names:  # the wrap-up turn: only recording tools are offered
            assert names == ["record_finding", "record_lead", "record_gap", "finish"]
            if not done:
                obs = re.search(r"observation (\w{8})", messages[1]["content"])
                assert obs and "OBSERVATIONS YOU RECORDED" in messages[1]["content"]
                return call("record_finding", title="Beaconing", description="d", severity="high",
                            observation_ids=[obs.group(1)], entities=[C2])  # fmt: skip
            return call("finish", outcome="recorded in wrap-up")
        if not done:
            return call("beacon_stats", dataset="zeek.connection")
        if done == ["beacon_stats"]:
            assert "[2 step(s) left]" in last and "finishing tool NOW" in last
            ledger = re.search(r"ledger_id: (\w{8})", last)
            assert ledger
            return call(
                "record_observation", text="regular", ledger_id=ledger.group(1), stance="supports"
            )
        return call(
            "find_events", dataset="zeek.connection", group_by=["destination.ip"]
        )  # keeps digging

    deps.llm = ScriptedLLM(script)
    await roles.run_worker(deps, operation, mission.id, intent_id, claimed[1])
    snap = await deps.hunt.snapshot(mission.id)
    (finding,) = snap.of("finding")
    (intent,) = snap.of("intent")
    assert finding.props["entities"] == [C2]
    assert intent.props["status"] == "done" and intent.props["outcome"] == "recorded in wrap-up"


async def test_findings_about_the_same_entities_are_merged(
    deps: Deps, operation: Operation
) -> None:
    mission = await deps.hunt.create_mission(operation, title="m", input_text="x", actor=ANALYST)
    hyp_id, _ = await deps.hunt.add_hypothesis(
        mission.id, statement="h", technique_ids=[], data_sources=["zeek.connection"], actor=ANALYST
    )
    intent_id = await deps.hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="d", profile="network", actor=ANALYST
    )
    ctx = roles.WorkerContext(deps, operation, mission.id, intent_id)
    obs = []
    for text in ("first", "second", "third"):
        out = await ctx.esql("FROM logs-zeek* | STATS n = COUNT(*)")
        obs.append(
            await deps.hunt.record_observation(
                mission.id,
                intent_id=intent_id,
                text=text,
                ledger_ref=short(out.ledger_id),
                stance="supports",
                actor=ANALYST,
            )
        )

    async def finding(
        title: str, severity: str, entities: list[str], observation: uuid.UUID
    ) -> uuid.UUID:
        return await deps.hunt.record_finding(
            mission.id, title=title, description="d", severity=severity, technique_ids=[],  # type: ignore[arg-type]
            observation_refs=[short(observation)], entities=entities, actor=ANALYST, intent_id=intent_id,
        )  # fmt: skip

    a = await finding("Beacon to C2", "medium", ["ws-07", C2, "updater.exe"], obs[0])
    b = await finding(
        "C2 beaconing by updater.exe on ws-07",
        "high",
        ["ws-07", C2, "updater.exe", "10.0.0.77"],
        obs[1],
    )
    c = await finding("Credential dumping", "high", ["srv-02", "procdump64.exe"], obs[2])
    assert a == b and c != a
    snap = await deps.hunt.snapshot(mission.id)
    merged = next(f for f in snap.of("finding") if f.id == a)
    assert len(snap.of("finding")) == 2 and merged.props["severity"] == "high"
    assert len(merged.props["observation_ids"]) == 2 and "10.0.0.77" in merged.props["entities"]


# ------------------------------------------------------------------ cached tokens


def test_client_keeps_tool_call_extra_content() -> None:
    parsed = OpenAIChatClient._parse(
        {
            "choices": [
                {
                    "message": {
                        "tool_calls": [
                            {
                                "id": "c1",
                                "function": {"name": "ping", "arguments": "{}"},
                                "extra_content": {"google": {"thought_signature": "sig"}},
                            }
                        ]
                    }
                }
            ]
        }
    )
    assert parsed.tool_calls[0].extra_content == {"google": {"thought_signature": "sig"}}
    bare = OpenAIChatClient._parse(
        {
            "choices": [
                {"message": {"tool_calls": [{"function": {"name": "ping", "arguments": "{}"}}]}}
            ]
        }
    )
    assert bare.tool_calls[0].extra_content is None


async def test_loop_echoes_tool_call_extra_content() -> None:
    seen: dict[str, Any] = {}

    async def noop(args: AddArgs) -> str:
        return "ok"

    def answer(messages: list[Message], tools: list[dict[str, Any]]) -> LLMResponse:
        for message in messages:
            calls = message.get("tool_calls")
            if message.get("role") == "assistant" and isinstance(calls, list):
                seen["calls"] = calls
        if any(message.get("role") == "tool" for message in messages):
            return call("finish", a=2, b=2)
        response = call("noop", a=1, b=1)
        response.tool_calls[0].extra_content = {"google": {"thought_signature": "sig"}}
        return response

    await run_agent(
        ScriptedLLM(answer),
        model="m",
        system="s",
        user="u",
        tools=[
            Tool("noop", "noop", AddArgs, noop),
            Tool("finish", "finish", AddArgs, noop, terminal=True),
        ],
    )
    assert seen["calls"][0]["extra_content"] == {"google": {"thought_signature": "sig"}}
    assert seen["calls"][0]["function"]["name"] == "noop"


@pytest.mark.parametrize(
    ("usage", "expected"),
    [
        ({"prompt_tokens": 10, "prompt_tokens_details": {"cached_tokens": 7}}, 7),
        ({"prompt_tokens": 10}, 0),
        ({"prompt_tokens": 10, "prompt_tokens_details": None}, 0),
        ({"prompt_tokens": 10, "prompt_tokens_details": {"cached_tokens": None}}, 0),
        ({"prompt_tokens": 10, "prompt_tokens_details": "weird"}, 0),
        ({"prompt_tokens": 10, "prompt_tokens_details": {}}, 0),
    ],
)
def test_client_parses_cached_tokens(usage: dict[str, Any], expected: int) -> None:
    parsed = OpenAIChatClient._parse({"choices": [{"message": {"content": "hi"}}], "usage": usage})
    assert parsed.prompt_tokens == 10 and parsed.cached_tokens == expected
    no_usage = OpenAIChatClient._parse({"choices": [{"message": {"content": "hi"}}]})
    assert no_usage.cached_tokens == 0


async def test_loop_accumulates_cached_tokens() -> None:
    async def noop(args: AddArgs) -> str:
        return "ok"

    def answer(messages: list[Message], tools: list[dict[str, Any]]) -> LLMResponse:
        response = call("noop", a=1, b=1) if len(messages) < 5 else call("noop", a=2, b=2)
        return response.model_copy(update={"cached_tokens": 60})

    result = await run_agent(
        ScriptedLLM(answer),
        model="m",
        system="s",
        user="u",
        tools=[Tool("noop", "noop", AddArgs, noop, terminal=True)],
    )
    llm_steps = [s for s in result.steps if s.kind == "llm"]
    assert llm_steps and all(s.cached_tokens == 60 for s in llm_steps)
    assert result.cached_tokens == 60 * len(llm_steps)
    assert result.prompt_tokens == 100 * len(llm_steps)  # unchanged meaning


async def test_mission_persists_and_reports_cached_tokens(deps: Deps, operation: Operation) -> None:
    team = scripted_team()
    inner = team._script
    assert callable(inner)

    def cached(messages: list[Message], tools: list[dict[str, Any]]) -> LLMResponse:
        return inner(messages, tools).model_copy(update={"cached_tokens": 40})

    deps.llm = ScriptedLLM(cached)
    deps.settings.engine.planner_debounce_s = 0.0
    mission_id = await _mission(deps, operation)
    await roles.run_intake(deps, operation, mission_id)
    run = await run_mission(deps, operation, mission_id)
    async with deps.sessions() as session:
        steps = (
            (await session.execute(select(AgentStepRow).where(AgentStepRow.kind == "llm")))
            .scalars()
            .all()
        )
    assert steps and all(s.cached_tokens == 40 for s in steps)
    assert run.cached_tokens > 0 and run.cached_tokens <= run.prompt_tokens
    assert (await mission_usage(deps, mission_id))[2] == sum(s.cached_tokens for s in steps)
    report = await build_report(deps, operation, mission_id)  # may add reporter LLM steps
    assert f"prompt {(await mission_usage(deps, mission_id))[0]} (cached " in report


async def test_intake_cannot_pad_the_mission_with_hypotheses(
    deps: Deps, operation: Operation
) -> None:
    """Seen live: six variants of one behaviour, each then worked as its own hypothesis."""

    def hyp(n: int) -> LLMResponse:
        return call(
            "propose_hypothesis",
            statement=f"If variant {n} happens, zeek.connection shows it",
            technique_ids=["T1059"],
            data_sources=["zeek.connection"],
            traffic={"direction": "north-south"},
        )

    deps.llm = ScriptedLLM(
        [hyp(n) for n in range(1, roles.MAX_INTAKE_HYPOTHESES + 2)] + [call("done")]
    )
    mission_id = await _mission(deps, operation)
    result = await roles.run_intake(deps, operation, mission_id)
    assert result.terminal_tool == "done" and result.invalid_tool_calls == 1
    assert (
        len((await deps.hunt.snapshot(mission_id)).of("hypothesis")) == roles.MAX_INTAKE_HYPOTHESES
    )
    refused = [s for s in result.steps if s.kind == "tool" and not s.ok]
    assert "maximum" in refused[0].text and "done" in refused[0].text


async def test_intake_refuses_a_missing_telemetry_claim_that_names_no_dataset(
    deps: Deps, operation: Operation
) -> None:
    """Repeating a sentence does not make it a discovery result."""
    mission_id = await _mission(deps, operation)

    def script(messages: list[Any], tools: list[dict[str, Any]]) -> Any:
        if sum(1 for m in messages if m["role"] == "tool") < 2:
            return call(
                "propose_hypothesis",
                statement="If kerberoasting happens, 4769 with RC4 shows it",
                data_sources=[],
                missing_telemetry="windows security log",
            )
        return call("done")

    llm = ScriptedLLM(script)
    deps.llm = llm
    await roles.run_intake(deps, operation, mission_id)
    results = [str(m["content"]) for m in llm.calls[-1][1] if m["role"] == "tool"]
    assert "must name a dataset" in results[0] and "zeek.connection" in results[0]
    assert "must name a dataset" in results[1]
    snap = await deps.hunt.snapshot(mission_id)
    assert snap.of("hypothesis") == [] and snap.of("gap") == []


async def test_intake_rejects_a_multi_family_hypothesis_and_accepts_one_per_technique(
    deps: Deps, operation: Operation, tmp_path: Any
) -> None:
    """A chain is several hypotheses: one technique family each, enforced by code."""
    import json

    from ogar.attack.stix_loader import load_bundle
    from ogar.domain.models import SYSTEM

    ids = {"T1110.003": "Password Spraying", "T1021.002": "SMB/Windows Admin Shares",
           "T1558.003": "Kerberoasting"}  # fmt: skip
    objs = [
        {
            "type": "attack-pattern", "id": f"attack-pattern--x{i}", "name": name,
            "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
            "x_mitre_is_subtechnique": True,
        }
        for i, (tid, name) in enumerate(ids.items())
    ]  # fmt: skip
    path = tmp_path / "extra.json"
    path.write_text(json.dumps({"type": "bundle", "id": "bundle--1", "objects": objs}))
    async with deps.sessions() as session, session.begin():
        await load_bundle(session, path, classification="JAWNE", actor=SYSTEM)

    chain = list(ids)

    def hyp(tids: list[str]) -> LLMResponse:
        return call(
            "propose_hypothesis",
            statement=f"If {tids} is active, zeek.connection shows it",
            technique_ids=tids,
            data_sources=["zeek.connection"],
            traffic={"direction": "east-west"},
        )

    deps.llm = ScriptedLLM([hyp(chain)] + [hyp([t]) for t in chain] + [call("done")])
    mission_id = await _mission(deps, operation)
    result = await roles.run_intake(deps, operation, mission_id)
    refused = [s for s in result.steps if s.kind == "tool" and not s.ok]
    assert len(refused) == 1
    assert "one hypothesis per technique" in refused[0].text
    assert "T1110.003, T1021.002, T1558.003" in refused[0].text
    hyps = (await deps.hunt.snapshot(mission_id)).of("hypothesis")
    assert [h.props["technique_ids"] for h in hyps] == [[t] for t in chain] or {
        h.props["technique_ids"][0] for h in hyps
    } == set(chain)
    assert len(hyps) == 3 and result.terminal_tool == "done"


async def test_intake_keeps_the_rule_techniques_of_an_alert_in_one_hypothesis(
    deps: Deps, operation: Operation, tmp_path: Any
) -> None:
    """Alert triage: one hypothesis ("the alert is a true positive") with the rule's techniques."""
    import json

    from ogar.attack.stix_loader import load_bundle
    from ogar.domain.models import SYSTEM

    objs = [
        {
            "type": "attack-pattern", "id": f"attack-pattern--y{i}", "name": tid,
            "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
        }
        for i, tid in enumerate(["T1003", "T1218"])
    ]  # fmt: skip
    path = tmp_path / "extra.json"
    path.write_text(json.dumps({"type": "bundle", "id": "bundle--2", "objects": objs}))
    async with deps.sessions() as session, session.begin():
        await load_bundle(session, path, classification="JAWNE", actor=SYSTEM)
    deps.llm = ScriptedLLM(
        [
            call(
                "propose_hypothesis",
                statement="If the alert is a true positive, zeek.connection shows the flow",
                technique_ids=["T1003", "T1218"],
                data_sources=["zeek.connection"],
                traffic={"direction": "east-west"},
            ),
            call("done"),
        ]
    )
    mission = await deps.hunt.create_mission(
        operation, title="Alert: x", input_text="alert x", input_kind="alert", actor=ANALYST
    )
    result = await roles.run_intake(deps, operation, mission.id)
    assert all(s.ok for s in result.steps if s.kind == "tool")
    assert len((await deps.hunt.snapshot(mission.id)).of("hypothesis")) == 1
