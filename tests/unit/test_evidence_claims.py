"""Facts and claims: the data the program reads from a result, and the one-time challenge of
what a model's text claims beyond it (numbers, times, causal links). Observation, finding,
intent outcome, verdict reason and mission summary."""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.loop import Tool, ToolError
from ogar.agents.reporter import L, render_report
from ogar.agents.worker_tools import (
    FindingArgs,
    FinishArgs,
    ObservationArgs,
    WorkerContext,
    build_worker_tools,
)
from ogar.api.app import app
from ogar.backends.base import Column
from ogar.domain.models import Operation
from ogar.evidence.data import (
    DATA_MAX_JSON,
    ObservationData,
    collect_addresses,
    derive_data,
    render_data_line,
    size,
)
from ogar.evidence.redact import REDACTED
from ogar.hunt.service import EvidenceChallenge, HuntError, short
from ogar.knowledge.models import HostMention
from ogar.llm.client import LLMResponse, Message, ScriptedLLM, call
from tests.conftest import ANALYST

T0 = datetime(2026, 11, 27, 19, 43, 37, tzinfo=UTC)


# ------------------------------------------------------------------ data derivation (pure)


def ts(i: int) -> str:
    return (T0 + timedelta(seconds=i)).isoformat()


def test_plain_rows_give_counts_times_columns_and_hosts() -> None:
    cols = [
        Column(name="@timestamp", type="date"),
        Column(name="source.ip", type="ip"),
        Column(name="user.name", type="keyword"),
    ]
    users = ["Administrator", "vagrant"] + [f"u{i}" for i in range(13)]
    rows = [[ts(0), "192.0.2.11", user] for user in users]
    data = derive_data(cols, rows, address_map={"192.0.2.11": "winterfell", "192.0.2.99": "x"})
    assert data.rows == 15 and not data.truncated
    assert (data.time_from, data.time_to) == ("2026-11-27T19:43:37Z", "2026-11-27T19:43:37Z")
    by_name = {c.name: c for c in data.columns}
    assert by_name["user.name"].distinct == 15 and by_name["source.ip"].top == [("192.0.2.11", 15)]
    assert data.address_map == {"192.0.2.11": "winterfell"}  # only addresses of the result
    assert render_data_line(data) == (
        "DATA: 15 rows; 2026-11-27T19:43:37Z–19:43:37Z; source.ip: 192.0.2.11 = winterfell ×15; "
        "user.name: 15 distinct (Administrator, vagrant, u0, …)"
    )


def test_a_span_across_days_is_written_in_full() -> None:
    cols = [Column(name="@timestamp", type="date")]
    rows = [[ts(0)], [(T0 + timedelta(days=2)).isoformat()]]
    line = render_data_line(derive_data(cols, rows))
    assert "2026-11-27T19:43:37Z–2026-11-29T19:43:37Z" in line


def test_an_aggregation_gives_numeric_cells_per_group() -> None:
    cols = [
        Column(name="source.ip", type="ip"),
        Column(name="hits", type="long"),
        Column(name="distinct_users", type="long"),
        Column(name="destination.port", type="long"),
    ]
    rows = [[f"192.0.2.{i}", 100 - i, i, 445] for i in range(1, 14)]
    data = derive_data(cols, rows)
    assert len(data.aggregates) == 10  # up to ~10 groups
    assert data.aggregates[0] == {"group": "192.0.2.1 | 445", "hits": 99, "distinct_users": 1}
    assert "destination.port" not in data.aggregates[0]  # an ECS field is not an aggregate
    assert "192.0.2.1 | 445: hits=99 distinct_users=1" in render_data_line(data)
    assert "more groups" in render_data_line(data)


def test_truncated_result_and_missing_rows_warning_are_stated() -> None:
    cols = [Column(name="a", type="keyword")]
    data = derive_data(
        cols, [["x"]], truncated=True, warnings=["skipped rows"], rows_may_be_missing=True
    )
    assert data.truncated and data.rows_may_be_missing and data.time_from is None
    line = render_data_line(data)
    assert "1 rows (TRUNCATED at row cap)" in line and "WARNING: rows may be missing" in line


def test_no_time_column_means_no_span() -> None:
    data = derive_data([Column(name="a", type="long")], [[1], [2]])
    assert data.time_from is None and "–" not in render_data_line(data)


def test_analytic_lines_come_from_the_tool_and_are_bounded() -> None:
    data = derive_data(
        [Column(name="a", type="keyword")],
        [["x"]],
        analytic=[f"pair {i} conns={30 + i} " + "y" * 300 for i in range(20)],
    )
    assert len(data.analytic) <= 6 and all(len(a) <= 110 for a in data.analytic)
    assert "tool: pair 0 conns=30" in render_data_line(data)


def test_secrets_are_redacted_in_values_and_analytic_lines() -> None:
    cols = [Column(name="process.command_line", type="keyword")]
    rows = [["wmic /node:10.0.0.1 /password:hunter2 process call create x"]]
    data = derive_data(cols, rows, analytic=["ran net use \\\\h\\s hunter3 /user:a"])
    dumped = json.dumps(data.model_dump())
    assert "hunter2" not in dumped and "hunter3" not in dumped and REDACTED in dumped
    assert "hunter2" not in render_data_line(data)


def test_data_is_capped() -> None:
    cols = [Column(name=f"field.number{i}", type="keyword") for i in range(30)] + [
        Column(name="count", type="long")
    ]
    rows = [[f"value-{i}-{j}-" + "z" * 50 for i in range(30)] + [j] for j in range(200)]
    data = derive_data(
        cols,
        rows,
        address_map={f"192.0.2.{i}": f"host-{i}" for i in range(40)},
        analytic=["a " * 60] * 6,
    )
    assert size(data) <= DATA_MAX_JSON
    assert len(render_data_line(data)) <= 700


def test_collect_addresses_takes_whole_cell_addresses_only() -> None:
    rows = [["192.0.2.1", "ran 10.9.9.9 now", ["192.0.2.2", "300.1.1.1"]], ["192.0.2.1", "", []]]
    assert collect_addresses(["a", "b", "c"], rows) == ["192.0.2.1", "192.0.2.2"]


# ------------------------------------------------------------------ harness: a mission with a ledger


class Hunt:
    """One mission, one hypothesis, one intent, the worker tools of that intent."""

    QUERY = "FROM logs-zeek* | KEEP @timestamp, source.ip, destination.ip, destination.port"

    def __init__(self, deps: Deps, operation: Operation) -> None:
        self.deps, self.operation = deps, operation

    async def start(self, description: str = "Look at zeek connections") -> Hunt:
        deps = self.deps
        self.mission = await deps.hunt.create_mission(
            self.operation, title="m", input_text="x", actor=ANALYST
        )
        self.hyp_id, _ = await deps.hunt.add_hypothesis(
            self.mission.id,
            statement="If C2 beacons, zeek shows regular connections",
            technique_ids=[],
            data_sources=["zeek.connection"],
            actor=ANALYST,
        )
        self.intent_id = await deps.hunt.add_intent(
            self.mission.id,
            hypothesis_ref=short(self.hyp_id),
            description=description,
            profile="network",
            actor=ANALYST,
        )
        self.ctx = WorkerContext(deps, self.operation, self.mission.id, self.intent_id)
        self.tools: dict[str, Tool] = {t.name: t for t in build_worker_tools(self.ctx, "network")}
        out = await self.ctx.esql(self.QUERY)
        self.ledger = short(out.ledger_id)
        return self

    async def observe(
        self, text: str, *, challenge: bool = False, stance: str = "supports"
    ) -> uuid.UUID:
        return await self.deps.hunt.record_observation(
            self.mission.id,
            intent_id=self.intent_id,
            text=text,
            ledger_ref=self.ledger,
            stance=stance,  # type: ignore[arg-type]
            actor=ANALYST,
            challenge=challenge,
        )

    async def node(self, node_id: uuid.UUID, kind: str) -> dict[str, Any]:
        snap = await self.deps.hunt.snapshot(self.mission.id)
        return next(n.props for n in snap.of(kind) if n.id == node_id)

    async def conclude_intent(self) -> None:
        claimed = await self.deps.hunt.claim_intent(self.mission.id)
        assert claimed is not None


@pytest.fixture
async def hunt(deps: Deps, operation: Operation) -> Hunt:
    return await Hunt(deps, operation).start()


# ------------------------------------------------------------------ observation


async def test_an_observation_stores_the_data_the_program_read(hunt: Hunt) -> None:
    node = await hunt.observe("40 connections, all to port 443")
    props = await hunt.node(node, "observation")
    data = ObservationData.model_validate(props["data"])
    assert data.rows == 40 and props["unsupported_numbers"] == []
    assert any(c.name == "destination.port" and c.top == [("443", 40)] for c in data.columns)
    assert props["data_line"].startswith("DATA: 40 rows; 2026-11-01T00:00:00Z–")
    assert props["data_line"] == render_data_line(data)
    assert size(data) <= DATA_MAX_JSON


async def test_an_unsupported_number_is_challenged_once_then_accepted_with_the_flag(
    hunt: Hunt,
) -> None:
    text = "WMIC ran 6 times, 123 sessions every 34.6 s"
    with pytest.raises(EvidenceChallenge) as caught:
        await hunt.observe(text, challenge=True)
    message = str(caught.value)
    assert "not in the result: 6, 123, 34.6" in message and "DATA: 40 rows" in message
    assert (await hunt.deps.hunt.snapshot(hunt.mission.id)).of(
        "observation"
    ) == []  # nothing stored
    node = await hunt.observe(text, challenge=False)  # the repeat
    props = await hunt.node(node, "observation")
    assert props["unsupported_numbers"] == ["6", "123", "34.6"] and props["text"] == text
    assert "DATA: 40 rows" in props["data_line"]  # the data line is stored apart from the text


async def test_numbers_of_the_intent_text_and_the_query_do_not_count(
    deps: Deps, operation: Operation
) -> None:
    hunt = await Hunt(deps, operation).start("Find event 4624 on port 3389 above threshold 15")
    await hunt.observe("event 4624 on port 3389, threshold 15, LIMIT keeps 40", challenge=True)


async def test_the_tool_replies_with_the_data_line_and_sends_a_bad_text_back_once(
    hunt: Hunt,
) -> None:
    observe = hunt.tools["record_observation"].handler
    args = ObservationArgs(text="99 connections", ledger_id=hunt.ledger, stance="supports")
    with pytest.raises(ToolError, match=r"not in the result: 99.*\nDATA: 40 rows"):
        await observe(args)
    reply = await observe(args)  # the same text again is accepted
    assert reply.startswith("stored. DATA: 40 rows;") and "observation recorded, id: " in reply
    reply = await observe(
        ObservationArgs(text="40 connections", ledger_id=hunt.ledger, stance="neutral")
    )
    assert reply.startswith("stored. DATA: 40 rows;")
    (flagged, clean) = (await hunt.deps.hunt.snapshot(hunt.mission.id)).of("observation")
    assert {
        flagged.props["unsupported_numbers"] != [],
        clean.props["unsupported_numbers"] == [],
    } == {True}


async def test_a_worker_run_cannot_burn_its_budget_on_challenges(hunt: Hunt) -> None:
    observe = hunt.tools["record_observation"].handler
    for n in (91, 92, 93, 94):  # every text is new and wrong: only two are sent back
        try:
            await observe(
                ObservationArgs(text=f"{n} hits", ledger_id=hunt.ledger, stance="neutral")
            )
        except ToolError:
            continue
    assert len((await hunt.deps.hunt.snapshot(hunt.mission.id)).of("observation")) == 2


async def test_analytic_lines_make_the_tools_derived_values_allowed(hunt: Hunt) -> None:
    hunt.ctx.note_analytic(
        hunt.ledger, ["10.0.0.77 -> 203.0.113.99:443 conns=30 median_interval=61.0s score=1.0"]
    )
    reply = await hunt.tools["record_observation"].handler(
        ObservationArgs(
            text="30 conns, median interval 61 s, score 1.0",
            ledger_id=hunt.ledger,
            stance="supports",
        )
    )
    assert "tool: 10.0.0.77 -> 203.0.113.99:443 conns=30" in reply
    (obs,) = (await hunt.deps.hunt.snapshot(hunt.mission.id)).of("observation")
    assert obs.props["unsupported_numbers"] == []


async def test_addresses_are_mapped_to_hosts_through_the_inventory(
    hunt: Hunt, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def hosts(environment: str, text: str) -> list[HostMention]:
        assert "10.0.0.5" in text
        return [HostMention(name="winterfell", address="10.0.0.5")]

    hunt.deps.hunt.attach_evidence(hunt.deps.query.store, hosts)
    node = await hunt.observe("40 connections")
    props = await hunt.node(node, "observation")
    assert props["data"]["address_map"] == {"10.0.0.5": "winterfell"}
    assert "10.0.0.5 = winterfell" in props["data_line"]


async def test_without_an_evidence_store_nothing_is_checked(hunt: Hunt) -> None:
    from ogar.hunt.service import HuntService

    bare = HuntService(hunt.deps.sessions)
    node = await bare.record_observation(
        hunt.mission.id,
        intent_id=hunt.intent_id,
        text="9999 things",
        ledger_ref=hunt.ledger,
        stance="neutral",
        actor=ANALYST,
        challenge=True,
    )
    snap = await bare.snapshot(hunt.mission.id)
    props = next(n.props for n in snap.of("observation") if n.id == node)
    assert props["unsupported_numbers"] == [] and props["data"]["rows"] == 40


# ------------------------------------------------------------------ finding


async def finding(hunt: Hunt, obs: uuid.UUID, description: str, **kw: Any) -> uuid.UUID:
    title = kw.pop("title", "Beaconing")
    return await hunt.deps.hunt.record_finding(
        hunt.mission.id,
        title=title,
        description=description,
        severity="high",
        technique_ids=[],
        observation_refs=[short(obs)],
        entities=kw.pop("entities", [f"{title}-a", f"{title}-b"]),  # distinct: no merging
        actor=ANALYST,
        intent_id=hunt.intent_id,
        **kw,
    )


async def test_a_finding_is_checked_against_the_union_of_its_observations(hunt: Hunt) -> None:
    obs = await hunt.observe("40 connections")
    await finding(hunt, obs, "40 connections to port 443", challenge=True)  # fine
    with pytest.raises(EvidenceChallenge, match=r"not in the result: 777"):
        await finding(hunt, obs, "777 connections", title="Other", challenge=True)
    node = await finding(hunt, obs, "777 connections", title="Other", challenge=False)
    props = await hunt.node(node, "finding")
    assert props["unsupported_numbers"] == ["777"] and props["unlinked_causal_claim"] is False


async def test_a_causal_claim_needs_a_linking_observation(hunt: Hunt) -> None:
    obs = await hunt.observe("40 connections", stance="supports")
    text = "The account was compromised and then used to run commands"
    with pytest.raises(EvidenceChallenge, match=r"causal link.*link_observation"):
        await finding(hunt, obs, text, challenge=True)
    # repeated without a link: accepted, flagged
    node = await finding(hunt, obs, text, title="A", challenge=False)
    props = await hunt.node(node, "finding")
    assert props["unlinked_causal_claim"] is True and props["causal_link"] is None
    # with a valid link: accepted and stored, no challenge even with challenge on
    linked = await finding(hunt, obs, text, title="B", challenge=True, link_observation=short(obs))
    props = await hunt.node(linked, "finding")
    assert props["causal_link"] == str(obs) and props["unlinked_causal_claim"] is False


async def test_link_observation_must_be_a_supporting_observation_of_the_mission(
    hunt: Hunt,
) -> None:
    neutral = await hunt.observe("40 connections", stance="neutral")
    with pytest.raises(HuntError, match="stance supports"):
        await finding(hunt, neutral, "x", link_observation=short(neutral))
    with pytest.raises(HuntError, match="not found in this mission"):
        await finding(hunt, neutral, "x", link_observation="deadbeef")


async def test_sequence_wording_passes_without_a_challenge(hunt: Hunt) -> None:
    obs = await hunt.observe("40 connections")
    node = await finding(
        hunt, obs, "A logon was followed by 40 connections", title="seq", challenge=True
    )
    props = await hunt.node(node, "finding")
    assert not props["unlinked_causal_claim"] and not props["unsupported_numbers"]


async def test_the_tool_sends_a_finding_back_once(hunt: Hunt) -> None:
    obs = await hunt.observe("40 connections")
    handler = hunt.tools["record_finding"].handler
    args = FindingArgs(
        title="T",
        description="This resulted in 555 compromised hosts",
        severity="high",
        observation_ids=[short(obs)],
    )
    with pytest.raises(ToolError, match=r"not in the result: 555.*causal link"):
        await handler(args)
    assert (await handler(args)).startswith("finding recorded")
    (found,) = (await hunt.deps.hunt.snapshot(hunt.mission.id)).of("finding")
    assert found.props["unsupported_numbers"] == ["555"] and found.props["unlinked_causal_claim"]


# ------------------------------------------------------------------ outcome, reason, summary


async def test_the_intent_outcome_is_challenged_by_the_finish_tool_and_flagged_on_finish(
    hunt: Hunt,
) -> None:
    await hunt.observe("40 connections")
    finish = hunt.tools["finish"].handler
    with pytest.raises(ToolError, match="not in the result: 321"):
        await finish(FinishArgs(outcome="Found 321 beacons"))
    assert await finish(FinishArgs(outcome="Found 321 beacons")) == "Found 321 beacons"
    assert await finish(FinishArgs(outcome="Found 40 connections")) == "Found 40 connections"
    claimed = await hunt.deps.hunt.claim_intent(hunt.mission.id)
    assert claimed is not None
    await hunt.deps.hunt.finish_intent(
        hunt.mission.id, hunt.intent_id, "Found 321 beacons", failed=False, actor=ANALYST
    )
    (intent,) = (await hunt.deps.hunt.snapshot(hunt.mission.id)).of("intent")
    assert intent.props["unsupported_numbers"] == ["321"]


async def test_an_outcome_without_observations_is_not_compared(hunt: Hunt) -> None:
    assert await hunt.tools["finish"].handler(FinishArgs(outcome="Nothing in 9 indices")) == (
        "Nothing in 9 indices"
    )


async def test_the_verdict_reason_is_challenged_once_and_flagged(hunt: Hunt) -> None:
    await hunt.observe("40 connections")
    await hunt.deps.hunt.claim_intent(hunt.mission.id)
    await hunt.deps.hunt.finish_intent(
        hunt.mission.id, hunt.intent_id, "done", failed=False, actor=ANALYST
    )
    args = (hunt.mission.id, short(hunt.hyp_id), "supported", "Seen 888 times", ANALYST)
    with pytest.raises(EvidenceChallenge, match="not in the result: 888"):
        await hunt.deps.hunt.conclude_hypothesis(*args, claims_challenge=True)  # type: ignore[arg-type]
    await hunt.deps.hunt.conclude_hypothesis(*args, claims_challenge=False)  # type: ignore[arg-type]
    (hyp,) = (await hunt.deps.hunt.snapshot(hunt.mission.id)).of("hypothesis")
    assert hyp.props["unsupported_numbers"] == ["888"] and hyp.props["status"] == "supported"


async def test_the_mission_summary_is_checked_against_every_observation(hunt: Hunt) -> None:
    obs = await hunt.observe("40 connections", stance="supports")
    await hunt.deps.hunt.claim_intent(hunt.mission.id)
    await hunt.deps.hunt.finish_intent(
        hunt.mission.id, hunt.intent_id, "done", failed=False, actor=ANALYST
    )
    await hunt.deps.hunt.conclude_hypothesis(
        hunt.mission.id, short(hunt.hyp_id), "supported", "40 connections", ANALYST
    )
    bad = "The sprayed account was then used for remote execution on 12 hosts"
    with pytest.raises(EvidenceChallenge) as caught:
        await hunt.deps.hunt.close_mission(hunt.mission.id, bad, ANALYST, challenge=True)
    assert "not in the result: 12" in str(caught.value) and "link_observations" in str(caught.value)
    await hunt.deps.hunt.close_mission(hunt.mission.id, bad, ANALYST)  # repeat: accepted
    claims = await hunt.deps.hunt.mission_claims(hunt.mission.id)
    assert claims == {
        "unsupported_numbers": ["12"],
        "unlinked_causal_claim": True,
        "causal_links": [],
    }
    # the claims reach the API (the mission view) and the report, in both languages
    app.state.deps = hunt.deps
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as client:
        state = (await client.get(f"/api/missions/{hunt.mission.id}")).json()
    assert state["mission"]["summary_claims"] == claims
    (observation,) = [n for n in state["nodes"] if n["kind"] == "observation"]
    assert observation["props"]["data_line"].startswith("DATA: 40 rows")
    for lang in ("pl", "en"):
        hunt.deps.settings.language = lang  # type: ignore[assignment]
        report = await render_report(hunt.deps, hunt.operation, hunt.mission.id, "s")
        assert L[lang]["unsupported"] in report and L[lang]["unlinked"] in report
        assert "DATA: 40 rows" in report
    assert str(obs)


async def test_a_linked_summary_records_the_link(hunt: Hunt) -> None:
    obs = await hunt.observe("40 connections", stance="supports")
    await hunt.deps.hunt.claim_intent(hunt.mission.id)
    await hunt.deps.hunt.finish_intent(
        hunt.mission.id, hunt.intent_id, "done", failed=False, actor=ANALYST
    )
    await hunt.deps.hunt.conclude_hypothesis(
        hunt.mission.id, short(hunt.hyp_id), "supported", "ok", ANALYST
    )
    await hunt.deps.hunt.close_mission(
        hunt.mission.id,
        "Beaconing compromised the host",
        ANALYST,
        link_observations=[short(obs)],
        challenge=True,
    )
    claims = await hunt.deps.hunt.mission_claims(hunt.mission.id)
    assert claims["unlinked_causal_claim"] is False and claims["causal_links"] == [short(obs)]
    with pytest.raises(HuntError, match="not found in this mission"):
        await hunt.deps.hunt.close_mission(
            hunt.mission.id, "x", ANALYST, link_observations=["deadbeef"]
        )


# ------------------------------------------------------------------ prompts see the data


async def test_the_planner_state_shows_each_observation_with_its_data_line(hunt: Hunt) -> None:
    await hunt.observe("40 connections")
    state = roles.render_state(await hunt.deps.hunt.snapshot(hunt.mission.id))
    assert re.search(r"OBSERVATION \w{8} \(supports\): 40 connections\n\s+DATA: 40 rows", state)


async def test_the_reporter_facts_carry_the_data_lines(hunt: Hunt) -> None:
    from ogar.agents.reporter import _facts

    await hunt.observe("40 connections")
    facts = _facts(await hunt.deps.hunt.snapshot(hunt.mission.id))
    assert re.search(r"OBSERVATION supports \w{8}: 40 connections\n\s+DATA: 40 rows", facts)


# ------------------------------------------------------------------ the step budget


async def test_a_normal_worker_run_with_a_challenge_on_each_step_fits_the_budget(
    deps: Deps, operation: Operation
) -> None:
    mission = await deps.hunt.create_mission(operation, title="m", input_text="x", actor=ANALYST)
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
        description="rank pairs",
        profile="network",
        actor=ANALYST,
    )
    claimed = await deps.hunt.claim_intent(mission.id)
    assert claimed is not None
    bad_obs = "10.0.0.77 beacons every ~59.5 s, 31 connections"
    bad_finding = "This led to compromise through 400 sessions"

    def script(messages: list[Message], tools: list[dict[str, Any]]) -> LLMResponse:
        done = [
            c["function"]["name"]
            for m in messages
            if m["role"] == "assistant"
            for c in m.get("tool_calls", [])
        ]
        last = next((m["content"] for m in reversed(messages) if m["role"] == "tool"), "")
        if not done:
            return call("beacon_stats", dataset="zeek.connection")
        ledger = next(
            re.search(r"ledger_id: (\w{8})", m["content"])
            for m in messages
            if m["role"] == "tool" and "ledger_id:" in m["content"]
        )
        assert ledger
        n = len(done)
        if n in (1, 2):  # a text with invented numbers; repeated once after the challenge
            return call(
                "record_observation", text=bad_obs, ledger_id=ledger.group(1), stance="supports"
            )
        obs = re.search(
            r"observation recorded, id: (\w{8})",
            "\n".join(m["content"] for m in messages if m["role"] == "tool"),
        )
        assert obs, last
        if n in (3, 4):
            return call(
                "record_finding", title="Beaconing", description=bad_finding, severity="high",
                observation_ids=[obs.group(1)], entities=["10.0.0.77"],
            )  # fmt: skip
        return call("finish", outcome="Beaconing found.")

    deps.llm = ScriptedLLM(script)
    result = await roles.run_worker(deps, operation, mission.id, intent_id, claimed[1])
    llm_turns = [s for s in result.steps if s.kind == "llm"]
    assert result.stop_reason == "terminal" and len(llm_turns) <= 6
    assert len(llm_turns) < deps.settings.engine.max_worker_steps
    snap = await deps.hunt.snapshot(mission.id)
    (observation,) = snap.of("observation")
    (found,) = snap.of("finding")
    assert observation.props["unsupported_numbers"] == ["59.5", "31"]
    assert found.props["unsupported_numbers"] == ["400"] and found.props["unlinked_causal_claim"]
    (intent,) = snap.of("intent")
    assert intent.props["status"] == "done"
