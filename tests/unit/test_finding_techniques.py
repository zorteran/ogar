"""The technique of a finding is chosen by code from a closed list (hypothesis, playbooks, alert
rule), and coverage credits only findings an analyst has rated."""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any

import pytest

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.loop import ToolError
from ogar.agents.worker_tools import (
    FindingArgs,
    LeadArgs,
    WorkerContext,
    build_worker_tools,
    finding_args_for,
)
from ogar.config import Settings
from ogar.coverage import engine as coverage
from ogar.domain.models import SYSTEM, Actor, Operation
from ogar.graphs import store
from ogar.graphs.kinds import GLOBAL_SCOPE, Graph, Technique
from ogar.hunt.service import HuntError, TechniqueNotAllowed, short
from ogar.hunt.techniques import ENUM_CAP, AllowedTechniques, allowed_techniques
from ogar.llm.client import LLMResponse, Message, ScriptedLLM, call
from tests.conftest import ANALYST
from tests.helpers import C2
from tests.unit.test_reviews_and_proposals import Hunt, _hunt

JAN = Actor(type="human", id="jkowalski")

#: id -> (name, revoked, deprecated): a small slice of the enterprise matrix around lateral
#: movement, enough for families with live, revoked and deprecated members
FAMILY: dict[str, tuple[str, bool, bool]] = {
    "T1021": ("Remote Services", False, False),
    "T1021.001": ("Remote Desktop Protocol", False, False),
    "T1021.002": ("SMB/Windows Admin Shares", False, False),
    "T1021.006": ("Windows Remote Management", True, False),  # revoked
    "T1021.007": ("Cloud Services", False, True),  # deprecated
    "T1047": ("Windows Management Instrumentation", False, False),
    "T1047.001": ("Made-up WMI child", False, False),
    "T1110": ("Brute Force", False, False),
    "T1110.001": ("Password Guessing", False, False),
    "T1110.003": ("Password Spraying", False, False),
    "T1550": ("Use Alternate Authentication Material", False, False),
}


@pytest.fixture
async def stix(deps: Deps) -> None:
    async with deps.sessions() as session, session.begin():
        for tid, (name, revoked, deprecated) in FAMILY.items():
            await store.upsert_node(
                session,
                graph=Graph.THREAT,
                scope=GLOBAL_SCOPE,
                kind="technique",
                props=Technique(
                    technique_id=tid,
                    name=name,
                    stix_id=f"attack-pattern--{tid}",
                    is_subtechnique="." in tid,
                    revoked=revoked,
                    deprecated=deprecated,
                ),
                classification="JAWNE",
                actor=SYSTEM,
            )


async def _allowed(
    deps: Deps, technique_ids: list[str], playbooks: list[str] | None = None
) -> AllowedTechniques:
    async with deps.sessions() as session:
        return await allowed_techniques(session, {"technique_ids": technique_ids}, playbooks or [])


# ------------------------------------------------------------------ the allowed list


async def test_a_parent_allows_its_live_subtechniques_only(deps: Deps, stix: None) -> None:
    allowed = await _allowed(deps, ["T1021"])
    assert allowed.ids == ["T1021", "T1021.001", "T1021.002"]  # revoked .006, deprecated .007 out
    assert allowed.hypothesis_ids == ["T1021"]
    assert allowed.names["T1021.002"] == "SMB/Windows Admin Shares"


async def test_a_subtechnique_allows_its_parent_and_siblings(deps: Deps, stix: None) -> None:
    allowed = await _allowed(deps, ["T1110.003"])
    assert allowed.ids[0] == "T1110.003"  # the hypothesis' own id comes first
    assert sorted(allowed.ids) == ["T1110", "T1110.001", "T1110.003"]


async def test_a_single_exact_technique_still_gets_its_family(deps: Deps, stix: None) -> None:
    allowed = await _allowed(deps, ["T1047"])
    assert allowed.ids == ["T1047", "T1047.001"] and allowed.single_family()


async def test_playbook_ids_widen_only_inside_the_hypothesis_family(deps: Deps, stix: None) -> None:
    allowed = await _allowed(deps, ["T1021"], ["T1021.001", "T1047", "T1550", "T9999"])
    # T1047 and T1550 join exactly (no widening to T1047.001); T9999 is not in the bundle
    assert allowed.ids == ["T1021", "T1021.001", "T1021.002", "T1047", "T1550"]
    assert "T1047.001" not in allowed.ids


async def test_a_revoked_playbook_id_and_an_empty_hypothesis(deps: Deps, stix: None) -> None:
    assert (await _allowed(deps, ["T1021"], ["T1021.006"])).ids == [
        "T1021",
        "T1021.001",
        "T1021.002",
    ]
    empty = await _allowed(deps, [])
    assert empty.ids == [] and empty.enum() is None


async def test_an_alert_mission_allows_the_rule_techniques_of_every_family(
    deps: Deps, stix: None
) -> None:
    # an alert triage has one hypothesis carrying the alert rule's techniques
    allowed = await _allowed(deps, ["T1021.002", "T1047"])
    assert not allowed.single_family()
    assert allowed.ids[:2] == ["T1021.002", "T1047"]
    assert {"T1021", "T1021.001", "T1047.001"} <= set(allowed.ids)


def test_describe_is_short_and_the_enum_is_capped() -> None:
    many = AllowedTechniques(
        ids=[f"T{1000 + i}" for i in range(30)], names={}, hypothesis_ids=["T1000"]
    )
    assert many.describe().count("T10") == 12 and many.describe().endswith("(+18 more)")
    assert many.enum() is None
    few = AllowedTechniques(ids=["T1021", "T1021.002"], names={"T1021": "Remote Services"})
    assert few.describe() == "T1021 Remote Services, T1021.002"
    assert few.enum() == ["T1021", "T1021.002"] and ENUM_CAP == 20


# ------------------------------------------------------------------ record_finding


async def _finding(
    deps: Deps,
    hunt: Hunt,
    techniques: list[str],
    *,
    title: str = "Remote execution",
    entities: list[str] | None = None,
    intent_id: uuid.UUID | None = None,
    suggested: list[str] | None = None,
) -> uuid.UUID:
    obs = await hunt.observe(f"{title} observed")
    return await deps.hunt.record_finding(
        hunt.mission.id,
        title=title,
        description="d",
        severity="high",
        technique_ids=techniques,
        observation_refs=[obs],
        entities=entities if entities is not None else ["castelblack"],
        actor=ANALYST,
        intent_id=intent_id or hunt.intent_id,
        suggested_techniques=suggested,
    )


async def _props(deps: Deps, hunt: Hunt, fid: uuid.UUID) -> dict[str, Any]:
    nodes = (await deps.hunt.snapshot(hunt.mission.id)).of("finding")
    return next(n.props for n in nodes if n.id == fid)


async def test_an_outside_technique_is_rejected_with_the_list(
    deps: Deps, operation: Operation, stix: None
) -> None:
    hunt = await _hunt(deps, operation, "wmic", ["T1047"])
    with pytest.raises(TechniqueNotAllowed) as caught:
        await _finding(deps, hunt, ["T1021.002", "T1047", "T1110.001"])
    message = str(caught.value)
    assert caught.value.outside == ["T1021.002", "T1110.001"]
    assert "T1047 Windows Management Instrumentation" in message and "T1047.001" in message
    assert "choose from these" in message.lower() and "record_lead" in message
    assert "do not tag it here" in message
    assert (await deps.hunt.snapshot(hunt.mission.id)).of("finding") == []  # nothing stored


async def test_inside_ids_are_accepted_and_a_missing_one_is_assigned(
    deps: Deps, operation: Operation, stix: None
) -> None:
    hunt = await _hunt(deps, operation, "rdp", ["T1021"])
    inside = await _finding(deps, hunt, ["T1021.002"], title="SMB admin share")
    assert (await _props(deps, hunt, inside))["technique_ids"] == ["T1021.002"]
    bare = await _finding(deps, hunt, [], title="Something else", entities=["winterfell"])
    assert (await _props(deps, hunt, bare))["technique_ids"] == ["T1021"]


async def test_no_technique_is_assigned_to_a_multi_family_or_empty_hypothesis(
    deps: Deps, operation: Operation, stix: None
) -> None:
    op = operation
    multi = await _hunt(deps, op, "alert", ["T1021.002", "T1047"])
    fid = await _finding(deps, multi, [])
    assert (await _props(deps, multi, fid))["technique_ids"] == []
    both = await _finding(deps, multi, ["T1047", "T1021.001"], title="Both", entities=["a", "b"])
    assert sorted((await _props(deps, multi, both))["technique_ids"]) == ["T1021.001", "T1047"]
    empty = await _hunt(deps, op, "none", [])
    with pytest.raises(HuntError, match="names no technique"):
        await _finding(deps, empty, ["T1047"])
    ok = await _finding(deps, empty, [])
    assert (await _props(deps, empty, ok))["technique_ids"] == []


async def test_playbook_techniques_of_the_intent_extend_the_list(
    deps: Deps, operation: Operation, stix: None
) -> None:
    hunt = await _hunt(deps, operation, "pb", ["T1021"])
    with pytest.raises(TechniqueNotAllowed):
        await _finding(deps, hunt, ["T1047"])
    await deps.hunt.record_playbooks(hunt.mission.id, hunt.intent_id, ["wmi"], ANALYST, ["T1047"])
    allowed = await deps.hunt.allowed_techniques_for(hunt.mission.id, hunt.intent_id)
    assert allowed is not None and "T1047" in allowed.ids and allowed.ids[0] == "T1021"
    fid = await _finding(deps, hunt, ["T1047"])
    assert (await _props(deps, hunt, fid))["technique_ids"] == ["T1047"]


async def test_the_twin_merge_stays_inside_the_list_of_the_finding_merged_into(
    deps: Deps, operation: Operation, stix: None
) -> None:
    op = operation
    hunt = await _hunt(deps, op, "twins", ["T1021"])
    first = await _finding(
        deps, hunt, ["T1021.002"], title="SMB", entities=["castelblack", "winterfell"]
    )
    # a second hypothesis of the same mission, about WMI, finds the same hosts
    other_hyp, _ = await deps.hunt.add_hypothesis(
        hunt.mission.id,
        statement="wmi",
        technique_ids=["T1047"],
        data_sources=["zeek.connection"],
        actor=ANALYST,
    )
    other_intent = await deps.hunt.add_intent(
        hunt.mission.id,
        hypothesis_ref=short(other_hyp),
        description="d",
        profile="network",
        actor=ANALYST,
    )
    merged = await _finding(
        deps,
        hunt,
        ["T1047"],
        title="WMI",
        entities=["winterfell", "castelblack"],
        intent_id=other_intent,
    )
    assert merged == first  # twins
    props = await _props(deps, hunt, first)
    assert props["technique_ids"] == ["T1021.002"]  # T1047 is outside the twin's list
    assert props["suggested_techniques"] == ["T1047"]  # kept as a pointer only
    # inside its own list a union is still a union
    same = await _finding(
        deps, hunt, ["T1021.001"], title="RDP", entities=["castelblack", "winterfell"]
    )
    assert same == first
    assert (await _props(deps, hunt, first))["technique_ids"] == ["T1021.001", "T1021.002"]


async def test_suggested_techniques_are_stix_checked_and_never_the_findings_own(
    deps: Deps, operation: Operation, stix: None
) -> None:
    hunt = await _hunt(deps, operation, "sug", ["T1021"])
    fid = await _finding(
        deps, hunt, ["T1021.002"], suggested=["t1047", "T1021.002", "T9999", "T1021.006", "T1047"]
    )
    # unknown and revoked ids are dropped, the finding's own id and duplicates too
    assert (await _props(deps, hunt, fid))["suggested_techniques"] == ["T1047"]


# ------------------------------------------------------------------ worker tools


def _record_finding_schema(tools: list[Any]) -> dict[str, Any]:
    tool = next(t for t in tools if t.name == "record_finding")
    return tool.schema()["function"]["parameters"]["properties"]["technique_ids"]  # type: ignore[no-any-return]


async def test_the_tool_schema_carries_the_list_as_an_enum(
    deps: Deps, operation: Operation, stix: None
) -> None:
    hunt = await _hunt(deps, operation, "enum", ["T1021"])
    ctx = WorkerContext(deps, operation, hunt.mission.id, hunt.intent_id)
    plain = _record_finding_schema(build_worker_tools(ctx, "network"))
    assert "enum" not in plain.get("items", {})  # no list known: the legacy schema
    ctx.allowed_techniques = await deps.hunt.allowed_techniques_for(hunt.mission.id, hunt.intent_id)
    schema = _record_finding_schema(build_worker_tools(ctx, "network"))
    assert schema["items"] == {"type": "string", "enum": ["T1021", "T1021.001", "T1021.002"]}
    assert "T1021 Remote Services" in schema["description"]


def test_a_long_list_has_no_enum_and_an_empty_one_says_leave_empty() -> None:
    ids = [f"T{1000 + i}" for i in range(ENUM_CAP + 1)]
    long_args = finding_args_for(AllowedTechniques(ids=ids, hypothesis_ids=ids[:1]))
    prop = long_args.model_json_schema()["properties"]["technique_ids"]
    assert "enum" not in prop.get("items", {}) and "T1000" in prop["description"]
    none = finding_args_for(AllowedTechniques()).model_json_schema()["properties"]["technique_ids"]
    assert "Leave empty" in none["description"]
    assert finding_args_for(None) is FindingArgs


async def test_a_rejected_tag_is_remembered_and_attached_to_the_next_finding(
    deps: Deps, operation: Operation, stix: None
) -> None:
    hunt = await _hunt(deps, operation, "remember", ["T1021"])
    ctx = hunt.ctx
    ctx.allowed_techniques = await deps.hunt.allowed_techniques_for(hunt.mission.id, hunt.intent_id)
    tools = {t.name: t for t in build_worker_tools(ctx, "network")}
    obs = await hunt.observe("SMB admin share used")
    wrong = FindingArgs(
        title="WMI",
        description="d",
        severity="high",
        technique_ids=["T1047"],
        observation_ids=[obs],
    )
    with pytest.raises(ToolError, match="record_lead"):
        await tools["record_finding"].handler(wrong)
    assert ctx.dropped_techniques == ["T1047"]
    right = FindingArgs(
        title="SMB", description="d", severity="high", technique_ids=["T1021.002"],
        observation_ids=[obs], entities=["castelblack"],
    )  # fmt: skip
    assert (await tools["record_finding"].handler(right)).startswith("finding recorded")
    (node,) = (await deps.hunt.snapshot(hunt.mission.id)).of("finding")
    assert node.props["technique_ids"] == ["T1021.002"]
    assert node.props["suggested_techniques"] == ["T1047"]
    assert ctx.dropped_techniques == []  # used once


async def test_a_lead_can_name_a_technique_that_is_checked(
    deps: Deps, operation: Operation, stix: None
) -> None:
    hunt = await _hunt(deps, operation, "lead", ["T1021"])
    tools = {t.name: t for t in build_worker_tools(hunt.ctx, "network")}
    await tools["record_lead"].handler(
        LeadArgs(text="wmic process call create on castelblack", technique_id="t1047")
    )
    await tools["record_lead"].handler(LeadArgs(text="plain lead"))
    with pytest.raises(ToolError, match="T9999"):
        await tools["record_lead"].handler(LeadArgs(text="made up", technique_id="T9999"))
    leads = {
        n.props["text"]: n.props for n in (await deps.hunt.snapshot(hunt.mission.id)).of("lead")
    }
    assert leads["wmic process call create on castelblack"]["technique_id"] == "T1047"
    assert leads["plain lead"]["technique_id"] is None
    assert "made up" not in leads
    state = roles.render_state(await deps.hunt.snapshot(hunt.mission.id))
    assert "(T1047): wmic process call create" in state  # the planner sees it


async def test_a_worker_is_sent_back_for_a_tag_outside_its_list_then_records_a_lead(
    deps: Deps, operation: Operation, stix: None, tmp_path: Path
) -> None:
    deps.settings = Settings(
        language="en", api={"auth": "none"}, playbooks={"path": tmp_path / "none"}
    )
    mission = await deps.hunt.create_mission(operation, title="wmic", input_text="x", actor=ANALYST)
    hyp_id, _ = await deps.hunt.add_hypothesis(
        mission.id,
        statement="RDP lateral movement",
        technique_ids=["T1021.001"],
        data_sources=["zeek.connection"],
        actor=ANALYST,
    )
    intent_id = await deps.hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="d", profile="network", actor=ANALYST
    )
    claimed = await deps.hunt.claim_intent(mission.id)
    assert claimed is not None
    seen: dict[str, Any] = {}

    def last_tool(messages: list[Message]) -> str:
        return next((m["content"] for m in reversed(messages) if m["role"] == "tool"), "")

    def script(messages: list[Message], tools: list[dict[str, Any]]) -> LLMResponse:
        done = [
            c["function"]["name"]
            for m in messages
            if m["role"] == "assistant"
            for c in m.get("tool_calls", [])
        ]
        if not done:
            seen["user"] = messages[1]["content"]
            seen["tools"] = tools
            return call("beacon_stats", dataset="zeek.connection")
        if done[-1] == "beacon_stats":
            ledger = re.search(r"ledger_id: (\w{8})", last_tool(messages))
            assert ledger
            return call(
                "record_observation",
                text=f"10.0.0.77 -> {C2}:443 every ~61 s, 30 connections",
                ledger_id=ledger.group(1),
                stance="supports",
            )
        obs = re.search(
            r"id: (\w{8})", next(m["content"] for m in messages if "recorded, id" in m["content"])
        )
        assert obs
        finding = {
            "title": f"Regular connections to {C2}",
            "description": "Regular outbound connections",
            "severity": "high",
            "observation_ids": [obs.group(1)],
            "entities": ["10.0.0.77", C2],
        }
        if done[-1] == "record_observation":
            return call("record_finding", technique_ids=["T1047"], **finding)  # outside the list
        if done[-1] == "record_finding" and "may not tag" in last_tool(messages):
            seen["rejection"] = last_tool(messages)
            return call("record_finding", technique_ids=["T1021.001"], **finding)
        if done[-1] == "record_finding":
            return call(
                "record_lead", text="WMI process creation seen on 10.0.0.77", technique_id="T1047"
            )
        return call("finish", outcome="Recorded one finding and one lead.")

    deps.llm = ScriptedLLM(script)
    await roles.run_worker(deps, operation, mission.id, intent_id, claimed[1])

    assert (
        "TECHNIQUES you may tag a finding with: T1021.001 Remote Desktop Protocol" in seen["user"]
    )
    record = next(t for t in seen["tools"] if t["function"]["name"] == "record_finding")
    enum = record["function"]["parameters"]["properties"]["technique_ids"]["items"]["enum"]
    assert enum == ["T1021.001", "T1021", "T1021.002"]
    assert "record_lead" in seen["rejection"] and "T1021.001" in seen["rejection"]
    snap = await deps.hunt.snapshot(mission.id)
    (finding,) = snap.of("finding")
    assert finding.props["technique_ids"] == ["T1021.001"]
    assert finding.props["suggested_techniques"] == ["T1047"]
    (lead,) = snap.of("lead")
    assert lead.props["technique_id"] == "T1047"
    assert len(snap.of("hypothesis")) == 1  # no hypothesis is created from a lead


# ------------------------------------------------------------------ coverage results


def _rows(rows: list[coverage.CoverageRow]) -> dict[str, coverage.CoverageRow]:
    return {r.technique_id: r for r in rows}


def test_hunt_result_states_for_every_combination_of_ratings() -> None:
    f = coverage.hunt_result_for
    one = ["T1021"]
    # a supported hunt with a finding carrying the technique
    assert f("T1021.002", one, "supported", [(["T1021.002"], None)]) == "supported_unreviewed"
    assert f("T1021.002", one, "supported", [(["T1021.002"], "confirmed")]) == "confirmed"
    assert (
        f("T1021.002", one, "supported", [(["T1021.002"], "false_positive")])
        == "supported_dismissed"
    )
    assert f("T1021.002", one, "supported", [(["T1021.002"], "benign")]) == "supported_dismissed"
    # mixed ratings: one confirmed wins; an unrated finding keeps it awaiting review
    mixed = [(["T1021.002"], "benign"), (["T1021.002"], "confirmed")]
    assert f("T1021.002", one, "supported", mixed) == "confirmed"
    unrated = [(["T1021.002"], "benign"), (["T1021.002"], None)]
    assert f("T1021.002", one, "supported", unrated) == "supported_unreviewed"
    # the family counts (parent of the finding's sub-technique, and the reverse)
    assert f("T1021", one, "supported", [(["T1021.002"], "confirmed")]) == "confirmed"
    assert f("T1021.002", one, "supported", [(["T1021"], "confirmed")]) == "confirmed"
    # a finding about another technique's family does not confirm this one
    assert f("T1021.002", one, "supported", [(["T1047"], "confirmed")]) == "supported_unreviewed"
    # no findings: nothing is rated
    assert f("T1021.002", one, "supported", []) == "supported_unreviewed"
    # a technique-less finding of a single-family hypothesis counts; of a multi-family one not
    assert f("T1021", one, "supported", [([], "confirmed")]) == "confirmed"
    chain = ["T1021.002", "T1047"]
    assert f("T1047", chain, "supported", [(["T1021.002"], "confirmed")]) == "inconclusive"
    assert f("T1047", chain, "supported", [([], "confirmed")]) == "inconclusive"
    assert f("T1021.002", chain, "supported", [(["T1021.002"], "confirmed")]) == "confirmed"
    # other statuses pass through
    for status in ("refuted", "inconclusive", "testing", "open"):
        assert f("T1021", one, status, [(["T1021"], "confirmed")]) == status


def test_best_result_order_and_the_layer_legend() -> None:
    order = coverage.VERDICT_ORDER
    ranked = sorted(order, key=lambda s: -order[s])
    assert ranked[:6] == [
        "confirmed", "supported_unreviewed", "supported_dismissed",
        "refuted", "inconclusive", "testing",
    ]  # fmt: skip
    rows = [
        coverage.CoverageRow(
            technique_id=tid, name=tid, tactics=[], result=res, hunts=[f"m: {res}"], in_focus=True,
            actors=["APT"],
        )
        for tid, res in (
            ("T1", "confirmed"), ("T2", "supported_unreviewed"), ("T3", "supported_dismissed"),
            ("T4", "refuted"), ("T5", "inconclusive"), ("T6", "testing"),
        )
    ]  # fmt: skip
    layer = coverage.navigator_layers(rows, "op")["hunts"]
    colours = {t["techniqueID"]: t["color"] for t in layer["techniques"]}
    assert len(set(colours.values())) == 6  # every state has its own colour
    labels = [item["label"] for item in layer["legendItems"]]
    assert "supported, awaiting review" in labels and any("confirmed" in x for x in labels)
    assert len(labels) == 6
    # priority and mission proposals do not break on the new values
    for row in rows:
        row.priority = coverage._priority(row)
        assert row.priority >= 0
    assert [p.technique_id for p in coverage.propose_missions(rows)] == ["T5", "T6"]


async def test_coverage_credits_only_analyst_rated_findings(
    deps: Deps, operation: Operation, stix: None
) -> None:
    async def hunted(
        title: str, technique: str, hunt_techniques: list[str]
    ) -> tuple[Hunt, uuid.UUID]:
        hunt = await _hunt(deps, operation, title, hunt_techniques)
        fid = await _finding(
            deps, hunt, [technique], title=f"{title} finding", entities=[f"{title}-host", "x"]
        )
        claimed = await deps.hunt.claim_intent(hunt.mission.id)
        assert claimed is not None
        await deps.hunt.finish_intent(
            hunt.mission.id, claimed[0], "found", failed=False, actor=ANALYST
        )
        await deps.hunt.conclude_hypothesis(
            hunt.mission.id, short(hunt.hyp_id), "supported", "the activity occurred", ANALYST
        )
        return hunt, fid

    _rated, rated_id = await hunted("rated", "T1021.002", ["T1021"])
    _dismissed, dismissed_id = await hunted("dismissed", "T1047", ["T1047"])
    await hunted("waiting", "T1110.003", ["T1110"])
    await deps.reviews.review_finding(
        operation, short(rated_id), verdict="confirmed", reason="r", actor=JAN
    )
    await deps.reviews.review_finding(
        operation, short(dismissed_id), verdict="false_positive", reason="r", actor=JAN
    )

    async with deps.sessions() as session:
        rows = _rows(await coverage.compute(session, operation, reviews=deps.reviews))
        blind = _rows(await coverage.compute(session, operation))  # no reviews supplied
    assert rows["T1021"].result == "confirmed"
    assert rows["T1021"].hunts == ["rated: confirmed"]
    assert rows["T1047"].result == "supported_dismissed"
    assert rows["T1047"].hunts == ["dismissed: supported_dismissed"]
    assert rows["T1110"].result == "supported_unreviewed"
    assert rows["T1110"].hunts == ["waiting: supported_unreviewed"]
    assert rows["T1550"].result == "none" and "never hunted" in rows["T1550"].gaps
    assert blind["T1021"].result == "supported_unreviewed"  # nothing rated, nothing confirmed
    # re-rating changes the result the next time somebody asks
    await deps.reviews.review_finding(
        operation, short(rated_id), verdict="benign", reason="r", actor=JAN
    )
    async with deps.sessions() as session:
        again = _rows(await coverage.compute(session, operation, reviews=deps.reviews))
    assert again["T1021"].result == "supported_dismissed"
    # the API rows carry the new values
    from httpx import ASGITransport, AsyncClient

    from ogar.api.app import app

    app.state.deps = deps
    app.state.tasks = set()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://ogar.test") as http:
        got = await http.get(f"/api/operations/{operation.id}/coverage?all_techniques=true")
        layers = await http.get(f"/api/operations/{operation.id}/coverage/layers")
    by_id = {r["technique_id"]: r for r in got.json()}
    assert by_id["T1047"]["result"] == "supported_dismissed"
    assert by_id["T1110"]["hunts"] == ["waiting: supported_unreviewed"]
    assert {i["label"] for i in layers.json()["hunts"]["legendItems"]} >= {
        "supported, awaiting review"
    }
