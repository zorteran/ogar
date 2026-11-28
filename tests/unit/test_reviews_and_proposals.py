"""ADR-016: finding reviews, fact proposals, and the invariant that a fact which is not active is
never context (not matched, not rendered, not pinned to findings, not shown to intake/planner)."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import select

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.agents.fact_proposals import (
    MAX_PROPOSALS,
    propose_facts_for_mission,
    select_candidates,
)
from ogar.agents.loop import Tool
from ogar.agents.reporter import build_report
from ogar.agents.worker_tools import (
    EsqlArgs,
    FindingArgs,
    ObservationArgs,
    WorkerContext,
    build_worker_tools,
)
from ogar.api.app import app
from ogar.db.models import AssetFactRow, AuditLogRow
from ogar.domain.models import Actor, Operation
from ogar.graphs import store
from ogar.graphs.kinds import Graph, Sensor, Traffic, finding_match_key
from ogar.hunt import recurring
from ogar.hunt.service import short
from ogar.knowledge.models import FactDraft, FactStatus, Role, SubjectKind
from ogar.knowledge.reviews import (
    ReviewError,
    ReviewService,
    draft_fact_from_finding,
)
from ogar.knowledge.service import KnowledgeError, KnowledgeService
from ogar.llm.client import LLMError, LLMResponse, Message, ScriptedLLM, call
from ogar.services import auth
from tests.conftest import ANALYST
from tests.helpers import scripted_team

ENV = "default"
JAN = Actor(type="human", id="jkowalski")
ANNA = Actor(type="human", id="anna")
BOT = Actor(type="agent", id="reporter")
SYSTEM_ACTOR = Actor(type="system", id="ogar")


@pytest.fixture
def kb(deps: Deps) -> KnowledgeService:
    return deps.knowledge


@pytest.fixture
def rv(deps: Deps) -> ReviewService:
    return deps.reviews


# ------------------------------------------------------------------ helpers


class Hunt:
    """One mission with a hypothesis, an intent, and the worker tools of that intent."""

    def __init__(self, deps: Deps, operation: Operation) -> None:
        self.deps, self.operation = deps, operation
        self.ledger_id: str | None = None

    async def start(self, title: str = "m", hyp_techniques: list[str] | None = None) -> Hunt:
        deps = self.deps
        self.mission = await deps.hunt.create_mission(
            self.operation, title=title, input_text="x", actor=ANALYST
        )
        self.hyp_id, _ = await deps.hunt.add_hypothesis(
            self.mission.id,
            statement="s",
            # findings of the hunt may carry T1059 and its sub-techniques (the closed list)
            technique_ids=["T1059"] if hyp_techniques is None else hyp_techniques,
            data_sources=["zeek.connection"],
            traffic=Traffic(direction="north-south"),
            actor=ANALYST,
        )
        self.intent_id = await deps.hunt.add_intent(
            self.mission.id,
            hypothesis_ref=short(self.hyp_id),
            description="d",
            profile="network",
            actor=ANALYST,
        )
        self.ctx = WorkerContext(deps, self.operation, self.mission.id, self.intent_id)
        self.tools: dict[str, Tool] = {t.name: t for t in build_worker_tools(self.ctx, "network")}
        return self

    async def observe(self, text: str, stance: str = "supports") -> str:
        if (
            self.ledger_id is None
        ):  # one query serves every observation (the per-intent budget is 3)
            self.ledger_id = short(
                (await self.ctx.esql("FROM logs-zeek* | STATS n = COUNT(*)")).ledger_id
            )
        result = await self.tools["record_observation"].handler(
            ObservationArgs(text=text, ledger_id=self.ledger_id, stance=stance)  # type: ignore[arg-type]
        )
        return result.rsplit(" ", 1)[1]

    async def finding(
        self,
        title: str,
        entities: list[str],
        *,
        techniques: list[str] | None = None,
        description: str = "d",
    ) -> uuid.UUID:
        obs = await self.observe(f"{title} observed")
        text = await self.tools["record_finding"].handler(
            FindingArgs(
                title=title,
                description=description,
                severity="high",
                technique_ids=techniques or [],
                observation_ids=[obs],
                entities=entities,
            )
        )
        assert text.startswith("finding recorded")
        nodes = (await self.deps.hunt.snapshot(self.mission.id)).of("finding")
        return next(n.id for n in nodes if n.props["title"] == title)

    async def refute_and_close(self) -> None:
        deps = self.deps
        claimed = await deps.hunt.claim_intent(self.mission.id)
        assert claimed is not None
        await deps.hunt.finish_intent(
            self.mission.id, claimed[0], "nothing found", failed=False, actor=ANALYST
        )
        async with deps.sessions() as session, session.begin():  # the probe's view is known
            await store.upsert_node(
                session,
                graph=Graph.ENV,
                scope=str(self.operation.id),
                kind="sensor",
                props=Sensor(name="sonda-dmz", sensor_kind="zeek", direction="north-south"),
                classification="JAWNE",
                actor=ANALYST,
            )
        await deps.hunt.conclude_hypothesis(
            self.mission.id, short(self.hyp_id), "refuted", "no activity", ANALYST
        )
        await deps.hunt.close_mission(self.mission.id, "closed", ANALYST)


async def _hunt(
    deps: Deps, operation: Operation, title: str = "m", hyp_techniques: list[str] | None = None
) -> Hunt:
    return await Hunt(deps, operation).start(title, hyp_techniques)


async def _audit(deps: Deps, prefix: str) -> list[AuditLogRow]:
    async with deps.sessions() as session:
        return [
            r
            for r in (await session.execute(select(AuditLogRow))).scalars()
            if r.action.startswith(prefix)
        ]


# ------------------------------------------------------------------ finding review


async def test_review_is_stored_with_key_audit_and_validated(
    deps: Deps, operation: Operation, rv: ReviewService
) -> None:
    hunt = await _hunt(deps, operation)
    fid = await hunt.finding("Scan from 10.0.0.5", ["10.0.0.5"], techniques=["T1059"])
    node = next(n for n in (await deps.hunt.snapshot(hunt.mission.id)).of("finding"))

    for verdict, reason, who, message in (
        ("maybe", "r", JAN, "unknown verdict"),
        ("benign", "  ", JAN, "reason is required"),
        ("benign", "x" * 501, JAN, "longer than 500"),
        ("benign", "r", BOT, "only a human"),
        ("benign", "r", SYSTEM_ACTOR, "only a human"),
    ):
        with pytest.raises(ReviewError, match=message):
            await rv.review_finding(
                operation, short(fid), verdict=verdict, reason=reason, actor=who
            )
    with pytest.raises(ReviewError, match="no finding"):
        await rv.review_finding(operation, "deadbeef", verdict="benign", reason="r", actor=JAN)
    with pytest.raises(ReviewError, match="too short"):
        await rv.review_finding(operation, "ab", verdict="benign", reason="r", actor=JAN)
    assert await rv.list_reviews(ENV) == []  # every refusal left nothing behind

    result = await rv.review_finding(
        operation, short(fid), verdict="benign", reason="  Nessus   scan  ", actor=JAN
    )
    review = result.review
    assert review.finding_key == finding_match_key(node.props)
    assert review.finding_title == "Scan from 10.0.0.5"
    assert (review.verdict, review.reason, review.reviewer) == (
        "benign",
        "Nessus scan",
        "human:jkowalski",
    )
    assert review.environment == ENV and review.mission_id == str(hunt.mission.id)
    assert review.classification == "JAWNE" and result.proposed_facts == []
    (row,) = await _audit(deps, "finding.review")
    assert (row.actor_type, row.actor_id, row.operation_id) == ("human", "jkowalski", operation.id)
    assert row.detail["verdict"] == "benign" and row.detail["finding_key"] == review.finding_key
    # the full node id works as well as the short one
    again = await rv.review_finding(operation, str(fid), verdict="confirmed", reason="r", actor=JAN)
    assert again.review.finding_key == review.finding_key


async def test_latest_review_wins_and_carries_over_to_later_missions_of_the_environment(
    deps: Deps, operation: Operation, rv: ReviewService
) -> None:
    first = await _hunt(deps, operation, "first")
    f1 = await first.finding("Scan from 10.0.0.5", ["10.0.0.5", "8.8.8.8"], techniques=["T1059"])
    await rv.review_finding(operation, short(f1), verdict="confirmed", reason="real", actor=JAN)
    await rv.review_finding(
        operation, short(f1), verdict="false_positive", reason="scanner", actor=ANNA
    )
    key = finding_match_key(
        next(iter((await deps.hunt.snapshot(first.mission.id)).of("finding"))).props
    )

    # another mission words it differently but has the same techniques and entities
    second = await _hunt(deps, operation, "second")
    await second.finding("Port scanning detected", ["8.8.8.8", "10.0.0.5"], techniques=["T1059"])
    (f2,) = (await deps.hunt.snapshot(second.mission.id)).of("finding")
    assert finding_match_key(f2.props) == key

    latest = await rv.reviews_for(ENV, [key, "content:nothing"])
    assert set(latest) == {key}
    assert (latest[key].verdict, latest[key].reviewer) == ("false_positive", "human:anna")
    assert [r.verdict for r in await rv.list_reviews(ENV)] == ["false_positive", "confirmed"]
    assert await rv.reviews_for("other-env", [key]) == {}  # reviews are per environment


async def test_a_review_never_suppresses_the_finding(
    deps: Deps, operation: Operation, rv: ReviewService
) -> None:
    first = await _hunt(deps, operation, "first")
    f1 = await first.finding("Scan from 10.0.0.5", ["10.0.0.5"], techniques=["T1059"])
    await rv.review_finding(
        operation, short(f1), verdict="false_positive", reason="BORING-REASON", actor=JAN
    )
    # the same finding is created again, in a new mission, and is in the graph and the report
    second = await _hunt(deps, operation, "second")
    await second.finding("Scan from 10.0.0.5 again", ["10.0.0.5"], techniques=["T1059"])
    assert len((await deps.hunt.snapshot(second.mission.id)).of("finding")) == 1
    scripted = ScriptedLLM([LLMResponse(content="summary")] * 2)
    deps.llm = scripted
    report = await build_report(deps, operation, second.mission.id)
    assert "Scan from 10.0.0.5 again" in report
    # and no review text reached any prompt
    assert all("BORING-REASON" not in str(m) for _, msgs, _ in scripted.calls for m in msgs)


async def test_report_shows_the_review_in_both_languages(
    deps: Deps, operation: Operation, rv: ReviewService
) -> None:
    earlier = await _hunt(deps, operation, "earlier")
    f1 = await earlier.finding("Scan from 10.0.0.5", ["10.0.0.5"], techniques=["T1059"])
    plain = await build_report(deps, operation, earlier.mission.id)
    assert "Analyst review" not in plain
    await rv.review_finding(
        operation, short(f1), verdict="benign", reason="Nessus nightly scan", actor=JAN
    )
    later = await _hunt(deps, operation, "later")  # a review made in an EARLIER mission shows here
    await later.finding("Different wording", ["10.0.0.5"], techniques=["T1059"])
    en = await build_report(deps, operation, later.mission.id)
    today = datetime.now(UTC).date().isoformat()
    assert (
        f"Analyst review: **BENIGN (real activity, expected in this environment)** (human:jkowalski, {today}) - Nessus nightly scan"
        in en
    )
    deps.settings.language = "pl"
    pl = await build_report(deps, operation, later.mission.id)
    assert (
        f"Ocena analityka: **OCZEKIWANE (prawdziwe zdarzenie, normalne w tym środowisku)** (human:jkowalski, {today}) - Nessus nightly scan"
        in pl
    )
    # an unrelated finding (other entities) carries no review
    other = await _hunt(deps, operation, "other")
    await other.finding("Something else", ["10.9.9.9"], techniques=["T1059"])
    assert "Ocena analityka" not in await build_report(deps, operation, other.mission.id)


# ------------------------------------------------------------------ diff: known findings


async def test_diff_groups_reviewed_false_positives_apart_from_new_findings(
    deps: Deps, operation: Operation, rv: ReviewService
) -> None:
    old = await _hunt(deps, operation, "old")
    f_old = await old.finding("Scan from 10.0.0.5", ["10.0.0.5"], techniques=["T1059"])
    await rv.review_finding(
        operation, short(f_old), verdict="false_positive", reason="scanner", actor=JAN
    )

    new = await _hunt(deps, operation, "new")
    f_fp = await new.finding("Scan again", ["10.0.0.5"], techniques=["T1059"])  # known, also before
    f_benign = await new.finding("Backup job", ["10.0.0.20"], techniques=["T1059"])  # known, new
    f_conf = await new.finding("Exfil to 203.0.113.9", ["203.0.113.9"], techniques=["T1059"])
    await new.finding("Brand new thing", ["198.51.100.1"], techniques=["T1059"])
    await rv.review_finding(
        operation, short(f_benign), verdict="benign", reason="backup window", actor=ANNA
    )
    await rv.review_finding(
        operation, short(f_conf), verdict="confirmed", reason="real", actor=ANNA
    )

    diff = await recurring.diff_missions(deps, old.mission.id, new.mission.id)
    assert diff.new_findings == [
        "Brand new thing",
        f"Exfil to 203.0.113.9 [confirmed: human:anna, {datetime.now(UTC).date().isoformat()}]",
    ]
    assert diff.still_present == []
    known = {k.title: k for k in diff.known_findings}
    assert set(known) == {"Scan again", "Backup job"}
    assert known["Scan again"].verdict == "false_positive" and not known["Scan again"].is_new
    assert (
        known["Scan again"].reviewer == "human:jkowalski"
        and known["Scan again"].reason == "scanner"
    )
    assert known["Backup job"].verdict == "benign" and known["Backup job"].is_new
    rendered = diff.render()
    assert "KNOWN finding (reviewed): Scan again [false positive: human:jkowalski" in rendered
    assert "KNOWN finding (reviewed): Backup job [expected: human:anna" in rendered
    assert "NEW finding: Brand new thing" in rendered and "NEW finding: Scan again" not in rendered
    assert diff.changed  # the genuinely new finding still counts
    assert f_fp != f_benign

    # a diff in which every new finding is known is not a change, but is not hidden either
    mid = await _hunt(deps, operation, "mid")
    await mid.finding("Scan once more", ["10.0.0.5"], techniques=["T1059"])
    again = await _hunt(deps, operation, "again")
    await again.finding("Scan a third time", ["10.0.0.5"], techniques=["T1059"])
    quiet = await recurring.diff_missions(deps, mid.mission.id, again.mission.id)
    assert not quiet.changed and [k.title for k in quiet.known_findings] == ["Scan a third time"]
    assert "KNOWN finding" in quiet.render()
    # a different environment does not inherit the verdict
    other_env = await recurring.diff_missions(
        deps, old.mission.id, new.mission.id, environment="elsewhere"
    )
    assert other_env.known_findings == [] and "Scan again" in other_env.still_present


async def test_diff_endpoint_and_finding_listings_carry_the_review(
    deps: Deps, operation: Operation, rv: ReviewService, client: httpx.AsyncClient
) -> None:
    old = await _hunt(deps, operation, "old")
    f = await old.finding("Scan from 10.0.0.5", ["10.0.0.5"], techniques=["T1059"])
    new = await _hunt(deps, operation, "new")
    await new.finding("Scan again", ["10.0.0.5"], techniques=["T1059"])
    await rv.review_finding(operation, short(f), verdict="benign", reason="why", actor=JAN)
    diff = (
        await client.get(
            f"/api/missions/{new.mission.id}/diff", params={"against": str(old.mission.id)}
        )
    ).json()
    assert diff["new_findings"] == [] and diff["known_findings"][0]["title"] == "Scan again"
    nodes = (await client.get(f"/api/operations/{operation.id}/hunt-nodes?kind=finding")).json()
    assert {n["props"]["title"]: n["review"]["verdict"] for n in nodes} == {
        "Scan from 10.0.0.5": "benign",
        "Scan again": "benign",
    }
    assert "review" not in nodes[0]["props"]  # added in the API layer, never stored
    obs = (await client.get(f"/api/operations/{operation.id}/hunt-nodes?kind=gap")).json()
    assert all("review" not in n for n in obs)
    state = (await client.get(f"/api/missions/{new.mission.id}")).json()
    (fn,) = [n for n in state["nodes"] if n["kind"] == "finding"]
    assert fn["review"]["reason"] == "why"
    assert all("review" not in n for n in state["nodes"] if n["kind"] != "finding")


# ------------------------------------------------------------------ fact status invariant


async def _proposed(kb: KnowledgeService, subject: str = "10.0.0.5", **over: Any) -> Any:
    args: dict[str, Any] = {
        "subject": subject,
        "role": "vulnerability_scanner",
        "statement": "looks like a scanner",
        "actor": BOT,
        "source_ref": "mission:x",
    }
    return await kb.propose_fact(ENV, **(args | over))


async def test_a_fact_that_is_not_active_is_never_context(
    deps: Deps, operation: Operation, kb: KnowledgeService
) -> None:
    proposed = await _proposed(kb, "10.0.0.5")
    rejected = await _proposed(kb, "10.0.0.6")
    await kb.reject_fact(ENV, rejected.ref, JAN, "not true")
    assert proposed.status == "proposed"
    assert (await kb.get_fact(ENV, rejected.ref)).status == "rejected"

    # matching: by entity and by text
    assert await kb.facts_for(ENV, ["10.0.0.5", "10.0.0.6"]) == []
    assert await kb.facts_in_text(ENV, "traffic from 10.0.0.5 and 10.0.0.6") == []
    # listing: active by default; the status filter finds the others
    assert await kb.list_facts(ENV) == []
    assert [f.ref for f in await kb.list_facts(ENV, status="proposed")] == [proposed.ref]
    assert [f.ref for f in await kb.list_facts(ENV, status="rejected")] == [rejected.ref]
    assert len(await kb.list_facts(ENV, status="all")) == 2
    with pytest.raises(KnowledgeError, match="unknown status"):
        await kb.list_facts(ENV, status="bogus")

    # tool results: no KNOWN ASSETS block; findings: nothing pinned
    hunt = await _hunt(deps, operation)
    out = await hunt.tools["esql_query"].handler(
        EsqlArgs(query="FROM logs-zeek* | KEEP source.ip | LIMIT 3")
    )
    assert "10.0.0.5" in out and "KNOWN ASSETS" not in out
    await hunt.finding("Scan", ["10.0.0.5", "10.0.0.6"], techniques=["T1059"])
    (finding,) = (await deps.hunt.snapshot(hunt.mission.id)).of("finding")
    assert finding.props["context_facts"] == []

    # intake and planner never see them
    seen: list[str] = []

    def script(messages: list[Message], tools: list[dict[str, Any]]) -> LLMResponse:
        seen.append(" ".join(str(m.get("content")) for m in messages))
        return call("done")

    deps.llm = ScriptedLLM(script)
    mission = await deps.hunt.create_mission(
        operation, title="t", input_text="look at 10.0.0.5 and 10.0.0.6", actor=ANALYST
    )
    await roles.run_intake(deps, operation, mission.id)  # we only want to see its prompt
    assert seen and all("KNOWN ASSETS" not in s and "scanner" not in s for s in seen)
    seen.clear()
    await roles.run_planner(deps, operation, hunt.mission.id)
    assert all("KNOWN ASSETS" not in s and "looks like a scanner" not in s for s in seen)

    # after a human accepts it, it is context everywhere
    accepted = await kb.accept_fact(ENV, proposed.ref, JAN)
    assert accepted.status == "active"
    assert [m.fact_id for m in await kb.facts_for(ENV, ["10.0.0.5"])] == [proposed.ref]
    assert "looks like a scanner" in (
        await hunt.tools["esql_query"].handler(
            EsqlArgs(query="FROM logs-zeek* | KEEP source.ip | LIMIT 3")
        )
    )
    assert [f.ref for f in await kb.list_facts(ENV)] == [proposed.ref]


async def test_existing_rows_without_a_status_default_to_active(
    deps: Deps, kb: KnowledgeService
) -> None:
    fact = await kb.add_fact(ENV, subject="10.0.0.5", role="printer", statement="p", actor=JAN)
    assert fact.status == "active" and fact.proposed_by is None and fact.active
    async with deps.sessions() as session, session.begin():
        row = (await session.execute(select(AssetFactRow))).scalars().one()
        assert row.status == "active"
        row.status = "proposed"
    assert await kb.facts_for(ENV, ["10.0.0.5"]) == []


async def test_accept_and_reject_rules_and_audit(deps: Deps, kb: KnowledgeService) -> None:
    proposal = await _proposed(kb, "10.0.0.5")
    assert proposal.proposed_by == "agent:reporter" and proposal.source_ref == "mission:x"
    assert not proposal.active and proposal.decided_by is None

    for bad in (BOT, SYSTEM_ACTOR):  # only a human decides
        with pytest.raises(KnowledgeError, match="only a human"):
            await kb.accept_fact(ENV, proposal.ref, bad)
        with pytest.raises(KnowledgeError, match="only a human"):
            await kb.reject_fact(ENV, proposal.ref, bad, "no")
    assert (await kb.get_fact(ENV, proposal.ref)).status == "proposed"

    with pytest.raises(KnowledgeError, match="already waiting"):
        await _proposed(kb, "10.0.0.5")  # one open proposal per subject
    with pytest.raises(KnowledgeError, match="not active"):
        await kb.revoke_fact(ENV, proposal.ref, JAN)  # a proposal is decided, not revoked

    accepted = await kb.accept_fact(ENV, proposal.ref, JAN)
    assert accepted.status == "active" and accepted.active
    assert accepted.author == "human:jkowalski"  # the accepting human is the author...
    assert accepted.proposed_by == "agent:reporter"  # ...the proposer stays on record
    assert accepted.decided_by == "human:jkowalski" and accepted.decided_at is not None
    assert accepted.source_ref == "mission:x"
    with pytest.raises(KnowledgeError, match="not proposed"):
        await kb.accept_fact(ENV, proposal.ref, JAN)
    with pytest.raises(KnowledgeError, match="not proposed"):
        await kb.reject_fact(ENV, proposal.ref, JAN, "late")

    other = await _proposed(kb, "10.0.0.6")
    with pytest.raises(KnowledgeError, match="reason is required"):
        await kb.reject_fact(ENV, other.ref, JAN, "  ")
    with pytest.raises(KnowledgeError, match="longer than 500"):
        await kb.reject_fact(ENV, other.ref, JAN, "x" * 501)
    rejected = await kb.reject_fact(ENV, other.ref, ANNA, "it is a printer, not a scanner")
    assert rejected.status == "rejected" and not rejected.active
    assert rejected.decided_by == "human:anna" and rejected.decision_reason.startswith("it is")
    assert rejected.author == "agent:reporter"  # nobody vouched for it
    assert (await kb.get_fact(ENV, other.ref)).status == "rejected"  # stays in the database
    # a rejected subject is not proposed again by the mission-close selection
    assert ("ip", "10.0.0.6") in await kb.covered_subjects(ENV)

    actions = [(r.action, r.actor_type, r.actor_id) for r in await _audit(deps, "fact.")]
    assert actions == [
        ("fact.propose", "agent", "reporter"),
        ("fact.accept", "human", "jkowalski"),
        ("fact.propose", "agent", "reporter"),
        ("fact.reject", "human", "anna"),
    ]
    rejected_row = (await _audit(deps, "fact.reject"))[0]
    assert rejected_row.detail["reason"] == "it is a printer, not a scanner"


# ------------------------------------------------------------------ drafts from a finding


def test_drafts_offer_one_per_parseable_entity_with_the_reason_as_statement() -> None:
    props = {
        "entities": [
            "10.0.0.5",
            "10.0.0.5",  # duplicates collapse
            "ws-07",
            "CORP\\Svc-Backup",
            "C:\\IT\\Inventory.PS1",
            "cdn.evil.test",
            "10.1.0.0/24",
            "two words",  # parses as nothing
            "",
        ]
    }
    drafts = draft_fact_from_finding(props, "  Nessus  nightly scan ")
    assert [(d.subject_kind.value, d.subject) for d in drafts] == [
        ("ip", "10.0.0.5"),
        ("host", "ws-07"),
        ("account", "corp\\svc-backup"),
        ("process", "inventory.ps1"),
        ("domain", "cdn.evil.test"),
        ("cidr", "10.1.0.0/24"),
    ]
    assert {d.statement for d in drafts} == {"Nessus nightly scan"}
    assert {d.role for d in drafts} == {Role.OTHER}
    assert draft_fact_from_finding(props, "   ") == []
    assert draft_fact_from_finding({"entities": []}, "r") == []


async def test_review_with_chosen_drafts_proposes_only_those(
    deps: Deps, operation: Operation, rv: ReviewService, kb: KnowledgeService
) -> None:
    hunt = await _hunt(deps, operation)
    fid = await hunt.finding(
        "Inventory script", ["ws-07", "inventory.ps1", "10.0.0.5"], techniques=["T1059"]
    )
    offered = await rv.drafts_for(operation, short(fid), "IT inventory script")
    assert [d.subject for d in offered] == ["ws-07", "inventory.ps1", "10.0.0.5"]
    assert await kb.list_facts(ENV, status="all") == []  # offering creates nothing

    plain = await rv.review_finding(operation, short(fid), verdict="benign", reason="r", actor=JAN)
    assert (
        plain.proposed_facts == [] and await kb.list_facts(ENV, status="all") == []
    )  # nothing implicit

    result = await rv.review_finding(
        operation,
        short(fid),
        verdict="benign",
        reason="IT inventory script",
        actor=JAN,
        propose_facts=[offered[1]],
    )
    (fact,) = result.proposed_facts
    key = result.review.finding_key
    assert (fact.subject_kind, fact.subject, fact.status) == (
        "process",
        "inventory.ps1",
        "proposed",
    )
    assert fact.proposed_by == "human:jkowalski" and fact.source_ref == f"finding:{key}"
    assert fact.statement == "IT inventory script" and fact.role == "other"
    assert await kb.facts_in_text(ENV, "powershell.exe -File inventory.ps1") == []  # inert
    assert [r.action for r in await _audit(deps, "fact.propose")] == ["fact.propose"]
    review_audit = (await _audit(deps, "finding.review"))[-1]
    assert review_audit.detail["proposed_facts"] == [fact.ref]

    # a proposal that cannot be stored rolls the whole review back
    before = len(await rv.list_reviews(ENV))
    with pytest.raises(ReviewError, match="already waiting"):
        await rv.review_finding(
            operation,
            short(fid),
            verdict="benign",
            reason="again",
            actor=JAN,
            propose_facts=[offered[1]],
        )
    assert len(await rv.list_reviews(ENV)) == before
    with pytest.raises(ReviewError, match=r"not a domain|rejected"):
        await rv.review_finding(
            operation,
            short(fid),
            verdict="benign",
            reason="r",
            actor=JAN,
            propose_facts=[
                FactDraft(subject_kind=SubjectKind.DOMAIN, subject="nodots", statement="s")
            ],
        )
    assert len(await rv.list_reviews(ENV)) == before


# ------------------------------------------------------------------ proposals at mission close


def _proposer_llm(answers: dict[str, Any], seen: list[str]) -> ScriptedLLM:
    """Answers the fact-proposal prompt per entity: a dict of entity -> tool arguments or None."""

    def script(messages: list[Message], tools: list[dict[str, Any]]) -> LLMResponse:
        system, user = messages[0]["content"], messages[1]["content"]
        if not system.startswith("You help an analyst record"):
            return LLMResponse(content="Summary.")
        seen.append(user)
        entity = re.search(r"ENTITY \(\w+\): (\S+)", user)
        assert entity and {t["function"]["name"] for t in tools} == {"propose_fact", "skip"}
        answer = answers.get(entity.group(1))
        return call("propose_fact", **answer) if answer else call("skip")

    return ScriptedLLM(script)


async def _refuted_mission(deps: Deps, operation: Operation) -> Hunt:
    hunt = await _hunt(deps, operation, "refuted")
    await hunt.observe("10.0.0.5 ran nightly scans, 10.0.0.9 answered", stance="refutes")
    await hunt.observe("10.0.0.5 scanned subnet again", stance="refutes")
    await hunt.observe("10.0.0.7 connected to the share, 10.0.0.9 too", stance="refutes")
    await hunt.observe("10.0.0.8 logged in", stance="refutes")
    await hunt.refute_and_close()
    return hunt


async def test_candidates_are_chosen_by_code(
    deps: Deps, operation: Operation, kb: KnowledgeService
) -> None:
    hunt = await _refuted_mission(deps, operation)
    snapshot = await deps.hunt.snapshot(hunt.mission.id)
    pick = lambda **kw: select_candidates(  # noqa: E731
        snapshot, covered=kw.get("covered", set()), known_hosts=set(), known_accounts=set()
    )
    found = pick()
    # most frequent first (10.0.0.5 and 10.0.0.9 are in two observations), ties by name
    assert [c.subject for c in found] == ["10.0.0.5", "10.0.0.9", "10.0.0.7", "10.0.0.8"]
    assert [len(c.observation_ids) for c in found] == [2, 2, 1, 1]
    assert all(c.kind is SubjectKind.IP for c in found)
    assert "10.0.0.5 ran nightly scans" in found[0].texts[0]
    # a fact (any status) or a finding of the mission takes the entity out
    assert "10.0.0.5" not in [c.subject for c in pick(covered={("ip", "10.0.0.5")})]
    # a finding in the same mission excludes its entities
    hunt2 = await _hunt(deps, operation, "mixed")
    await hunt2.observe("10.0.0.5 is noisy", stance="refutes")
    await hunt2.finding("Real thing", ["10.0.0.5"], techniques=["T1059"])
    snap2 = await deps.hunt.snapshot(hunt2.mission.id)
    assert select_candidates(snap2, covered=set(), known_hosts=set(), known_accounts=set()) == []
    # only observations of REFUTED hypotheses count
    hunt3 = await _hunt(deps, operation, "open")
    await hunt3.observe("10.0.0.5 is noisy", stance="refutes")
    snap3 = await deps.hunt.snapshot(hunt3.mission.id)
    assert select_candidates(snap3, covered=set(), known_hosts=set(), known_accounts=set()) == []
    # at most five
    big = await _hunt(deps, operation, "big")
    await big.observe(" ".join(f"10.2.0.{i} seen" for i in range(1, 9)), stance="refutes")
    await big.refute_and_close()
    snap_big = await deps.hunt.snapshot(big.mission.id)
    assert (
        len(select_candidates(snap_big, covered=set(), known_hosts=set(), known_accounts=set()))
        == MAX_PROPOSALS
    )


async def test_agent_proposals_at_mission_close_are_stored_as_proposed(
    deps: Deps, operation: Operation, kb: KnowledgeService
) -> None:
    hunt = await _refuted_mission(deps, operation)
    await kb.add_fact(ENV, subject="10.0.0.8", role="printer", statement="p", actor=JAN)  # covered
    seen: list[str] = []
    deps.llm = _proposer_llm(
        {
            "10.0.0.5": {
                "role": "vulnerability_scanner",
                "statement": "Runs nightly scans of the subnet.",
                "expected_behaviour": "scans nightly",
            },
            "10.0.0.9": None,  # skip
        },
        seen,
    )
    created = await propose_facts_for_mission(deps, operation, hunt.mission.id)
    assert [(f.subject, f.status) for f in created] == [("10.0.0.5", "proposed")]
    fact = created[0]
    assert fact.proposed_by == "agent:reporter" and fact.source_ref == f"mission:{hunt.mission.id}"
    assert fact.author == "agent:reporter" and fact.role == "vulnerability_scanner"
    assert fact.expected_behaviour == "scans nightly"
    # one call per candidate (10.0.0.5, 10.0.0.9, 10.0.0.7), none for the covered 10.0.0.8
    assert len(seen) == 3 and not any("ENTITY (ip): 10.0.0.8" in s for s in seen)
    first = seen[0]
    assert "10.0.0.5 ran nightly scans" in first and "10.0.0.5 scanned subnet again" in first
    assert "10.0.0.7" not in first and "logged in" not in first  # only what mentions the entity
    # inert until accepted: not context, not in KNOWN ASSETS
    assert await kb.facts_in_text(ENV, "10.0.0.5") == []
    # a second run proposes nothing new for it (a proposal is waiting)
    seen.clear()
    again = await propose_facts_for_mission(deps, operation, hunt.mission.id)
    assert [f.subject for f in again] == [] and all("ENTITY (ip): 10.0.0.5" not in s for s in seen)

    # the report lists what waits for a decision, in the report language
    deps.llm = ScriptedLLM([LLMResponse(content="summary")] * 2)
    en = await build_report(deps, operation, hunt.mission.id)
    assert "### Proposed facts awaiting a decision" in en
    assert (
        f"`{fact.ref}` ip `10.0.0.5` = vulnerability_scanner" in en
        and "proposed by agent:reporter" in en
    )
    deps.settings.language = "pl"
    assert "### Propozycje faktów oczekujące na decyzję" in await build_report(
        deps, operation, hunt.mission.id
    )
    await kb.accept_fact(ENV, fact.ref, JAN)
    deps.settings.language = "en"
    assert "### Proposed facts awaiting a decision" not in await build_report(
        deps, operation, hunt.mission.id
    )


async def test_proposals_can_be_switched_off_and_never_fail_the_mission(
    deps: Deps, operation: Operation, kb: KnowledgeService
) -> None:
    hunt = await _refuted_mission(deps, operation)
    seen: list[str] = []
    deps.llm = _proposer_llm({"10.0.0.5": {"role": "other", "statement": "s"}}, seen)
    deps.settings.knowledge.propose_facts = False
    assert await propose_facts_for_mission(deps, operation, hunt.mission.id) == [] and not seen
    deps.settings.knowledge.propose_facts = True

    def boom(messages: list[Message], tools: list[dict[str, Any]]) -> LLMResponse:
        raise LLMError("model down")

    deps.llm = ScriptedLLM(boom)
    assert await propose_facts_for_mission(deps, operation, hunt.mission.id) == []  # no exception
    errors = [r for r in await _audit(deps, "fact.propose") if r.outcome == "error"]
    assert len(errors) == 4 and "model down" in errors[0].detail["error"]
    assert errors[0].actor_id == "reporter" and errors[0].operation_id == operation.id
    assert await kb.list_facts(ENV, status="all") == []
    # a bad answer (role not in the vocabulary) is retried by the loop, then dropped
    deps.llm = ScriptedLLM(lambda m, t: call("propose_fact", role="wizard", statement="s"))
    assert await propose_facts_for_mission(deps, operation, hunt.mission.id) == []
    # an open mission gets nothing
    open_hunt = await _hunt(deps, operation, "open")
    deps.llm = _proposer_llm({}, seen)
    assert await propose_facts_for_mission(deps, operation, open_hunt.mission.id) == []


async def test_run_mission_closes_normally_when_proposals_fail_and_asks_nothing_otherwise(
    deps: Deps, operation: Operation
) -> None:
    team = scripted_team()
    deps.llm = team
    deps.settings.engine.planner_debounce_s = 0.0
    mission = await deps.hunt.create_mission(
        operation, title="t", input_text="Look for C2 beaconing", actor=ANALYST
    )
    await roles.run_intake(deps, operation, mission.id)
    await run_mission(deps, operation, mission.id)
    assert (await deps.hunt.get_mission(mission.id)).status == "closed"
    # nothing was refuted, so no proposal call was made
    assert all(
        not messages[0]["content"].startswith("You help an analyst record")
        for _, messages, _ in team.calls
    )


# ------------------------------------------------------------------ API


@pytest.fixture
async def client(deps: Deps) -> Any:
    app.state.deps = deps
    app.state.tasks = set()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        yield http


async def test_api_review_drafts_and_fact_decisions_with_rbac(
    deps: Deps, operation: Operation, kb: KnowledgeService, client: httpx.AsyncClient
) -> None:
    hunt = await _hunt(deps, operation)
    fid = await hunt.finding("Inventory script", ["ws-07", "inventory.ps1"], techniques=["T1059"])
    deps.settings.api.auth = "token"
    async with deps.sessions() as session, session.begin():
        tokens = {
            role: await auth.create_token(session, name=f"u-{role}", role=role, actor=ANALYST)
            for role in ("viewer", "analyst")
        }

    def hdr(role: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {tokens[role]}"}

    base = f"/api/operations/{operation.id}/findings/{short(fid)}"
    body = {"verdict": "benign", "reason": "IT inventory script", "facts": [1]}
    assert (await client.post(f"{base}/review", json=body)).status_code == 401
    assert (
        await client.post(f"{base}/review", json=body, headers=hdr("viewer"))
    ).status_code == 403
    assert (await client.get(f"{base}/fact-drafts?reason=r")).status_code == 401
    drafts = await client.get(f"{base}/fact-drafts?reason=IT%20inventory", headers=hdr("viewer"))
    assert [d["subject"] for d in drafts.json()] == ["ws-07", "inventory.ps1"]
    assert (
        drafts.json()[1]["statement"] == "IT inventory"
        and drafts.json()[1]["subject_kind"] == "process"
    )
    assert await kb.list_facts(ENV, status="all") == []

    bad = await client.post(f"{base}/review", json=body | {"facts": [7]}, headers=hdr("analyst"))
    assert bad.status_code == 422 and "no fact draft 7" in bad.json()["detail"]
    assert (
        await client.post(f"{base}/review", json=body | {"verdict": "x"}, headers=hdr("analyst"))
    ).status_code == 422
    missing = f"/api/operations/{operation.id}/findings/deadbeef/review"
    assert (await client.post(missing, json=body, headers=hdr("analyst"))).status_code == 404
    done = await client.post(f"{base}/review", json=body, headers=hdr("analyst"))
    assert done.status_code == 201
    out = done.json()
    assert out["review"]["reviewer"] == "human:u-analyst" and out["review"]["verdict"] == "benign"
    (proposed,) = out["proposed_facts"]
    assert proposed["status"] == "proposed" and proposed["proposed_by"] == "human:u-analyst"
    explicit = {"subject_kind": "domain", "subject": "cdn.example.test", "statement": "cdn"}
    ok = await client.post(
        f"{base}/review", json=body | {"facts": [explicit]}, headers=hdr("analyst")
    )
    assert ok.status_code == 201 and ok.json()["proposed_facts"][0]["subject_kind"] == "domain"

    reviews = (await client.get(f"/api/environments/{ENV}/reviews", headers=hdr("viewer"))).json()
    assert len(reviews) == 2 and reviews[0]["finding_title"] == "Inventory script"

    facts = f"/api/environments/{ENV}/facts"
    assert (await client.get(facts, headers=hdr("viewer"))).json() == []  # proposals are not active
    listed = (await client.get(facts + "?status=proposed", headers=hdr("viewer"))).json()
    assert {f["subject"] for f in listed} == {"inventory.ps1", "cdn.example.test"}
    assert (await client.get(facts + "?status=bogus", headers=hdr("viewer"))).status_code == 422
    assert len((await client.get(facts + "?status=all", headers=hdr("viewer"))).json()) == 2

    accept = f"{facts}/{proposed['ref']}/accept"
    assert (await client.post(accept, headers=hdr("viewer"))).status_code == 403
    accepted = await client.post(accept, headers=hdr("analyst"))
    assert accepted.status_code == 200 and accepted.json()["status"] == "active"
    assert accepted.json()["author"] == "human:u-analyst"
    assert (await client.post(accept, headers=hdr("analyst"))).status_code == 409
    other = next(f for f in listed if f["subject"] == "cdn.example.test")
    reject = f"{facts}/{other['ref']}/reject"
    assert (
        await client.post(reject, json={"reason": "no"}, headers=hdr("viewer"))
    ).status_code == 403
    assert (await client.post(reject, json={}, headers=hdr("analyst"))).status_code == 422
    rej = await client.post(reject, json={"reason": "not ours"}, headers=hdr("analyst"))
    assert rej.status_code == 200 and rej.json()["status"] == "rejected"
    assert rej.json()["decision_reason"] == "not ours"
    assert (
        await client.post(f"{facts}/00000000/accept", headers=hdr("analyst"))
    ).status_code == 404
    assert [f["subject"] for f in (await client.get(facts, headers=hdr("viewer"))).json()] == [
        "inventory.ps1"
    ]

    # process and domain facts can be created directly, with an explicit kind
    created = await client.post(
        facts,
        json={
            "subject": "Backup.EXE",
            "kind": "process",
            "role": "backup_server",
            "statement": "b",
        },
        headers=hdr("analyst"),
    )
    assert created.status_code == 201 and created.json()["subject"] == "backup.exe"
    nasty = await client.post(
        facts,
        json={"subject": "nodots", "kind": "domain", "role": "other", "statement": "b"},
        headers=hdr("analyst"),
    )
    assert nasty.status_code == 422


async def test_models_reject_bad_fact_drafts() -> None:
    with pytest.raises(ValidationError):
        FactDraft(subject_kind=SubjectKind.HOST, subject="", statement="s")
    with pytest.raises(ValidationError):
        FactDraft(subject_kind=SubjectKind.HOST, subject="h", statement="s" * 501)
    assert FactStatus.ACTIVE.value == "active"


# ------------------------------------------------------------------ eval runner isolation


async def test_golden_case_facts_are_active_during_the_case_and_revoked_after(
    deps: Deps, operation: Operation, kb: KnowledgeService
) -> None:
    from ogar.evals import golden

    hunt = golden.GoldenHunt(
        id="x",
        title="t",
        input="i",
        expect_verdict="supported",
        facts=[
            golden.GoldenFact(
                subject_kind=SubjectKind.PROCESS,
                subject="inventory.ps1",
                role=Role.OTHER,
                statement="IT inventory script",
                expected_behaviour="periodic",
            )
        ],
    )
    during: list[list[str]] = []

    async def fake_case(d: Deps, op: Operation, h: golden.GoldenHunt) -> Any:
        during.append(
            [
                m.subject
                for m in await d.knowledge.facts_in_text(op.environment, "run inventory.ps1")
            ]
        )
        raise RuntimeError("the case blew up")

    async def plain_case(d: Deps, op: Operation, h: golden.GoldenHunt) -> Any:
        during.append(
            [
                m.subject
                for m in await d.knowledge.facts_in_text(op.environment, "run inventory.ps1")
            ]
        )
        return "score"

    real = golden._run_case
    try:
        golden._run_case = plain_case  # type: ignore[assignment]
        assert await golden.run_golden(deps, operation, hunt) == "score"
        golden._run_case = fake_case  # type: ignore[assignment]
        with pytest.raises(RuntimeError):
            await golden.run_golden(deps, operation, hunt)  # revoked even when the case fails
        # a case without facts sees none, whatever an earlier run left behind
        leftover = await kb.add_fact(
            ENV,
            subject="stale.exe",
            kind="process",
            role="other",
            statement="s",
            actor=golden.EVAL_ACTOR,
        )
        human = await kb.add_fact(
            ENV, subject="keep.exe", kind="process", role="other", statement="s", actor=JAN
        )
        golden._run_case = plain_case  # type: ignore[assignment]
        await golden.run_golden(
            deps,
            operation,
            golden.GoldenHunt(id="y", title="t", input="i", expect_verdict="refuted"),
        )
    finally:
        golden._run_case = real  # type: ignore[assignment]
    assert during == [["inventory.ps1"], ["inventory.ps1"], []]
    assert await kb.facts_in_text(ENV, "run inventory.ps1 stale.exe") == []
    assert [f.ref for f in await kb.list_facts(ENV)] == [human.ref]  # the human's fact is untouched
    assert (await kb.get_fact(ENV, leftover.ref)).revoked_at is not None
    with pytest.raises(ValidationError, match="not an IP"):
        golden.GoldenFact(subject_kind=SubjectKind.IP, subject="nope", statement="s")


# ------------------------------------------------------------------ CLI


def test_cli_finding_review_and_fact_decisions(tmp_path: Any) -> None:
    import asyncio

    from sqlalchemy.ext.asyncio import create_async_engine
    from typer.testing import CliRunner

    from ogar.cli.main import app as cli
    from ogar.db.models import Base
    from ogar.db.session import make_session_factory
    from ogar.graphs.kinds import Finding
    from ogar.hunt.service import HuntService
    from tests.conftest import add_operation

    db = tmp_path / "ogar.db"
    url = f"sqlite+aiosqlite:///{db}"
    config = tmp_path / "config.yaml"
    config.write_text(f"environment: prod\ndatabase: {{url: '{url}'}}\n", encoding="utf-8")

    async def seed() -> tuple[str, str]:
        engine = create_async_engine(url)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        sessions = make_session_factory(engine)
        op = await add_operation(sessions, "op-cli")
        mission = await HuntService(sessions).create_mission(
            op, title="m", input_text="x", actor=ANALYST
        )
        async with sessions() as session, session.begin():
            node = await store.upsert_node(
                session,
                graph=Graph.HUNT,
                scope=str(mission.id),
                kind="finding",
                props=Finding(
                    title="Inventory script",
                    description="d",
                    technique_ids=["T1053.005"],
                    observation_ids=["x"],
                    entities=["ws-07", "inventory.ps1"],
                ),
                classification="JAWNE",
                actor=ANALYST,
                mission_id=mission.id,
            )
        await engine.dispose()
        return short(node), op.name

    finding, op_name = asyncio.run(seed())
    run = CliRunner().invoke
    cfg = ["--config", str(config)]

    listed = run(cli, ["finding", "list", "-o", op_name, *cfg])
    assert listed.exit_code == 0, listed.output
    assert "Inventory script" in listed.output and "review: -" in listed.output

    drafts = run(cli, ["finding", "drafts", finding, "-o", op_name, "--reason", "IT script", *cfg])
    assert drafts.exit_code == 0, drafts.output
    assert "[0] host    ws-07" in drafts.output and "[1] process inventory.ps1" in drafts.output

    bad = run(
        cli, ["finding", "review", finding, "-o", op_name, "--verdict", "x", "--reason", "r", *cfg]
    )
    assert bad.exit_code == 1 and "unknown verdict" in bad.output
    bad_fact = run(
        cli,
        ["finding", "review", finding, "-o", op_name, "--verdict", "benign", "--reason", "r",
         "--fact", "9", *cfg],
    )  # fmt: skip
    assert bad_fact.exit_code == 1 and "no fact draft 9" in bad_fact.output

    done = run(
        cli,
        ["finding", "review", finding, "-o", op_name, "--verdict", "benign",
         "--reason", "IT inventory script", "--fact", "1", *cfg],
    )  # fmt: skip
    assert done.exit_code == 0, done.output
    assert "benign: Inventory script" in done.output and "proposed fact" in done.output
    assert "fact drafts offered" not in done.output  # a draft was chosen, nothing else offered
    listed = run(cli, ["finding", "list", "-o", op_name, *cfg])
    assert "review: benign (human:" in listed.output and "IT inventory script" in listed.output

    proposed = run(cli, ["asset", "fact", "list", "--status", "proposed", *cfg])
    assert "proposed" in proposed.output and "inventory.ps1" in proposed.output
    assert "no facts" in run(cli, ["asset", "fact", "list", *cfg]).output  # not active yet
    ref = proposed.output.split()[0]
    assert run(cli, ["asset", "fact", "reject", ref, "--reason", "", *cfg]).exit_code == 1
    accepted = run(cli, ["asset", "fact", "accept", ref, *cfg])
    assert accepted.exit_code == 0 and f"fact {ref} accepted" in accepted.output
    assert run(cli, ["asset", "fact", "accept", ref, *cfg]).exit_code == 1  # no longer proposed
    active = run(cli, ["asset", "fact", "list", *cfg])
    assert "inventory.ps1" in active.output and "proposed by human:" in active.output
    added = run(
        cli,
        ["asset", "fact", "add", "--subject", "Example.test", "--kind", "domain", "--role", "other",
         "--note", "ours", *cfg],
    )  # fmt: skip
    assert added.exit_code == 0, added.output
    # unreviewed offer: a false positive without --fact lists the drafts but creates nothing
    offered = run(
        cli,
        ["finding", "review", finding, "-o", op_name, "--verdict", "false_positive",
         "--reason", "noise", *cfg],
    )  # fmt: skip
    assert "fact drafts offered (none created" in offered.output
    assert "no facts" in run(cli, ["asset", "fact", "list", "--status", "rejected", *cfg]).output


def test_hypothesis_fact_context_is_a_label_computed_from_pinned_facts() -> None:
    from ogar.graphs.kinds import hypothesis_fact_context

    findings = [
        {"hypothesis_id": "h1", "context_facts": ["bbbb", "aaaa"]},
        {"hypothesis_id": "h1", "context_facts": ["aaaa"]},
        {"hypothesis_id": "h2", "context_facts": []},
        {"hypothesis_id": "h3", "context_facts": ["cccc"]},
        {"hypothesis_id": "h3"},
    ]
    assert hypothesis_fact_context("h1", findings) == (["aaaa", "bbbb"], True)
    assert hypothesis_fact_context("h2", findings) == ([], False)
    assert hypothesis_fact_context("h3", findings) == (["cccc"], False)  # only some findings
    assert hypothesis_fact_context("h4", findings) == ([], False)  # no findings at all
