"""ADR-023: the second axis of a verdict (assessment), facts that explain, the ``explained`` alert
verdict and recurrence proposals. The model never decides any of it; these tests drive the code
paths with in-memory fixtures only."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update

from ogar.agents.deps import Deps
from ogar.agents.reporter import build_report
from ogar.api.app import app
from ogar.db.models import AuditLogRow, GraphNodeRow
from ogar.domain.models import Actor, Operation
from ogar.graphs.kinds import (
    Finding,
    covers_all,
    explaining_facts,
    finding_match_key,
    hypothesis_assessment,
    technique_covered,
)
from ogar.hunt import alert_queue
from ogar.hunt.service import short
from ogar.knowledge.assessment import assess
from ogar.knowledge.models import AssetInput, AssetKind, MatchedFact
from ogar.knowledge.recurrence import PROPOSER, admin_like, propose_recurring
from ogar.knowledge.service import KnowledgeError
from tests.conftest import ANALYST
from tests.unit.test_reviews_and_proposals import Hunt, _hunt

ENV = "default"
JAN = Actor(type="human", id="jkowalski")
HOST = "castelblack"


# ------------------------------------------------------------------ pure rules


def _fact(ref: str, explains: list[str]) -> MatchedFact:
    return MatchedFact(
        entity=HOST,
        fact_id=ref,
        role="other",
        statement="s",
        author="human:jan",
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        subject=HOST,
        subject_kind="host",
        explains_techniques=explains,
    )


def test_a_technique_is_covered_when_equal_or_a_subtechnique_never_the_reverse() -> None:
    assert technique_covered("T1021.006", ["T1021.006"])
    assert technique_covered("T1021.006", ["T1021"])  # parent covers its sub-technique
    assert not technique_covered("T1021", ["T1021.006"])  # never the reverse
    assert not technique_covered("T1021.002", ["T1021.006"])
    assert not technique_covered("T1210", ["T1021"])
    assert not technique_covered("T1021.006", [])
    assert technique_covered(" t1021.006 ", ["t1021"])  # case and spaces do not matter
    assert not covers_all([], ["T1021"])  # nothing to cover is not "covered"


def test_a_fact_explains_a_finding_only_if_it_covers_every_technique() -> None:
    facts = [_fact("aaaaaaaa", ["T1021"]), _fact("bbbbbbbb", ["T1021.006", "T1059"])]
    assert explaining_facts(["T1021.006"], facts) == ["aaaaaaaa", "bbbbbbbb"]
    assert explaining_facts(["T1021.006", "T1059.001"], facts) == ["bbbbbbbb"]
    assert explaining_facts(["T1021.006", "T1003.001"], facts) == []  # one outside the list
    assert explaining_facts([], facts) == []  # a finding without techniques is never explained
    assert explaining_facts(["T1021.006"], [_fact("cccccccc", [])]) == []  # context only


def _finding(
    title: str, techniques: list[str], explained_by: list[str], hyp: str = "h1"
) -> dict[str, Any]:
    return {
        "title": title,
        "technique_ids": techniques,
        "entities": [HOST],
        "hypothesis_id": hyp,
        "explained_by": explained_by,
    }


def test_assessment_follows_the_adr_table() -> None:
    f1 = _finding("one", ["T1021.006"], ["aaaaaaaa"])
    f2 = _finding("two", ["T1021.006", "T1059"], ["aaaaaaaa"])  # the fact does not cover T1059
    active = {"aaaaaaaa": ["T1021.006"]}

    def go(status: str, findings: list[dict[str, Any]], **kw: Any) -> str | None:
        return hypothesis_assessment(
            status, findings, active_facts=kw.get("active", active), reviews=kw.get("reviews", {})
        )

    assert go("refuted", [f1]) is None and go("inconclusive", [f1]) is None
    assert go("supported", []) == "unassessed"  # supported without findings
    assert go("supported", [f1]) == "explained"
    assert go("supported", [f1, f2]) == "unassessed"  # partial explanation
    # a benign / false-positive review explains the finding the fact does not
    f2_key = finding_match_key(f2)
    assert go("supported", [f1, f2], reviews={f2_key: "benign"}) == "explained"
    assert go("supported", [f1, f2], reviews={f2_key: "false_positive"}) == "explained"
    # confirmed beats everything, including a fact that explains it
    assert go("supported", [f1], reviews={finding_match_key(f1): "confirmed"}) == "malicious"
    assert go("supported", [f1, f2], reviews={f2_key: "confirmed"}) == "malicious"
    # a revoked / expired / unaccepted fact is not in ``active``: it explains nothing
    assert go("supported", [f1], active={}) == "unassessed"
    # techniques grew after the fact was pinned (merged finding): no longer covered
    grown = _finding("one", ["T1021.006", "T1003.001"], ["aaaaaaaa"])
    assert go("supported", [grown]) == "unassessed"
    # a finding without techniques cannot be explained by a fact
    assert go("supported", [_finding("none", [], ["aaaaaaaa"])]) == "unassessed"


def _h(status: str, assessment: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"status": status, "conclusion_reason": f"why {status}"}
    if assessment is not None:
        out["assessment"] = assessment
    return out


def test_decide_has_four_outcomes() -> None:
    assert alert_queue.decide([_h("supported", "explained")]) == ("explained", "why supported")
    assert alert_queue.decide([_h("refuted"), _h("supported", "explained")])[0] == "explained"
    # one supported hypothesis that is not explained keeps it a true positive
    assert alert_queue.decide([_h("supported", "explained"), _h("supported", "unassessed")])[0] == (
        "true_positive"
    )
    assert alert_queue.decide([_h("supported", "malicious")])[0] == "true_positive"
    assert alert_queue.decide([_h("supported")])[0] == "true_positive"  # no assessment key
    assert alert_queue.decide([_h("refuted")])[0] == "false_positive"
    assert alert_queue.decide([_h("inconclusive")])[0] == "needs_review"
    # a refuted-only mission is never "explained", whatever the assessment key says
    assert alert_queue.decide([_h("refuted", "explained")])[0] == "false_positive"


# ------------------------------------------------------------------ the facts themselves


async def test_explains_techniques_are_validated_normalised_and_capped(deps: Deps) -> None:
    kb = deps.knowledge
    fact = await kb.add_fact(
        ENV,
        subject=HOST,
        role="admin_workstation",
        statement="admin box",
        actor=JAN,
        explains_techniques=["t1059.001", "T1059", "T1059.001", " T1059 "],
    )
    assert fact.explains_techniques == ["T1059", "T1059.001"]
    assert (await kb.get_fact(ENV, fact.ref)).explains_techniques == ["T1059", "T1059.001"]
    plain = await kb.add_fact(ENV, subject="other-host", role="other", statement="plain", actor=JAN)
    assert plain.explains_techniques == []
    for bad in (["T9999"], ["not-an-id"], ["T1064"]):  # unknown, malformed, deprecated
        with pytest.raises(KnowledgeError, match="technique id"):
            await kb.add_fact(
                ENV, subject="x", role="other", statement="s", actor=JAN, explains_techniques=bad
            )
    with pytest.raises(KnowledgeError, match="at most 20"):
        await kb.add_fact(
            ENV,
            subject="x",
            role="other",
            statement="s",
            actor=JAN,
            explains_techniques=[f"T{1000 + i}" for i in range(21)],
        )
    matched = await kb.facts_for(ENV, [HOST])
    assert matched[0].explains_techniques == ["T1059", "T1059.001"]


async def test_facts_api_takes_and_returns_explains_techniques(
    deps: Deps, operation: Operation
) -> None:
    app.state.deps = deps
    app.state.tasks = set()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        body = {
            "subject": HOST,
            "role": "admin_workstation",
            "statement": "admin box",
            "explains_techniques": ["t1059.001"],
        }
        made = await http.post(f"/api/environments/{ENV}/facts", json=body)
        assert made.status_code == 201 and made.json()["explains_techniques"] == ["T1059.001"]
        listed = (await http.get(f"/api/environments/{ENV}/facts")).json()
        assert listed[0]["explains_techniques"] == ["T1059.001"]
        bad = await http.post(
            f"/api/environments/{ENV}/facts", json=body | {"explains_techniques": ["T9999"]}
        )
        assert bad.status_code == 422


# ------------------------------------------------------------------ findings and assessments


async def _supported_hunt(
    deps: Deps,
    operation: Operation,
    title: str,
    *,
    entities: list[str] | None = None,
    techniques: list[str] | None = None,
    conclude: str = "supported",
) -> tuple[Hunt, uuid.UUID]:
    # a technique-less finding needs a technique-less hypothesis (else code assigns its own)
    hunt = await _hunt(deps, operation, title, [] if techniques == [] else None)
    fid = await hunt.finding(
        f"finding {title}",
        entities or [HOST],
        techniques=["T1059.001"] if techniques is None else techniques,
    )
    claimed = await deps.hunt.claim_intent(hunt.mission.id)
    assert claimed is not None
    await deps.hunt.finish_intent(
        hunt.mission.id, claimed[0], "found it", failed=False, actor=ANALYST
    )
    await deps.hunt.conclude_hypothesis(
        hunt.mission.id, short(hunt.hyp_id), conclude, "the activity occurred", ANALYST
    )
    return hunt, fid


async def _assessment(deps: Deps, hunt: Hunt) -> Any:
    snap = await deps.hunt.snapshot(hunt.mission.id)
    result = await assess(
        deps.knowledge,
        deps.reviews,
        ENV,
        hypotheses=[(str(h.id), h.props) for h in snap.of("hypothesis")],
        findings=[(str(f.id), f.props) for f in snap.of("finding")],
    )
    return result.hypotheses[str(hunt.hyp_id)]


async def test_an_active_explaining_fact_explains_and_revoking_it_undoes_that(
    deps: Deps, operation: Operation
) -> None:
    fact = await deps.knowledge.add_fact(
        ENV,
        subject=HOST,
        role="admin_workstation",
        statement="admin runs scripts here",
        actor=JAN,
        explains_techniques=["T1059"],  # the parent covers the finding's T1059.001
    )
    hunt, fid = await _supported_hunt(deps, operation, "scripts")
    node = next(n for n in (await deps.hunt.snapshot(hunt.mission.id)).of("finding"))
    assert Finding.model_validate(node.props).explained_by == [fact.ref]  # pinned by code
    got = await _assessment(deps, hunt)
    assert got.assessment == "explained" and got.explained_by == [fact.ref]

    await deps.knowledge.revoke_fact(ENV, fact.ref, JAN)
    got = await _assessment(deps, hunt)  # nothing stored on the hypothesis: it changes at once
    assert got.assessment == "unassessed" and got.explained_by == []

    # an analyst's review of the same finding identity takes over from a fact
    await deps.reviews.review_finding(
        operation, short(fid), verdict="benign", reason="expected admin work", actor=JAN
    )
    assert (await _assessment(deps, hunt)).assessment == "explained"
    await deps.reviews.review_finding(
        operation, short(fid), verdict="confirmed", reason="actually an intruder", actor=JAN
    )
    assert (await _assessment(deps, hunt)).assessment == "malicious"


async def test_a_confirmed_review_beats_an_explaining_fact(
    deps: Deps, operation: Operation
) -> None:
    await deps.knowledge.add_fact(
        ENV,
        subject=HOST,
        role="admin_workstation",
        statement="admin box",
        actor=JAN,
        explains_techniques=["T1059.001"],
    )
    hunt, fid = await _supported_hunt(deps, operation, "scripts")
    assert (await _assessment(deps, hunt)).assessment == "explained"
    await deps.reviews.review_finding(
        operation, short(fid), verdict="confirmed", reason="not ours", actor=JAN
    )
    assert (await _assessment(deps, hunt)).assessment == "malicious"


async def test_partial_explanation_is_unassessed_and_a_context_fact_explains_nothing(
    deps: Deps, operation: Operation
) -> None:
    # a fact that lists only the sub-technique does not explain the parent technique
    await deps.knowledge.add_fact(
        ENV,
        subject=HOST,
        role="admin_workstation",
        statement="admin box",
        actor=JAN,
        explains_techniques=["T1059.001"],
    )
    hunt, _ = await _supported_hunt(deps, operation, "parent", techniques=["T1059"])
    assert (await _assessment(deps, hunt)).assessment == "unassessed"
    # a fact without a technique list is context only
    await deps.knowledge.add_fact(
        ENV, subject="winterfell", role="other", statement="just known", actor=JAN
    )
    other, _ = await _supported_hunt(deps, operation, "ctx", entities=["winterfell"])
    got = await _assessment(deps, other)
    assert got.assessment == "unassessed" and got.explained_by == []
    # a finding without techniques is never explained, whatever fact matches its entity
    bare, _ = await _supported_hunt(deps, operation, "bare", techniques=[])
    node = next(n for n in (await deps.hunt.snapshot(bare.mission.id)).of("finding"))
    assert node.props["explained_by"] == []
    assert (await _assessment(deps, bare)).assessment == "unassessed"


async def test_a_proposed_fact_explains_nothing_until_a_human_accepts_it(
    deps: Deps, operation: Operation
) -> None:
    proposed = await deps.knowledge.propose_fact(
        ENV,
        subject=HOST,
        role="other",
        statement="looks routine",
        actor=Actor(type="agent", id="reporter"),
        explains_techniques=["T1059.001"],
    )
    assert proposed.explains_techniques == ["T1059.001"] and proposed.status == "proposed"
    hunt, _ = await _supported_hunt(deps, operation, "proposed")
    node = next(n for n in (await deps.hunt.snapshot(hunt.mission.id)).of("finding"))
    assert node.props["explained_by"] == []
    assert (await _assessment(deps, hunt)).assessment == "unassessed"
    # accepted later: new findings are explained; the old one was not pinned, so it is not
    await deps.knowledge.accept_fact(ENV, proposed.ref, JAN)
    assert (await _assessment(deps, hunt)).assessment == "unassessed"
    again, _ = await _supported_hunt(deps, operation, "accepted")
    assert (await _assessment(deps, again)).assessment == "explained"


async def test_the_report_and_api_show_the_assessment(deps: Deps, operation: Operation) -> None:
    fact = await deps.knowledge.add_fact(
        ENV,
        subject=HOST,
        role="admin_workstation",
        statement="admin box",
        actor=JAN,
        explains_techniques=["T1059.001"],
    )
    hunt, _ = await _supported_hunt(deps, operation, "report")
    report = await build_report(deps, operation, hunt.mission.id)
    assert "**Assessment:** EXPLAINED" in report and f"Explained by facts: {fact.ref}" in report

    app.state.deps = deps
    app.state.tasks = set()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        state = (await http.get(f"/api/missions/{hunt.mission.id}")).json()
        hyp = next(n for n in state["nodes"] if n["kind"] == "hypothesis")
        assert hyp["assessment"] == "explained" and hyp["explained_by"] == [fact.ref]
        finding = next(n for n in state["nodes"] if n["kind"] == "finding")
        assert finding["explained_by"] == [fact.ref]
        nodes = (
            await http.get(
                f"/api/operations/{operation.id}/hunt-nodes", params={"kind": "hypothesis"}
            )
        ).json()
        assert nodes[0]["assessment"] == "explained"
        summary = (await http.get(f"/api/operations/{operation.id}/summary")).json()
        assert summary["assessments"] == {"explained": 1}
        assert summary["per_mission"][str(hunt.mission.id)]["assessments"] == {"explained": 1}
        counts = (await http.get(f"/api/operations/{operation.id}/alerts/counts")).json()
        assert set(counts["by_verdict"]) == {
            "true_positive", "explained", "false_positive", "needs_review", "none",
        }  # fmt: skip
        bad = await http.get(f"/api/operations/{operation.id}/alerts", params={"verdict": "x"})
        assert bad.status_code == 422 and "explained" in bad.json()["detail"]
        ok = await http.get(
            f"/api/operations/{operation.id}/alerts", params={"verdict": "explained"}
        )
        assert ok.status_code == 200


# ------------------------------------------------------------------ recurrence


async def _age(deps: Deps, hunt: Hunt, days_ago: int) -> None:
    """Date the mission's findings ``days_ago`` days back (findings are stamped on creation)."""
    when = datetime.now(UTC) - timedelta(days=days_ago, hours=1)
    async with deps.sessions() as session, session.begin():
        await session.execute(
            update(GraphNodeRow)
            .where(GraphNodeRow.mission_id == hunt.mission.id, GraphNodeRow.kind == "finding")
            .values(created_at=when)
        )


async def _recurring(
    deps: Deps, operation: Operation, days_ago: list[int], **kw: Any
) -> list[tuple[Hunt, uuid.UUID]]:
    out = []
    if kw.pop("inventoried", True):  # only hosts the inventory knows are ever proposed
        hosts = [e for e in kw.get("entities") or [HOST] if "/" not in e]
        await deps.knowledge.upsert_assets(
            ENV, [AssetInput(kind=AssetKind.HOST, key=h) for h in hosts], actor=ANALYST
        )
    for i, ago in enumerate(days_ago):
        hunt, fid = await _supported_hunt(deps, operation, f"run{i}", **kw)
        await _age(deps, hunt, ago)
        out.append((hunt, fid))
    return out


async def _propose(deps: Deps, operation: Operation) -> Any:
    return await propose_recurring(deps.sessions, deps.knowledge, deps.reviews, operation)


async def test_recurrence_needs_three_findings_on_two_days(
    deps: Deps, operation: Operation
) -> None:
    # findings of one mission dedupe, so each run is a distinct finding; two on separate days
    await _recurring(deps, operation, [1, 2])
    assert (await _propose(deps, operation)).proposed == []
    # three findings, but all on the same day
    same_day = await _recurring(deps, operation, [5, 5, 5], entities=["winterfell"])
    assert len(same_day) == 3
    got = await _propose(deps, operation)
    assert got.proposed == [] and got.candidates == 0
    # a third finding on another day for the first entity reaches both thresholds
    await _recurring(deps, operation, [3])
    got = await _propose(deps, operation)
    assert got.candidates == 1 and len(got.proposed) == 1
    fact = got.proposed[0]
    assert fact.subject == HOST and fact.status == "proposed"
    assert fact.explains_techniques == ["T1059.001"]
    assert fact.proposed_by == "system:recurrence" and fact.proposed_by == str(PROPOSER)
    assert fact.source_ref == f"recurrence:operation:{operation.id}"
    assert "3 supported findings on 3 days" in fact.statement
    async with deps.sessions() as session:
        rows = [
            r
            for r in (await session.execute(select(AuditLogRow))).scalars()
            if r.action == "fact.propose"
        ]
    assert [(r.actor_type, r.actor_id) for r in rows] == [("system", "recurrence")]
    assert rows[0].detail["explains_techniques"] == ["T1059.001"]
    # a proposal explains nothing: a new finding on the host is not explained
    fresh, _ = await _supported_hunt(deps, operation, "after")
    assert (await _assessment(deps, fresh)).assessment == "unassessed"


async def test_a_confirmed_review_among_the_findings_vetoes_the_proposal(
    deps: Deps, operation: Operation
) -> None:
    runs = await _recurring(deps, operation, [1, 2, 3])
    await deps.reviews.review_finding(
        operation, short(runs[0][1]), verdict="confirmed", reason="seen in the wild", actor=JAN
    )
    got = await _propose(deps, operation)
    assert got.proposed == [] and got.candidates == 0
    # the latest review is what counts: reviewed benign afterwards, the veto is gone
    await deps.reviews.review_finding(
        operation, short(runs[0][1]), verdict="benign", reason="it was the admin", actor=JAN
    )
    assert len((await _propose(deps, operation)).proposed) == 1


async def test_recurrence_does_not_repeat_itself_or_override_a_decision(
    deps: Deps, operation: Operation
) -> None:
    await _recurring(deps, operation, [1, 2, 3])
    first = await _propose(deps, operation)
    assert len(first.proposed) == 1
    # a waiting proposal: skipped, not proposed twice
    again = await _propose(deps, operation)
    assert again.proposed == [] and [s.reason for s in again.skipped] == ["proposal_waiting"]
    # a human rejected it: it is not offered again
    await deps.knowledge.reject_fact(ENV, first.proposed[0].ref, JAN, "not routine")
    after_reject = await _propose(deps, operation)
    assert after_reject.proposed == []
    assert [s.reason for s in after_reject.skipped] == ["proposal_rejected"]
    # an active fact that already explains the pair: skipped too
    await deps.knowledge.add_fact(
        ENV,
        subject=HOST,
        role="admin_workstation",
        statement="admin box",
        actor=JAN,
        explains_techniques=["T1059"],
    )
    covered = await _propose(deps, operation)
    assert covered.proposed == [] and [s.reason for s in covered.skipped] == ["active_fact"]
    assert [f.proposed_by for f in await deps.knowledge.list_facts(ENV, status="proposed")] == []


async def test_recurrence_ignores_unsupported_techniqueless_and_unclassifiable_findings(
    deps: Deps, operation: Operation
) -> None:
    await _recurring(deps, operation, [1, 2, 3], conclude="inconclusive")
    await _recurring(deps, operation, [1, 2, 3], entities=["/api/v1/checkin"])
    assert (await _propose(deps, operation)).candidates == 0
    # settings feed the thresholds
    assert deps.settings.knowledge.recurrence_min_findings == 3
    assert deps.settings.knowledge.recurrence_min_days == 2


async def test_the_triage_run_proposes_recurring_facts_and_survives_a_failure(
    deps: Deps, operation: Operation, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _recurring(deps, operation, [1, 2, 3])
    assert len(await alert_queue._propose_recurring(deps, operation)) == 1

    async def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("scan failed")

    monkeypatch.setattr(alert_queue, "propose_recurring", boom)
    assert await alert_queue._propose_recurring(deps, operation) == []  # logged, not raised


async def test_recurrence_only_offers_inventoried_hosts(deps: Deps, operation: Operation) -> None:
    """A word the model put among the entities, or a process name, is never a subject."""
    await _recurring(
        deps, operation, [1, 2, 3], entities=["spawn", "powershell.exe"], inventoried=False
    )
    got = await _propose(deps, operation)
    assert got.proposed == [] and got.candidates == 0


def test_only_administration_like_techniques_are_offered() -> None:
    tactics = {
        "T1021.006": frozenset({"lateral-movement"}),
        "T1087.002": frozenset({"discovery"}),
        "T1003.001": frozenset({"credential-access"}),
        "T1053.005": frozenset({"execution", "persistence", "privilege-escalation"}),
        "T9000": frozenset(),
    }
    assert admin_like(("T1021.006", "T1087.002"), tactics)
    assert not admin_like(("T1021.006", "T1003.001"), tactics)  # one bad technique is enough
    assert not admin_like(("T1053.005",), tactics)  # also a persistence technique
    assert not admin_like(("T9000",), tactics) and not admin_like(("T1234",), tactics)


async def test_a_finding_without_entities_is_matched_on_the_hosts_of_its_hypothesis(
    deps: Deps, operation: Operation
) -> None:
    """An alert triage is scoped to the alerting host; the model may still record a finding
    with no entities. Fact matching then falls back to the hypothesis' hosts."""
    fact = await deps.knowledge.add_fact(
        ENV, subject=HOST, role="other", statement="lab bot", actor=ANALYST,
        explains_techniques=["T1059"],
    )  # fmt: skip
    hunt = await _hunt(deps, operation, "no entities")
    hunt.ctx.hypothesis_hosts = [HOST]
    await hunt.finding("bare finding", [], techniques=["T1059.001"])
    (node,) = (await deps.hunt.snapshot(hunt.mission.id)).of("finding")
    assert node.props["context_facts"] == [fact.ref] and node.props["explained_by"] == [fact.ref]
    # entities given by the model win: the fallback is not added on top of them
    other = await _hunt(deps, operation, "with entities")
    other.ctx.hypothesis_hosts = [HOST]
    await other.finding("named finding", ["some-other-host"], techniques=["T1059.001"])
    (named,) = (await deps.hunt.snapshot(other.mission.id)).of("finding")
    assert named.props["explained_by"] == []
