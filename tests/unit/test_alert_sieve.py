# ruff: noqa: F811
"""ADR-026: the first sieve (dispositions and score), alert incidents, one mission per incident,
the labels of the verdict and the API/CLI that show them. No model decides any of it."""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from ogar.agents.deps import Deps
from ogar.attack.stix_loader import load_bundle
from ogar.config import AlertsConfig
from ogar.db.models import ActionRequestRow, AuditLogRow, MissionRow
from ogar.domain.models import SYSTEM, Actor, Operation
from ogar.graphs.kinds import DISPOSITIONS, AlertGroup, Pretriage, PretriageReason
from ogar.hunt import alert_queue
from ogar.hunt import pretriage as sieve
from ogar.hunt.alert_incidents import Incident, build_incidents, order_incidents
from ogar.hunt.alert_queue import GroupRecord
from ogar.llm.client import LLMResponse, ScriptedLLM
from tests.conftest import ANALYST, T0, ts
from tests.helpers import call, scripted_team
from tests.unit.test_alert_queue import (  # noqa: F401  (fixtures and helpers)
    LSASS,
    NOW,
    PS,
    _alert,
    _docs,
    _groups,
    _mark_triaged,
    adeps,
    client,
    fake_triage,
)

JAN = Actor(type="human", id="jkowalski")
HOST = "castelblack"
ENV = "default"


def _group(**over: Any) -> AlertGroup:
    base: dict[str, Any] = {
        "signature": "Rule",
        "kind": "detection_engine",
        "entity": HOST,
        "entity_kind": "host",
        "count": 3,
        "first_seen": NOW.isoformat(),
        "last_seen": NOW.isoformat(),
        "severity": "high",
    }
    return AlertGroup(**{**base, **over})


def _at(minutes: float) -> str:
    return (T0 + timedelta(minutes=minutes)).isoformat()


# ------------------------------------------------------------------ score table


def test_the_score_weights_are_the_documented_table() -> None:
    assert sieve.SEVERITY_WEIGHT == {"critical": 100, "high": 70, "medium": 40, "low": 15}
    assert sieve.UNKNOWN_SEVERITY_WEIGHT == 25
    assert (sieve.NOVELTY_BONUS, sieve.RECURRING_PENALTY) == (15, 30)
    strong = ("credential-access", "lateral-movement", "persistence", "privilege-escalation")
    strong += ("defense-evasion", "stealth", "command-and-control", "exfiltration", "impact")
    assert {t: sieve.TACTIC_WEIGHT[t] for t in strong} == dict.fromkeys(strong, 20)
    assert sieve.TACTIC_WEIGHT["execution"] == 10
    assert sieve.TACTIC_WEIGHT["discovery"] == sieve.TACTIC_WEIGHT["reconnaissance"] == 0


def test_score_adds_severity_the_best_tactic_and_novelty_and_subtracts_recurring() -> None:
    old = (NOW + timedelta(days=3)).replace(tzinfo=UTC)  # "now" is far after first_seen
    cred = {"T1003.001": ["credential-access"], "T1059": ["execution"], "T1087": ["discovery"]}

    def total(g: AlertGroup, now: datetime = NOW, recurring: bool = False) -> int:
        return sieve.score(g, cred, now, recurring=recurring)

    # severity only (no techniques, not novel because it is old)
    assert total(_group(severity="critical"), old) == 100
    assert total(_group(severity="medium"), old) == 40
    assert total(_group(severity="low"), old) == 15
    assert total(_group(severity="unknown"), old) == 25
    # the highest-weight tactic counts once: credential access (20), not 20 + 10
    both = _group(technique_ids=["T1003.001", "T1059"])
    assert total(both, old) == 70 + 20
    assert total(_group(technique_ids=["T1059"]), old) == 70 + 10
    assert total(_group(technique_ids=["T1087"]), old) == 70  # discovery adds nothing
    assert total(_group(technique_ids=["T9999"]), old) == 70  # a technique without tactics
    # novelty: first seen within 24 h and at most 5 alerts
    assert total(_group(count=5)) == 70 + 15
    assert total(_group(count=6)) == 70
    assert total(_group(first_seen=(NOW - timedelta(hours=25)).isoformat())) == 70
    # recurring subtracts 30
    assert total(_group(count=50), recurring=True) == 70 - 30


# ------------------------------------------------------------------ dispositions


def _classify(g: AlertGroup, ev: sieve.Evidence | None = None) -> Pretriage:
    return sieve.classify(
        g, ev or sieve.Evidence(), NOW, recurring_min_count=20, recurring_min_hours=12
    )


def _reason(code: str) -> PretriageReason:
    return PretriageReason(code=code, text=code)


def test_the_first_matching_rule_wins_in_the_documented_order() -> None:
    g = _group(count=30, hours_active=20)  # also recurring
    everything = sieve.Evidence(
        emulation=_reason("emulation"),
        known_incident=_reason("known_incident"),
        expected=_reason("expected"),
    )
    assert _classify(g, everything).disposition == "emulation"
    everything.emulation = None
    assert _classify(g, everything).disposition == "known_incident"
    everything.known_incident = None
    assert _classify(g, everything).disposition == "expected"
    everything.expected = None
    assert _classify(g, everything).disposition == "recurring"
    assert _classify(_group(count=3)).disposition == "to_triage"
    assert DISPOSITIONS == ("emulation", "known_incident", "expected", "recurring", "to_triage")
    # the sieve is not a verdict: a Pretriage carries no verdict and the state stays new
    assert _classify(g).model_dump().keys() == {"disposition", "score", "reasons", "computed_at"}
    assert g.state == "new" and g.verdict is None


@pytest.mark.parametrize(
    ("count", "hours", "recurring"),
    [
        (20, 12, True),
        (19, 12, False),  # one alert short
        (20, 11, False),  # one hour short
        (500, None, False),  # the SIEM could not count hours: never recurring
        (500, 24, True),
    ],
)
def test_recurring_needs_both_thresholds(count: int, hours: int | None, recurring: bool) -> None:
    got = _classify(_group(count=count, hours_active=hours))
    assert (got.disposition == "recurring") is recurring
    if recurring:
        assert got.reasons[0].code == "recurring" and f"{count} alerts" in got.reasons[0].text
    else:
        assert got.disposition == "to_triage"


def test_to_triage_lists_the_components_of_its_score_as_reasons() -> None:
    got = sieve.classify(
        _group(technique_ids=["T1003.001"], count=2),
        sieve.Evidence(tactics_of={"T1003.001": ["credential-access"]}),
        NOW,
        recurring_min_count=20,
        recurring_min_hours=12,
    )
    assert [r.code for r in got.reasons] == ["severity", "tactic", "novelty"]
    assert got.score == 70 + 20 + 15


# ------------------------------------------------------------------ incidents


def _incident_groups(spec: list[tuple[str, str, float, float]]) -> list[AlertGroup]:
    return [
        _group(signature=sig, entity=entity, first_seen=_at(a), last_seen=_at(b))
        for sig, entity, a, b in spec
    ]


def _build(groups: list[AlertGroup], **over: Any) -> list[Incident]:
    cfg = AlertsConfig(**over)
    return build_incidents(
        groups,
        window=timedelta(minutes=cfg.incident_window_minutes),
        max_span=timedelta(minutes=cfg.incident_max_span_minutes),
        max_groups=cfg.incident_max_groups,
        is_recurring=lambda g: sieve.is_recurring(
            g, min_count=cfg.recurring_min_count, min_hours=cfg.recurring_min_hours
        ),
    )


def _sizes(incidents: list[Incident]) -> list[tuple[str, int]]:
    return sorted((i.entity, len(i.members)) for i in incidents)


def test_groups_chain_into_an_incident_by_start_time() -> None:
    # starts at 0, 8, 16, 24: each within 10 minutes of the previous start, so one chain
    groups = _incident_groups([(f"r{i}", HOST, i * 8, i * 8 + 1) for i in range(4)])
    assert _sizes(_build(groups)) == [(HOST, 4)]
    # a gap of more than 10 minutes between starts breaks the chain
    groups = _incident_groups([("a", HOST, 0, 1), ("b", HOST, 5, 6), ("c", HOST, 17, 18)])
    assert _sizes(_build(groups)) == [(HOST, 1), (HOST, 2)]


def test_an_incident_spans_at_most_an_hour_from_its_earliest_start() -> None:
    groups = _incident_groups([(f"r{i}", HOST, i * 9, i * 9 + 1) for i in range(9)])  # 0 .. 72
    parts = sorted(len(i.members) for i in _build(groups))
    assert parts == [2, 7]  # starts 0..54 (7 groups, 63 would exceed 60), then 63 and 72
    assert max(
        (datetime.fromisoformat(i.last_seen) - datetime.fromisoformat(i.first_seen))
        for i in _build(groups, incident_max_span_minutes=60)
    ) <= timedelta(minutes=60 + 1)


def test_an_incident_holds_at_most_twelve_groups() -> None:
    groups = _incident_groups([(f"r{i:02d}", HOST, i * 0.5, i * 0.5 + 0.1) for i in range(15)])
    assert sorted(len(i.members) for i in _build(groups)) == [3, 12]


def test_a_recurring_group_never_joins_or_chains_an_incident() -> None:
    noisy = _group(signature="noise", first_seen=_at(5), last_seen=_at(900), count=80)
    noisy.hours_active = 15
    groups = [*_incident_groups([("a", HOST, 0, 1), ("b", HOST, 10, 11)]), noisy]
    incidents = _build(groups)
    assert _sizes(incidents) == [(HOST, 1), (HOST, 2)]  # a+b still chain; noise is alone
    alone = next(i for i in incidents if len(i.members) == 1)
    assert alone.members[0].signature == "noise"
    # without noise as a bridge: a and c are 12 minutes apart and stay apart
    groups = [*_incident_groups([("a", HOST, 0, 1), ("c", HOST, 12, 13)]), noisy]
    assert _sizes(_build(groups)) == [(HOST, 1), (HOST, 1), (HOST, 1)]


def test_different_entities_never_join_and_a_missing_entity_is_never_grouped() -> None:
    groups = _incident_groups(
        [("a", HOST, 0, 1), ("b", "winterfell", 0, 1), ("c", "-", 0, 1), ("d", "-", 1, 2)]
    )
    assert _sizes(_build(groups)) == [("-", 1), ("-", 1), (HOST, 1), ("winterfell", 1)]


def test_the_incident_id_is_stable_for_the_same_members_and_changes_when_one_joins() -> None:
    groups = _incident_groups([("a", HOST, 0, 1), ("b", HOST, 3, 4)])
    first = _build(groups)[0].id
    assert _build(list(reversed(groups)))[0].id == first  # order of input does not matter
    assert len(first) == 12
    joined = _build([*groups, *_incident_groups([("c", HOST, 6, 7)])])[0].id
    assert joined != first  # a new group joined: the id is recomputed (documented in ADR-026)
    other_host = _incident_groups([("a", "winterfell", 0, 1), ("b", "winterfell", 3, 4)])
    assert _build(other_host)[0].id != first


def test_incident_summary_lists_the_best_eight_signatures_and_the_queue_order() -> None:
    groups = _incident_groups([(f"r{i}", HOST, i, i + 1) for i in range(10)])
    for i, g in enumerate(groups):
        g.pretriage = Pretriage(disposition="to_triage", score=i, computed_at="x")
    [incident] = _build(groups)
    assert incident.signatures() == [f"r{i}" for i in range(9, 1, -1)]  # best first, 8 of them
    assert incident.score == 9

    low = _incident_groups([("low", "a", 0, 1)])[0]
    low.pretriage = Pretriage(disposition="to_triage", score=10, computed_at="x")
    sieved = _incident_groups([("sieved", "b", 0, 1)])[0]
    sieved.pretriage = Pretriage(disposition="expected", score=500, computed_at="x")
    high = _incident_groups([("high", "c", 0, 1)])[0]
    high.pretriage = Pretriage(disposition="to_triage", score=90, computed_at="x")
    ordered = order_incidents(_build([low, sieved, high]))
    assert [i.members[0].signature for i in ordered] == ["high", "low", "sieved"]


# ------------------------------------------------------------------ sync: dispositions


async def _sync(deps: Deps, op: Operation, **kw: Any) -> alert_queue.SyncResult:
    return await alert_queue.sync(deps, op, ANALYST, now=kw.pop("now", NOW))


async def _pre(deps: Deps, op: Operation) -> dict[tuple[str, str], Pretriage]:
    out: dict[tuple[str, str], Pretriage] = {}
    for key, rec in (await _groups(deps, op)).items():
        assert rec.props.pretriage is not None
        out[key] = rec.props.pretriage
    return out


async def test_every_group_gets_a_first_sieve_and_an_incident_at_sync(
    adeps: Deps, operation: Operation
) -> None:
    result = await _sync(adeps, operation)
    assert result.dispositions == {"to_triage": 4} and result.incidents == 3
    groups = await _groups(adeps, operation)
    pre = await _pre(adeps, operation)
    assert {p.disposition for p in pre.values()} == {"to_triage"}
    lsass, ps = groups[(LSASS, HOST)].props, groups[(PS, HOST)].props
    assert lsass.incident_id and lsass.incident_id == ps.incident_id  # starts 3 minutes apart
    assert groups[(LSASS, "winterfell")].props.incident_id != lsass.incident_id
    # high (70) + execution (T1059, local bundle: +10) + novelty (2 alerts, within 24 h: +15)
    assert pre[(LSASS, HOST)].score == 95
    assert pre[(LSASS, "winterfell")].score == 100 + 10 + 15
    assert pre[("ET TEST", "10.0.0.5")].score == 25 + 15  # no severity, no techniques
    # the sieve is not a verdict
    assert {g.props.state for g in groups.values()} == {"new"}
    assert {g.props.verdict for g in groups.values()} == {None}
    # nothing is rewritten by a second sync with no news, and computed_at stays
    stamp = pre[(LSASS, HOST)].computed_at
    again = await _sync(adeps, operation, now=NOW + timedelta(minutes=5))
    assert (again.new, again.updated, again.reopened) == (0, 0, 0)
    assert (await _pre(adeps, operation))[(LSASS, HOST)].computed_at == stamp


async def test_the_tactic_of_the_rule_comes_from_the_local_stix_bundle(
    adeps: Deps, operation: Operation, tmp_path: Path
) -> None:
    objs = [
        {
            "type": "attack-pattern", "id": "attack-pattern--c1", "name": "LSASS Memory",
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1003.001"}],
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}
            ],
        }
    ]  # fmt: skip
    path = tmp_path / "extra.json"
    path.write_text(json.dumps({"type": "bundle", "id": "bundle--2", "objects": objs}))
    async with adeps.sessions() as session, session.begin():
        await load_bundle(session, path, classification="JAWNE", actor=SYSTEM)
    _docs(adeps)[:] = [
        _alert(10, LSASS, HOST, "high", **{"kibana.alert.rule.threat.technique.id": ["T1003.001"]})
    ]
    await _sync(adeps, operation)
    got = (await _pre(adeps, operation))[(LSASS, HOST)]
    assert got.score == 70 + 20 + 15  # credential-access
    assert [r.code for r in got.reasons] == ["severity", "tactic", "novelty"]


async def _fact(deps: Deps, subject: str, explains: list[str] | None, **kw: Any) -> Any:
    return await deps.knowledge.add_fact(
        ENV,
        subject=subject,
        role="admin_workstation",
        statement="admin scripts run here",
        actor=JAN,
        explains_techniques=explains,
        **kw,
    )


async def test_expected_needs_an_active_fact_covering_every_technique_of_the_rule(
    adeps: Deps, operation: Operation
) -> None:
    await _sync(adeps, operation)
    # the rule's techniques are T1059 and T1059.001; a fact for the sub-technique only is partial
    partial = await _fact(adeps, HOST, ["T1059.001"])
    await _sync(adeps, operation)
    assert (await _pre(adeps, operation))[(LSASS, HOST)].disposition == "to_triage"
    await adeps.knowledge.revoke_fact(ENV, partial.ref, JAN)

    # a context-only fact (no technique list) explains nothing
    context = await _fact(adeps, HOST, None)
    await _sync(adeps, operation)
    assert (await _pre(adeps, operation))[(LSASS, HOST)].disposition == "to_triage"
    await adeps.knowledge.revoke_fact(ENV, context.ref, JAN)

    # a proposed fact is not active
    await adeps.knowledge.propose_fact(
        ENV,
        subject=HOST,
        role="other",
        statement="looks routine",
        actor=Actor(type="agent", id="reporter"),
        explains_techniques=["T1059"],
    )
    await _sync(adeps, operation)
    assert (await _pre(adeps, operation))[(LSASS, HOST)].disposition == "to_triage"

    # an active fact for the parent covers T1059 and T1059.001: expected, on that host only
    fact = await _fact(adeps, HOST, ["T1059"])
    await _sync(adeps, operation)
    pre = await _pre(adeps, operation)
    assert (
        pre[(LSASS, HOST)].disposition == "expected" and pre[(PS, HOST)].disposition == "expected"
    )
    reason = pre[(LSASS, HOST)].reasons[0]
    assert (
        reason.code == "expected" and fact.ref in reason.text and "human:jkowalski" in reason.text
    )
    assert pre[(LSASS, "winterfell")].disposition == "to_triage"
    # an expected group is not a verdict and stays new
    assert (await _groups(adeps, operation))[(LSASS, HOST)].props.state == "new"

    # revoking undoes it at the next sync (the test clock is in the past: look after the revoke)
    await adeps.knowledge.revoke_fact(ENV, fact.ref, JAN)
    await _sync(adeps, operation, now=datetime.now(UTC) + timedelta(minutes=5))
    assert (await _pre(adeps, operation))[(LSASS, HOST)].disposition == "to_triage"


async def test_a_group_with_no_techniques_is_never_expected(
    adeps: Deps, operation: Operation
) -> None:
    await _fact(adeps, "10.0.0.5", ["T1059"])  # a fact on the sensor alert's address
    await _sync(adeps, operation)
    sensor = (await _groups(adeps, operation))[("ET TEST", "10.0.0.5")].props
    assert sensor.technique_ids == [] and sensor.pretriage is not None
    assert sensor.pretriage.disposition == "to_triage"


async def _run(
    deps: Deps, op: Operation, host: str, start: float, end: float, **params: Any
) -> ActionRequestRow:
    row = ActionRequestRow(
        operation_id=op.id,
        kind="emulation.run",
        summary="emulation",
        params={
            "host": host,
            "technique_id": "T1059.001",
            "test_name": "Mimikatz-ish",
            **params,
        },
        status="executed",
        requested_by="human:jan",
        classification="JAWNE",
        result={"started_at": _at(start), "finished_at": _at(end)},
    )
    async with deps.sessions() as session, session.begin():
        session.add(row)
    return row


async def test_emulation_run_on_the_host_around_the_alerts_is_recognised(
    adeps: Deps, operation: Operation
) -> None:
    # the run [8, 8.5] is widened to [7, 13.5]: it overlaps LSASS (10-11) and PowerShell (13)
    row = await _run(adeps, operation, HOST, 8, 8.5)
    await _run(adeps, operation, "winterfell", 600, 601)  # hours later: not around the alerts
    await _sync(adeps, operation)
    pre = await _pre(adeps, operation)
    for key in ((LSASS, HOST), (PS, HOST)):
        assert pre[key].disposition == "emulation"
    reason = pre[(LSASS, HOST)].reasons[0]
    assert str(row.id)[:8] in reason.text and "T1059.001" in reason.text
    assert "Mimikatz-ish" in reason.text and reason.params["host"] == HOST
    assert pre[(LSASS, "winterfell")].disposition == "to_triage"
    # five minutes after the run finished is still inside the margin; ten is not
    await _run(adeps, operation, "winterfell", 1, 7.0)  # [0, 12] vs winterfell's alert at 12
    await _sync(adeps, operation)
    assert (await _pre(adeps, operation))[(LSASS, "winterfell")].disposition == "emulation"


async def test_a_group_in_an_incident_that_has_a_verdict_is_a_known_incident(
    adeps: Deps, operation: Operation
) -> None:
    await _sync(adeps, operation)
    groups = await _groups(adeps, operation)
    await _mark_triaged(adeps, groups[(LSASS, HOST)], at=NOW)
    await _sync(adeps, operation, now=NOW + timedelta(minutes=1))
    pre = await _pre(adeps, operation)
    assert pre[(PS, HOST)].disposition == "known_incident"
    reason = pre[(PS, HOST)].reasons[0]
    assert LSASS in reason.text and "event not confirmed" in reason.text
    # the judged group itself keeps its verdict and is not sieved against itself
    assert pre[(LSASS, HOST)].disposition == "to_triage"
    assert (await _groups(adeps, operation))[(LSASS, HOST)].props.verdict == "false_positive"
    # another incident is untouched
    assert pre[(LSASS, "winterfell")].disposition == "to_triage"


def test_a_reviewed_hunt_incident_on_the_host_in_the_same_window_is_known() -> None:
    review = alert_queue._ReviewedIncident(
        hosts={HOST},
        first=datetime.fromisoformat(_at(5)),
        last=datetime.fromisoformat(_at(11)),
        verdict="confirmed",
        reviewer="human:jan",
    )
    incident = Incident(id="x", entity=HOST)
    group = _group(first_seen=_at(10), last_seen=_at(12))
    incident.members = [group]
    got = alert_queue._known_incident(group, incident, [review], {})
    assert got is not None and got.code == "known_incident_review"
    assert "confirmed" in got.text and "human:jan" in got.text
    later = _group(first_seen=_at(30), last_seen=_at(31))  # window does not overlap
    assert alert_queue._known_incident(later, incident, [review], {}) is None
    other = _group(entity="winterfell", first_seen=_at(10), last_seen=_at(12))
    assert alert_queue._known_incident(other, incident, [review], {}) is None
    # the inventory maps an address to the host the review names
    by_ip = _group(entity="10.0.0.9", entity_kind="ip", first_seen=_at(10), last_seen=_at(12))
    assert alert_queue._known_incident(by_ip, incident, [review], {"10.0.0.9": HOST}) is not None


async def _make_castelblack_recurring(
    deps: Deps, monkeypatch: pytest.MonkeyPatch, hours: int = 14
) -> None:
    """The memory backend cannot bucket time, so the hours come from a stub; the alert count
    comes from real documents."""
    _docs(deps).extend(_alert(10, LSASS, HOST, "high") for _ in range(20))

    async def fake_hours(
        deps_: Deps, result: Any, fields: Any, known: Any, targets: Any, ctx: Any, seen: Any
    ) -> None:
        for group in seen.values():
            if group.signature == LSASS and group.entity == HOST:
                group.hours = hours

    monkeypatch.setattr(alert_queue, "_read_hours", fake_hours)


async def test_recurring_groups_are_sieved_and_never_chain_an_incident(
    adeps: Deps, operation: Operation, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _make_castelblack_recurring(adeps, monkeypatch)
    await _sync(adeps, operation)
    groups = await _groups(adeps, operation)
    noisy = groups[(LSASS, HOST)].props
    assert noisy.count == 22 and noisy.hours_active == 14
    pre = await _pre(adeps, operation)
    assert pre[(LSASS, HOST)].disposition == "recurring"
    assert "22 alerts in 14 distinct hours" in pre[(LSASS, HOST)].reasons[0].text
    # high 70 + execution 10 - recurring 30 (22 alerts: no novelty bonus)
    assert pre[(LSASS, HOST)].score == 50
    # the quiet PowerShell group on the same host is NOT glued to it
    assert pre[(PS, HOST)].disposition == "to_triage"
    assert noisy.incident_id != groups[(PS, HOST)].props.incident_id


async def test_hours_are_kept_when_the_siem_cannot_count_them(
    adeps: Deps, operation: Operation, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _make_castelblack_recurring(adeps, monkeypatch)
    await _sync(adeps, operation)
    monkeypatch.undo()  # the real hours query now fails on the memory backend
    result = await _sync(adeps, operation, now=NOW + timedelta(minutes=1))
    assert result.warnings and "active hours not counted" in result.warnings[0]
    assert (await _groups(adeps, operation))[(LSASS, HOST)].props.hours_active == 14


async def test_the_hours_query_is_a_separate_read_that_the_guard_accepts() -> None:
    known = {"host.name": object(), "kibana.alert.rule.name": object()}
    text = alert_queue._hours_query(["logs-alerts-*"], "kibana.alert.rule.name", known)
    assert text == (
        "FROM logs-alerts-* | WHERE kibana.alert.rule.name IS NOT NULL "
        "| EVAL hour = DATE_TRUNC(1 hour, @timestamp) "
        "| STATS hours = COUNT_DISTINCT(hour) BY kibana.alert.rule.name, host.name "
        "| LIMIT 10000"
    )
    from ogar.guard import esql_inspect

    info = esql_inspect.inspect(text)
    assert [c.name for c in info.commands] == ["FROM", "WHERE", "EVAL", "STATS", "LIMIT"]


# ------------------------------------------------------------------ list order, queue, explicit


def _rec(sig: str, *, state: str = "new", pre: Pretriage | None = None, **over: Any) -> GroupRecord:
    return GroupRecord(
        id=uuid.uuid4(),
        props=_group(signature=sig, state=state, pretriage=pre, **over),
        classification="JAWNE",
        created_at=NOW,
        updated_at=NOW,
    )


def _p(disposition: str, score: int) -> Pretriage:
    return Pretriage(disposition=disposition, score=score, computed_at="x")  # type: ignore[arg-type]


def test_list_order_to_triage_by_score_then_sieved_then_triaged() -> None:
    records = [
        _rec("done", state="triaged", pre=_p("to_triage", 999)),
        _rec("expected", pre=_p("expected", 80)),
        _rec("low", pre=_p("to_triage", 20)),
        _rec("recurring", pre=_p("recurring", 90)),
        _rec("high", pre=_p("to_triage", 60)),
        _rec("emulation", pre=_p("emulation", 10)),
        _rec("failed", state="failed", pre=_p("to_triage", 70)),
    ]
    got = [r.props.signature for r in alert_queue.list_order(records)]
    assert got == ["failed", "high", "low", "emulation", "expected", "recurring", "done"]


async def test_the_queue_leaves_sieved_groups_alone_unless_told_otherwise(
    adeps: Deps, operation: Operation, fake_triage: list[list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    await _make_castelblack_recurring(adeps, monkeypatch)
    adeps.settings.alerts.max_per_run = 10
    run = await alert_queue.triage_next(adeps, operation, ANALYST, now=NOW)
    flat = [g for batch in fake_triage for g in batch]
    assert f"{LSASS}@{HOST}" not in flat and run.sieved == 1
    assert (await _groups(adeps, operation))[(LSASS, HOST)].props.state == "new"
    assert {s.signature for s in run.skipped} == set()

    fake_triage.clear()
    adeps.settings.alerts.auto_dispositions = ["to_triage", "recurring"]
    await alert_queue.triage_next(adeps, operation, ANALYST, now=NOW)
    assert fake_triage == [[f"{LSASS}@{HOST}"]]


async def test_a_human_can_triage_a_sieved_group_and_an_incident_by_hand(
    adeps: Deps, operation: Operation, monkeypatch: pytest.MonkeyPatch
) -> None:
    adeps.llm = scripted_team()
    await _make_castelblack_recurring(adeps, monkeypatch)
    await _sync(adeps, operation)
    rec = (await _groups(adeps, operation))[(LSASS, HOST)]
    assert rec.props.pretriage is not None and rec.props.pretriage.disposition == "recurring"
    outcome = await alert_queue.triage_group(adeps, operation, rec, ANALYST, now=NOW)
    assert outcome.state == "triaged" and outcome.verdict == "true_positive"
    # the explicit path does not touch the first sieve's bookkeeping of the other group
    assert (await _groups(adeps, operation))[(PS, HOST)].props.state == "new"

    ps = (await _groups(adeps, operation))[(PS, HOST)]
    assert ps.props.incident_id
    run = await alert_queue.triage_incident(
        adeps, operation, ps.props.incident_id[:6], ANALYST, now=NOW
    )
    assert [i.size for i in run.incidents] == [1] and run.triaged[0].ref == ps.ref
    with pytest.raises(alert_queue.AlertQueueError, match="not an incident id"):
        await alert_queue.triage_incident(adeps, operation, "zz", ANALYST)
    with pytest.raises(alert_queue.AlertQueueError, match="no alert incident"):
        await alert_queue.triage_incident(adeps, operation, "abcdef", ANALYST)


# ------------------------------------------------------------------ one mission per incident


async def _two_family_alerts(deps: Deps, tmp_path: Path) -> None:
    objs = [
        {
            "type": "attack-pattern", "id": "attack-pattern--c1", "name": "LSASS Memory",
            "external_references": [{"source_name": "mitre-attack", "external_id": "T1003.001"}],
            "kill_chain_phases": [
                {"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}
            ],
        }
    ]  # fmt: skip
    path = tmp_path / "extra.json"
    path.write_text(json.dumps({"type": "bundle", "id": "bundle--2", "objects": objs}))
    async with deps.sessions() as session, session.begin():
        await load_bundle(session, path, classification="JAWNE", actor=SYSTEM)
    tech = "kibana.alert.rule.threat.technique.id"
    _docs(deps)[:] = [
        _alert(10, LSASS, HOST, "high", **{tech: ["T1003.001"]}),
        _alert(11, LSASS, HOST, "high", **{tech: ["T1003.001"]}),
        _alert(13, PS, HOST, "medium", **{tech: ["T1059.001"]}),
        _alert(300, "Other Host Rule", "winterfell", "low", **{tech: ["T1059"]}),
    ]


def _intake_with_the_listed_techniques() -> ScriptedLLM:
    """The scripted team, except that the intake proposes the techniques the input lists."""
    team = scripted_team()
    inner = team._script
    assert callable(inner)

    def script(messages: list[Any], tools: list[dict[str, Any]]) -> LLMResponse:
        system, user = messages[0]["content"], messages[1]["content"]
        called = [
            c["function"]["name"]
            for m in messages
            if m["role"] == "assistant"
            for c in m.get("tool_calls", [])
        ]
        if system.startswith("You are the intake analyst") and "propose_hypothesis" not in called:
            found = re.search(r"named by the rules \(union, up to \d+\): ([^\n]+?)\.\n", user)
            ids = [t.strip() for t in found.group(1).split(",")] if found else []
            return call(
                "propose_hypothesis",
                statement="If the alerts describe real activity, zeek.connection shows the flow",
                technique_ids=ids,
                data_sources=["zeek.connection"],
                traffic={"direction": "north-south"},
            )
        return inner(messages, tools)

    return ScriptedLLM(script)


async def test_one_mission_per_incident_and_the_verdict_on_every_member(
    adeps: Deps, operation: Operation, tmp_path: Path
) -> None:
    await _two_family_alerts(adeps, tmp_path)
    adeps.llm = _intake_with_the_listed_techniques()
    adeps.settings.alerts.max_per_run = 1  # one INCIDENT mission, however many groups it covers
    run = await alert_queue.triage_next(adeps, operation, ANALYST, now=NOW)

    assert len(run.incidents) == 1 and run.day_used == 1
    [incident] = run.incidents
    assert incident.size == 2 and incident.entity == HOST
    assert incident.signatures == [LSASS, PS]  # best first: credential access outranks execution
    assert len(run.triaged) == 2 and {o.mission_id for o in run.triaged} == {incident.mission_id}
    assert {o.verdict for o in run.triaged} == {"true_positive"}
    # the other incidents were not reached: over the run budget
    assert {(s.signature, s.reason) for s in run.skipped} == {
        ("Other Host Rule", "run_budget"),
        ("ET TEST", "run_budget"),
    }

    async with adeps.sessions() as session:
        missions = list((await session.execute(select(MissionRow))).scalars())
        audit = list(
            (
                await session.execute(
                    select(AuditLogRow).where(AuditLogRow.action.like("alerts.triage.%"))
                )
            ).scalars()
        )
    assert len(missions) == 1
    mission = missions[0]
    assert mission.input_kind == "alert" and mission.title.startswith("Alert incident: ")
    text = mission.input_text
    assert LSASS in text and PS in text and "Other Host Rule" not in text
    assert f"host {HOST}" in text and "ONE question" in text
    assert "named by the rules (union, up to 2): T1003.001, T1059.001." in text
    assert "restricted to the alerts of host castelblack" in text.lower()

    groups = await _groups(adeps, operation)
    members = [groups[(LSASS, HOST)].props, groups[(PS, HOST)].props]
    assert {m.mission_id for m in members} == {str(mission.id)}
    assert {m.incident_id for m in members} == {incident.incident}
    assert {m.verdict_reason for m in members} == {incident.verdict_reason}
    assert all(m.state == "triaged" and m.triaged_at == NOW.isoformat() for m in members)
    assert groups[("Other Host Rule", "winterfell")].props.state == "new"
    # an audit row per group, start and finish, as for a single group
    for key in ((LSASS, HOST), (PS, HOST)):
        ref = f"alert_group:{groups[key].id}"
        rows = {r.action: r for r in audit if r.object_ref == ref}
        assert set(rows) == {"alerts.triage.start", "alerts.triage.finish"}
        assert rows["alerts.triage.finish"].detail == {
            "mission": str(mission.id), "verdict": "true_positive", "incident": incident.incident,
        }  # fmt: skip
        assert rows["alerts.triage.start"].detail["incident"] == incident.incident

    # the hypothesis carries the union of the rule techniques (two families: alert triage is
    # exempt from "one technique family per hypothesis")
    snapshot = await adeps.hunt.snapshot(mission.id)
    first = snapshot.of("hypothesis")[0]
    assert first.props["technique_ids"] == ["T1003.001", "T1059.001"]
    # the mission asked the model one question and was driven by the queue's actor
    assert mission.created_by == "system:alert-triage"


def test_the_incident_techniques_are_capped_at_six_best_tactics_first() -> None:
    tactics = {f"T10{i:02d}": ["discovery"] for i in range(5)}
    tactics.update({"T2001": ["credential-access"], "T2002": ["execution"], "T2003": ["impact"]})
    groups = [
        _group(signature="a", technique_ids=[*tactics][:5]),
        _group(signature="b", technique_ids=["T2002", "T2001", "T2003"]),
    ]
    got = alert_queue._incident_techniques(groups, tactics)
    assert len(got) == alert_queue.INCIDENT_TECHNIQUES == 6
    assert got[:2] == ["T2001", "T2003"] and got[2] == "T2002"  # 20, 20, then execution 10


# ------------------------------------------------------------------ labels, API, CLI


def test_the_verdict_labels_say_the_event_happened_not_that_it_matters() -> None:
    assert alert_queue.VERDICT_LABEL == {
        "true_positive": "event confirmed",
        "explained": "explained",
        "false_positive": "event not confirmed",
        "needs_review": "undecided",
    }


def test_the_cli_prints_the_labels_and_the_incident_missions(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from ogar.cli.main import _echo_queue

    outcome = alert_queue.GroupOutcome(
        group=str(uuid.uuid4()), ref="abcd1234", signature=LSASS, entity=HOST, state="triaged",
        verdict="true_positive", verdict_reason="dump seen", mission_id="m1",
    )  # fmt: skip
    incident = alert_queue.IncidentOutcome(
        incident="0123456789ab", size=2, entity=HOST, signatures=[LSASS, PS], groups=["abcd1234"],
        mission_id="m1", verdict="true_positive",
    )  # fmt: skip
    _echo_queue(
        alert_queue.QueueRun(
            triaged=[outcome], incidents=[incident], sieved=3, day_used=1, day_max=20
        )
    )
    out = capsys.readouterr().out
    assert "event confirmed: dump seen" in out and "true_positive" not in out
    assert "incident 0123456789ab: 2 group(s) on castelblack, one mission m1" in out
    assert "3 new group(s) left alone by the first sieve" in out
    assert "triaged 1 incident mission(s) (1 group(s)); 1/20" in out


async def test_api_counts_incidents_and_dispositions_and_lists_incidents(
    client: httpx.AsyncClient, adeps: Deps, operation: Operation
) -> None:
    await _sync(adeps, operation)
    base = f"/api/operations/{operation.id}"
    counts = (await client.get(f"{base}/alerts/counts")).json()
    assert counts["total"] == 4 and counts["by_state"]["new"] == 4
    assert counts["by_disposition"] == {
        "emulation": 0, "known_incident": 0, "expected": 0, "recurring": 0, "to_triage": 4,
    }  # fmt: skip
    assert counts["waiting"] == {"to_triage": 4, "sieved": 0}
    assert counts["incidents"] == {"total": 3, "to_triage": 3, "sieved": 0, "triaged": 0}
    assert counts["budget"]["max_per_run"] == 3 and counts["budget"]["day_used"] == 0

    incidents = (await client.get(f"{base}/alerts/incidents")).json()
    assert [i["size"] for i in incidents] == [1, 2, 1]  # winterfell (125), castelblack (95), ET
    first = incidents[1]
    assert first["entity"] == HOST and first["bucket"] == "to_triage" and first["score"] == 95
    assert first["signatures"] == [LSASS, PS] and first["disposition"] == "to_triage"
    assert {m["signature"] for m in first["members"]} == {LSASS, PS}
    assert first["first_seen"] == ts(10) and first["last_seen"] == ts(13)
    assert {m["incident"]["id"] for m in first["members"]} == {first["id"]}

    rows = (await client.get(f"{base}/alerts")).json()
    top = rows[0]
    assert top["pretriage"]["disposition"] == "to_triage" and top["pretriage"]["score"] == 125
    assert [r["code"] for r in top["pretriage"]["reasons"]] == ["severity", "tactic", "novelty"]
    assert top["incident"]["size"] == 1 and top["assessment"] is None and top["review"] is None
    assert top["hours_active"] is None and top["related"] == []
    assert (
        len((await client.get(f"{base}/alerts", params={"disposition": "recurring"})).json()) == 0
    )
    assert (
        len((await client.get(f"{base}/alerts", params={"disposition": "to_triage"})).json()) == 4
    )
    bad = await client.get(f"{base}/alerts", params={"disposition": "nope"})
    assert bad.status_code == 422


async def test_api_marks_sieved_incidents_and_triaged_ones_in_buckets(
    client: httpx.AsyncClient, adeps: Deps, operation: Operation
) -> None:
    await _fact(adeps, HOST, ["T1059"])  # castelblack is expected
    await _sync(adeps, operation)
    groups = await _groups(adeps, operation)
    await _mark_triaged(adeps, groups[(LSASS, "winterfell")], at=NOW)
    base = f"/api/operations/{operation.id}"
    counts = (await client.get(f"{base}/alerts/counts")).json()
    assert counts["waiting"] == {"to_triage": 1, "sieved": 2}
    assert counts["incidents"] == {"total": 3, "to_triage": 1, "sieved": 1, "triaged": 1}
    assert counts["by_disposition"]["expected"] == 2
    incidents = (await client.get(f"{base}/alerts/incidents")).json()
    assert [i["bucket"] for i in incidents] == ["to_triage", "sieved", "triaged"]
    assert incidents[1]["disposition"] == "expected"
    order = [
        r["signature"] + "@" + r["entity"] for r in (await client.get(f"{base}/alerts")).json()
    ]
    assert order[0] == "ET TEST@10.0.0.5" and order[-1] == f"{LSASS}@winterfell"


async def test_the_triage_job_takes_an_incident_and_lists_the_incidents_triaged(
    client: httpx.AsyncClient, adeps: Deps, operation: Operation
) -> None:
    adeps.llm = scripted_team()
    await _sync(adeps, operation)
    base = f"/api/operations/{operation.id}"
    incident = next(
        i for i in (await client.get(f"{base}/alerts/incidents")).json() if i["size"] == 2
    )
    both = await client.post(
        f"{base}/jobs",
        json={"kind": "alert_triage", "incident": incident["id"], "group": "abcd1234"},
    )
    refused = await _wait_job(client, both.json()["id"])
    assert refused["status"] == "failed" and "either a group or an incident" in refused["error"]
    assert (
        await client.post(f"{base}/jobs", json={"kind": "alert_triage", "incident": "zz"})
    ).status_code == 422
    job = await client.post(
        f"{base}/jobs", json={"kind": "alert_triage", "incident": incident["id"][:8]}
    )
    done = await _wait_job(client, job.json()["id"])
    assert done["status"] == "done", done
    result = done["result"]
    assert [i["size"] for i in result["incidents"]] == [2] and len(result["triaged"]) == 2
    assert result["incidents"][0]["incident"] == incident["id"]
    assert result["sync"] is None and result["day_used"] == 1


async def _wait_job(client: httpx.AsyncClient, job_id: str) -> dict[str, Any]:
    import asyncio

    for _ in range(600):
        job = (await client.get(f"/api/jobs/{job_id}")).json()
        if job["status"] != "running":
            return job  # type: ignore[no-any-return]
        await asyncio.sleep(0.01)
    raise AssertionError("job did not finish")


async def test_the_second_axis_assessment_and_review_are_read_at_view_time(
    client: httpx.AsyncClient, adeps: Deps, operation: Operation
) -> None:
    adeps.llm = scripted_team()
    await _sync(adeps, operation)
    rec = (await _groups(adeps, operation))[(LSASS, HOST)]
    outcome = await alert_queue.triage_group(adeps, operation, rec, ANALYST, now=NOW)
    assert outcome.verdict == "true_positive"
    base = f"/api/operations/{operation.id}"

    def row(rows: list[dict[str, Any]]) -> dict[str, Any]:
        return next(r for r in rows if r["signature"] == LSASS and r["entity"] == HOST)

    # event confirmed, nobody has rated it: unassessed, no review
    got = row((await client.get(f"{base}/alerts")).json())
    assert got["verdict"] == "true_positive" and got["assessment"] == "unassessed"
    assert got["review"] is None
    # a group with no verdict has neither axis
    untouched = next(r for r in (await client.get(f"{base}/alerts")).json() if r["state"] == "new")
    assert untouched["assessment"] is None and untouched["review"] is None

    snapshot = await adeps.hunt.snapshot(uuid.UUID(outcome.mission_id or ""))
    finding = snapshot.of("finding")[0]
    await adeps.reviews.review_finding(
        operation, str(finding.id).replace("-", "")[:8],
        verdict="benign", reason="expected admin script", actor=JAN,
    )  # fmt: skip
    got = row((await client.get(f"{base}/alerts")).json())
    assert got["verdict"] == "true_positive"  # the stored verdict does not move
    assert got["assessment"] == "explained"
    assert got["review"]["verdict"] == "benign" and got["review"]["reviewer"] == "human:jkowalski"
    await adeps.reviews.review_finding(
        operation, str(finding.id).replace("-", "")[:8],
        verdict="confirmed", reason="not ours", actor=JAN,
    )  # fmt: skip
    got = row((await client.get(f"{base}/alerts")).json())
    assert got["assessment"] == "malicious" and got["review"]["verdict"] == "confirmed"


async def test_inherited_verdicts_across_operations_still_work_per_group(
    adeps: Deps, operation: Operation, sessions: Any
) -> None:
    from tests.unit.test_alert_queue import _sibling_operation

    await _sync(adeps, operation)
    groups = await _groups(adeps, operation)
    await _mark_triaged(adeps, groups[(LSASS, HOST)], at=NOW)
    other = await _sibling_operation(sessions, operation)
    result = await alert_queue.sync(adeps, other, ANALYST, now=NOW + timedelta(hours=2))
    assert result.inherited == 1
    mine = await _groups(adeps, other)
    assert mine[(LSASS, HOST)].props.state == "triaged"
    assert mine[(LSASS, HOST)].props.inherited_from is not None
    # the inherited group still gets a disposition for display, and its incident neighbour is a
    # known incident (it shares an incident with a group that has a verdict here)
    assert mine[(LSASS, HOST)].props.pretriage is not None
    assert mine[(PS, HOST)].props.pretriage is not None
    assert mine[(PS, HOST)].props.pretriage.disposition == "known_incident"
