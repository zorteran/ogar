"""The standing alert-triage queue: groups, sync, budgets, verdicts, lease, API and CLI."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from ogar.agents.deps import Deps
from ogar.agents.engine import MissionRun
from ogar.api import jobs
from ogar.api.app import app
from ogar.attack.stix_loader import load_bundle
from ogar.backends.memory import MemorySiemBackend
from ogar.config import Settings
from ogar.db.models import ActionRequestRow, AuditLogRow, MissionRow, QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.discovery.job import run_discovery
from ogar.domain.models import SYSTEM, Operation
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.graphs import store
from ogar.graphs.kinds import AlertGroup, Graph
from ogar.hunt import alert_queue
from ogar.hunt.alert_queue import ALERT_TRIAGE, GroupOutcome, GroupRecord
from ogar.hunt.lease import queue_lease
from ogar.hunt.service import HuntService
from ogar.llm.client import ScriptedLLM
from ogar.services import auth
from ogar.services.query import QueryService
from tests.conftest import ANALYST, T0, sample_indices, ts
from tests.helpers import BUNDLE, beacon_docs, scripted_team

LSASS = "LSASS Memory Dump Creation"
PS = "Suspicious PowerShell Command"
NOW = T0 + timedelta(days=1)


def _alert(minute: int, rule: str, host: str, severity: str, **extra: Any) -> dict[str, Any]:
    return {
        "@timestamp": ts(minute),
        "event.dataset": "security.alerts",
        "kibana.alert.rule.name": rule,
        "kibana.alert.severity": severity,
        "kibana.alert.rule.threat.technique.id": ["T1059", "T1059.001", "T9999"],
        "host.name": host,
        "user.name": "eddard.stark",
        "process.name": "rundll32.exe",
        **extra,
    }


def _alerts() -> list[dict[str, Any]]:
    return [
        _alert(10, LSASS, "castelblack", "high"),
        _alert(11, LSASS, "castelblack", "high"),
        _alert(12, LSASS, "winterfell", "critical"),
        _alert(13, PS, "castelblack", "medium"),
    ]


@pytest.fixture
async def adeps(sessions: SessionFactory, operation: Operation, tmp_path: Path) -> Deps:
    """Agent dependencies on a backend that holds alerts next to the usual telemetry."""
    indices = sample_indices()
    indices["logs-zeek.connection-default"] += beacon_docs()
    indices["logs-alerts-default"] = _alerts()
    backend = MemorySiemBackend(indices)
    async with sessions() as session, session.begin():
        await load_bundle(session, BUNDLE, classification="JAWNE", actor=SYSTEM)
    await run_discovery(sessions, backend, operation, actor=SYSTEM)
    settings = Settings(language="en", api={"auth": "none"})
    settings.engine.planner_debounce_s = 0.0
    deps = Deps(
        settings=settings,
        sessions=sessions,
        llm=ScriptedLLM([]),
        hunt=HuntService(sessions),
        query=QueryService(sessions, backend, FilesystemEvidenceStore(tmp_path / "ev")),
    )
    deps.alert_docs = indices["logs-alerts-default"]  # type: ignore[attr-defined]
    return deps


def _docs(deps: Deps) -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = deps.alert_docs  # type: ignore[attr-defined]
    return docs


def _by_ref(groups: list[GroupRecord]) -> dict[tuple[str, str], GroupRecord]:
    return {(g.props.signature, g.props.entity): g for g in groups}


async def _groups(deps: Deps, op: Operation, **kw: Any) -> dict[tuple[str, str], GroupRecord]:
    return _by_ref(await alert_queue.list_groups(deps.sessions, op, **kw))


async def _mark_triaged(deps: Deps, rec: GroupRecord, *, at: Any) -> None:
    await alert_queue._patch(
        deps,
        rec.id,
        state="triaged",
        verdict="false_positive",
        triaged_at=at.isoformat(),
        triaged_last_seen=rec.props.last_seen,
    )


# ------------------------------------------------------------------ sync


async def test_sync_makes_one_group_per_signature_and_host_and_is_idempotent(
    adeps: Deps, operation: Operation
) -> None:
    result = await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    assert (result.groups, result.new, result.updated, result.reopened) == (4, 4, 0, 0)
    assert result.queries <= 3 and not result.errors

    groups = await _groups(adeps, operation)
    lsass = groups[(LSASS, "castelblack")].props
    assert lsass.kind == "detection_engine" and lsass.entity_kind == "host"
    assert lsass.count == 2 and lsass.severity == "high" and lsass.state == "new"
    # the rule's techniques, checked against the local ATT&CK bundle: the unknown one is dropped
    assert lsass.technique_ids == ["T1059", "T1059.001"]
    assert lsass.first_seen == ts(10) and lsass.last_seen == ts(11)
    assert lsass.ledger_id and lsass.mission_id is None and lsass.verdict is None
    assert groups[(LSASS, "winterfell")].props.severity == "critical"
    # sensor alerts have no host: the source address is the entity, no severity
    sensor = groups[("ET TEST", "10.0.0.5")].props
    assert sensor.kind == "sensor" and sensor.entity_kind == "ip" and sensor.count == 3
    assert sensor.severity == "unknown" and sensor.technique_ids == []

    again = await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    assert (again.groups, again.new, again.updated, again.reopened) == (4, 0, 0, 0)
    assert len(await _groups(adeps, operation)) == 4
    assert {g.id for g in (await _groups(adeps, operation)).values()} == {
        g.id for g in groups.values()
    }

    async with adeps.sessions() as session:
        audit = (
            await session.execute(select(AuditLogRow).where(AuditLogRow.action == "alerts.sync"))
        ).scalars()
        rows = list(audit)
    assert len(rows) == 2 and rows[0].detail["new"] == 4 and rows[0].detail["groups"] == 4


async def test_sync_updates_counts_and_a_group_without_host_uses_the_dash(
    adeps: Deps, operation: Operation
) -> None:
    await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    _docs(adeps).append(_alert(20, LSASS, "castelblack", "high"))
    _docs(adeps).append({**_alert(21, "No Host Rule", "x", "low"), "host.name": None})
    result = await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    assert (result.new, result.updated, result.reopened) == (1, 1, 0)
    groups = await _groups(adeps, operation)
    assert groups[(LSASS, "castelblack")].props.count == 3
    assert groups[(LSASS, "castelblack")].props.last_seen == ts(20)
    assert groups[("No Host Rule", "-")].props.entity_kind == "none"


async def test_triaged_group_reopens_only_with_newer_alerts_after_the_cooldown(
    adeps: Deps, operation: Operation
) -> None:
    await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    groups = await _groups(adeps, operation)
    for key in ((LSASS, "castelblack"), (LSASS, "winterfell")):
        await _mark_triaged(adeps, groups[key], at=NOW)
    _docs(adeps).append(_alert(30, LSASS, "castelblack", "high"))  # news for one of them only

    soon = await alert_queue.sync(adeps, operation, ANALYST, now=NOW + timedelta(hours=1))
    assert soon.reopened == 0  # newer alerts, but the cooldown (24 h) has not passed
    assert (await _groups(adeps, operation))[(LSASS, "castelblack")].props.state == "triaged"

    later = await alert_queue.sync(adeps, operation, ANALYST, now=NOW + timedelta(hours=25))
    assert later.reopened == 1  # only the group with newer alerts
    after = await _groups(adeps, operation)
    assert after[(LSASS, "castelblack")].props.state == "new"
    assert after[(LSASS, "winterfell")].props.state == "triaged"


# ------------------------------------------------------------------ list order, inheritance, related


async def _sibling_operation(
    sessions: SessionFactory, operation: Operation, name: str = "op-sibling", env: str = "default"
) -> Operation:
    """A second operation on the same SIEM scope (and, by default, the same environment)."""
    from ogar.db.models import OperationRow

    op = operation.model_copy(update={"id": uuid.uuid4(), "name": name, "environment": env})
    async with sessions() as session, session.begin():
        session.add(
            OperationRow(
                id=op.id,
                name=op.name,
                phase=op.phase.value,
                classification=op.classification,
                scope=op.scope.model_dump(mode="json"),
                environment=env,
            )
        )
    return op


async def test_list_order_open_states_then_severity_then_recency(
    adeps: Deps, operation: Operation
) -> None:
    await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    groups = await _groups(adeps, operation)
    # the critical one is done: it drops below every group that still needs attention
    await _mark_triaged(adeps, groups[(LSASS, "winterfell")], at=NOW)
    ordered = [
        (g.props.signature, g.props.entity)
        for g in await alert_queue.list_groups(adeps.sessions, operation)
    ]
    assert ordered == [
        (LSASS, "castelblack"),
        (PS, "castelblack"),
        ("ET TEST", "10.0.0.5"),
        (LSASS, "winterfell"),
    ]
    # the limit is applied after ordering
    top = await alert_queue.list_groups(adeps.sessions, operation, limit=1)
    assert [g.props.signature for g in top] == [LSASS]
    assert [g.props.state for g in top] == ["new"]


async def test_related_groups_share_a_host_and_overlap_in_time(
    adeps: Deps, operation: Operation
) -> None:
    await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    everything = await alert_queue.list_groups(adeps.sessions, operation)
    views = await alert_queue.group_views(adeps.sessions, everything[:1], universe=everything)
    by = {(v["signature"], v["entity"]): v for v in views}
    assert set(by) <= {(g.props.signature, g.props.entity) for g in everything}
    full = {
        (v["signature"], v["entity"]): v
        for v in await alert_queue.group_views(adeps.sessions, everything)
    }
    # LSASS (min 10-11) and PS (min 13) on castelblack: within the 5-minute slack
    assert [r["signature"] for r in full[(LSASS, "castelblack")]["related"]] == [PS]
    assert set(full[(LSASS, "castelblack")]["related"][0]) == {
        "id",
        "ref",
        "signature",
        "severity",
        "state",
        "verdict",
    }
    assert full[(LSASS, "winterfell")]["related"] == []
    assert full[("ET TEST", "10.0.0.5")]["related"] == []
    # a group is never its own relative, and the slack is bounded
    _docs(adeps).append(_alert(40, "Late Rule", "castelblack", "low"))
    await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    again = await alert_queue.list_groups(adeps.sessions, operation)
    rel = alert_queue.related_groups(again)
    late = next(g for g in again if g.props.signature == "Late Rule")
    assert late.id not in rel


async def test_triage_gets_the_related_true_positive_as_a_fact_not_a_verdict(
    adeps: Deps, operation: Operation
) -> None:
    await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    groups = await _groups(adeps, operation)
    lsass, ps = groups[(LSASS, "castelblack")], groups[(PS, "castelblack")]
    assert await alert_queue._related_note(adeps, operation, ps.id, NOW) == ""
    await alert_queue._patch(
        adeps,
        lsass.id,
        state="triaged",
        verdict="true_positive",
        verdict_reason="dump of lsass by rundll32 " + "x" * 400,
        mission_id="m-1",
        triaged_at=NOW.isoformat(),
        triaged_last_seen=lsass.props.last_seen,
    )
    note = await alert_queue._related_note(adeps, operation, ps.id, NOW + timedelta(hours=1))
    assert f"Related alert group {LSASS} on the same host and time window" in note
    assert "triaged as 'event confirmed' in mission m-1: dump of lsass" in note
    assert len(note.split(": ", 1)[1]) <= 300
    # older than retriage_hours: no longer news
    assert await alert_queue._related_note(adeps, operation, ps.id, NOW + timedelta(hours=30)) == ""
    # the verdict itself is never copied
    assert (await _groups(adeps, operation))[(PS, "castelblack")].props.verdict is None


async def test_a_new_group_inherits_a_verdict_nobody_has_outdated(
    adeps: Deps, operation: Operation, sessions: SessionFactory
) -> None:
    await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    groups = await _groups(adeps, operation)
    done = groups[(LSASS, "castelblack")]
    await alert_queue._patch(
        adeps,
        done.id,
        state="triaged",
        verdict="true_positive",
        verdict_reason="real dump",
        mission_id="m-9",
        triaged_at=NOW.isoformat(),
        triaged_last_seen=done.props.last_seen,
    )
    other = await _sibling_operation(sessions, operation)
    result = await alert_queue.sync(adeps, other, ANALYST, now=NOW + timedelta(hours=2))
    assert (result.new, result.inherited) == (4, 1)
    mine = (await _groups(adeps, other))[(LSASS, "castelblack")].props
    assert (mine.state, mine.verdict, mine.verdict_reason) == (
        "triaged",
        "true_positive",
        "real dump",
    )
    assert mine.mission_id is None
    assert mine.inherited_from == {
        "operation": operation.name,
        "mission_id": "m-9",
        "triaged_at": NOW.isoformat(),
    }
    others = await _groups(adeps, other)
    assert others[(PS, "castelblack")].props.state == "new"
    assert others[(PS, "castelblack")].props.inherited_from is None
    # an inherited verdict costs no budget
    assert await alert_queue._day_used(adeps, other, NOW + timedelta(hours=2)) == 0
    # a different environment never inherits
    foreign = await _sibling_operation(sessions, operation, name="op-foreign", env="other")
    async with sessions() as session:
        assert await alert_queue._inheritable(session, foreign) == {}
        assert len(await alert_queue._inheritable(session, other)) == 1


async def test_newer_alerts_since_the_verdict_keep_the_group_new(
    adeps: Deps, operation: Operation, sessions: SessionFactory
) -> None:
    await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    done = (await _groups(adeps, operation))[(LSASS, "castelblack")]
    await _mark_triaged(adeps, done, at=NOW)
    _docs(adeps).append(_alert(30, LSASS, "castelblack", "high"))  # after the verdict
    other = await _sibling_operation(sessions, operation)
    result = await alert_queue.sync(adeps, other, ANALYST, now=NOW + timedelta(hours=2))
    assert result.inherited == 0
    mine = (await _groups(adeps, other))[(LSASS, "castelblack")].props
    assert (mine.state, mine.verdict, mine.inherited_from) == ("new", None, None)


# ------------------------------------------------------------------ queue order and budgets


@pytest.fixture
def fake_triage(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """Replace the mission with a marker so the queue's own logic can be asserted. The queue
    runs one mission per alert incident, so the fake records one batch (``sig@entity`` of every
    member, best first) per call and gives the batch one mission id."""
    batches: list[list[str]] = []

    async def fake(
        deps: Deps, op: Operation, group_ids: list[uuid.UUID], actor: Any, now: Any
    ) -> list[GroupOutcome]:
        assert actor == ALERT_TRIAGE
        batch: list[str] = []
        outcomes: list[GroupOutcome] = []
        mission = str(uuid.uuid4())
        for group_id in group_ids:
            async with deps.sessions() as session:
                row = await store.get_node(session, group_id)
            assert row is not None
            props = AlertGroup.model_validate(row.props)
            batch.append(f"{props.signature}@{props.entity}")
            props = await alert_queue._patch(
                deps,
                group_id,
                state="triaged",
                verdict="needs_review",
                mission_id=mission,
                triaged_at=(now or NOW).isoformat(),
                triaged_last_seen=props.last_seen,
            )
            outcomes.append(alert_queue._outcome(group_id, props))
        batches.append(batch)
        return outcomes

    monkeypatch.setattr(alert_queue, "_triage_members", fake)
    return batches


async def test_queue_takes_the_most_urgent_incidents_within_the_run_budget(
    adeps: Deps, operation: Operation, fake_triage: list[list[str]]
) -> None:
    adeps.settings.alerts.max_per_run = 2
    run = await alert_queue.triage_next(adeps, operation, ANALYST, now=NOW)
    # three incidents: winterfell (critical), castelblack (LSASS + PowerShell start 3 minutes
    # apart: one incident, one mission), the sensor alert (unknown severity, lowest score)
    assert fake_triage == [
        [f"{LSASS}@winterfell"],
        [f"{LSASS}@castelblack", f"{PS}@castelblack"],
    ]
    assert [(s.signature, s.reason) for s in run.skipped] == [("ET TEST", "run_budget")]
    assert run.sync is not None and run.sync.new == 4 and run.day_used == 2 and not run.busy
    assert [i.size for i in run.incidents] == [1, 2] and len(run.triaged) == 3
    # next call: only the remaining incident
    fake_triage.clear()
    await alert_queue.triage_next(adeps, operation, ANALYST, now=NOW)
    assert fake_triage == [["ET TEST@10.0.0.5"]]

    fake_triage.clear()
    await alert_queue.triage_next(adeps, operation, ANALYST, now=NOW)
    assert fake_triage == []  # nothing new: nothing more triaged


async def test_limit_can_only_lower_the_budget_and_min_severity_skips_but_unknown_runs(
    adeps: Deps, operation: Operation, fake_triage: list[list[str]]
) -> None:
    adeps.settings.alerts.min_severity = "high"
    run = await alert_queue.triage_next(adeps, operation, ANALYST, limit=1, now=NOW)
    assert fake_triage == [[f"{LSASS}@winterfell"]]
    reasons = {(s.signature, s.entity): s.reason for s in run.skipped}
    assert reasons[(PS, "castelblack")] == "severity"
    assert reasons[(LSASS, "castelblack")] == "run_budget"

    fake_triage.clear()
    await alert_queue.triage_next(adeps, operation, ANALYST, limit=10, now=NOW)
    # the high one (the medium one of its incident stays out of the mission), then the
    # unknown-severity sensor alert
    assert fake_triage == [[f"{LSASS}@castelblack"], ["ET TEST@10.0.0.5"]]
    assert (await _groups(adeps, operation))[(PS, "castelblack")].props.state == "new"


async def test_daily_budget_counts_incident_missions_started_in_the_last_24_hours(
    adeps: Deps, operation: Operation, fake_triage: list[list[str]]
) -> None:
    adeps.settings.alerts.max_per_run = 10
    adeps.settings.alerts.max_per_day = 2
    run = await alert_queue.triage_next(adeps, operation, ANALYST, now=NOW)
    # winterfell and the castelblack incident (two groups, ONE mission): two missions
    assert len(fake_triage) == 2 and run.day_used == 2
    assert [(s.signature, s.reason) for s in run.skipped] == [("ET TEST", "day_budget")]

    fake_triage.clear()
    same_day = await alert_queue.triage_next(
        adeps, operation, ANALYST, now=NOW + timedelta(hours=2)
    )
    assert fake_triage == [] and {s.reason for s in same_day.skipped} == {"day_budget"}
    next_day = await alert_queue.triage_next(
        adeps, operation, ANALYST, now=NOW + timedelta(hours=25)
    )
    assert fake_triage == [["ET TEST@10.0.0.5"]] and next_day.day_used == 1


# ------------------------------------------------------------------ verdicts


def _h(status: str, reason: str | None = "because") -> dict[str, Any]:
    return {"status": status, "conclusion_reason": reason}


def test_verdict_is_decided_by_code_from_the_hypotheses() -> None:
    assert alert_queue.decide([_h("refuted"), _h("supported", "dump seen")]) == (
        "true_positive",
        "dump seen",
    )
    assert alert_queue.decide([_h("refuted", "benign admin task")]) == (
        "false_positive",
        "benign admin task",
    )
    assert alert_queue.decide([_h("refuted"), _h("inconclusive", "no data")]) == (
        "needs_review",
        "no data",
    )
    # all refuted but the mission was cut short or had errors: not a verdict to trust
    assert alert_queue.decide([_h("refuted")], forced_close=True)[0] == "needs_review"
    assert alert_queue.decide([_h("refuted")], errors=["worker failed"]) == (
        "needs_review",
        "worker failed",
    )
    assert alert_queue.decide([])[0] == "needs_review"
    assert alert_queue.decide([_h("testing", None)])[0] == "needs_review"
    long = alert_queue.decide([_h("supported", "x" * 1000)])[1]
    assert len(long) <= alert_queue.MAX_REASON_CHARS


async def _one_group(deps: Deps, op: Operation, signature: str, entity: str) -> GroupRecord:
    await alert_queue.sync(deps, op, ANALYST, now=NOW)
    return (await _groups(deps, op))[(signature, entity)]


async def test_triage_group_runs_a_mission_on_this_hosts_alerts_only(
    adeps: Deps, operation: Operation
) -> None:
    adeps.llm = scripted_team()
    rec = await _one_group(adeps, operation, LSASS, "castelblack")
    outcome = await alert_queue.triage_group(adeps, operation, rec, ANALYST, now=NOW)

    assert outcome.state == "triaged" and outcome.verdict == "true_positive"
    assert outcome.verdict_reason is not None and outcome.mission_id
    assert outcome.verdict_reason.startswith("finding recorded")
    assert "Searched hosts:" in outcome.verdict_reason
    mission = await adeps.hunt.get_mission(uuid.UUID(outcome.mission_id))
    assert mission.input_kind == "alert" and mission.created_by == str(ANALYST)
    assert mission.title == f"Alert: {LSASS} @ castelblack" and mission.status == "closed"
    # the facts are this host's: two alerts, not the third one of winterfell or the other rule
    assert "Alerts in the operation window: 2" in mission.input_text
    assert "Hosts: castelblack x2" in mission.input_text
    assert "winterfell" not in mission.input_text and "PowerShell" not in mission.input_text
    assert "Restricted to the alerts of host castelblack" in mission.input_text

    group = (await _groups(adeps, operation))[(LSASS, "castelblack")].props
    assert group.state == "triaged" and group.verdict == "true_positive"
    assert group.mission_id == outcome.mission_id and group.error is None
    assert group.triaged_at == NOW.isoformat() and group.triaged_last_seen == group.last_seen

    async with adeps.sessions() as session:
        audit = {
            r.action: r
            for r in (
                await session.execute(
                    select(AuditLogRow).where(AuditLogRow.action.like("alerts.%"))
                )
            ).scalars()
        }
    start, finish = audit["alerts.triage.start"], audit["alerts.triage.finish"]
    assert start.object_ref == finish.object_ref == f"alert_group:{rec.id}"
    assert start.detail["mission"] == outcome.mission_id
    assert finish.detail == {"mission": outcome.mission_id, "verdict": "true_positive"}
    assert finish.actor_id == ANALYST.id


async def test_the_queue_runs_missions_as_the_alert_triage_actor_and_only_reads_the_siem(
    adeps: Deps, operation: Operation
) -> None:
    adeps.llm = scripted_team()
    adeps.settings.alerts.max_per_run = 1
    run = await alert_queue.triage_next(adeps, operation, ANALYST, now=NOW)
    assert len(run.triaged) == 1 and run.triaged[0].signature == LSASS
    assert run.triaged[0].entity == "winterfell"
    mission = await adeps.hunt.get_mission(uuid.UUID(run.triaged[0].mission_id or ""))
    assert mission.created_by == "system:alert-triage"

    async with adeps.sessions() as session:
        ledger = list((await session.execute(select(QueryLedgerRow))).scalars())
        actions = list((await session.execute(select(ActionRequestRow))).scalars())
    # every query is a read: ES|QL starting at FROM (discovery's probes are field-caps reads)
    esql = [r for r in ledger if r.language == "esql"]
    assert esql and {r.language for r in ledger} <= {"esql", "discovery"}
    assert all(r.query_text.lstrip().upper().startswith("FROM") for r in esql)
    assert not actions  # no write was even requested
    syncs = [r for r in esql if "STATS" in r.query_text and "last_seen" in r.query_text]
    assert 1 <= len(syncs) <= 3 and all(r.actor == str(ANALYST) for r in syncs)


async def test_a_crashing_triage_ends_failed_never_triaging(
    adeps: Deps, operation: Operation, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def boom(*_: Any, **__: Any) -> None:
        raise RuntimeError("model endpoint down " + "x" * 600)

    monkeypatch.setattr(alert_queue.roles, "run_intake", boom)
    rec = await _one_group(adeps, operation, LSASS, "castelblack")
    outcome = await alert_queue.triage_group(adeps, operation, rec, ANALYST, now=NOW)
    assert outcome.state == "failed" and outcome.verdict is None
    group = (await _groups(adeps, operation))[(LSASS, "castelblack")].props
    assert group.state == "failed" and group.error
    assert group.error.startswith("RuntimeError: model endpoint down")
    assert len(group.error) <= alert_queue.MAX_ERROR_CHARS
    assert group.mission_id and group.triaged_at == NOW.isoformat()
    mission = await adeps.hunt.get_mission(uuid.UUID(group.mission_id))
    assert mission.status == "failed"
    async with adeps.sessions() as session:
        finish = (
            await session.execute(
                select(AuditLogRow).where(AuditLogRow.action == "alerts.triage.finish")
            )
        ).scalar_one()
    assert finish.outcome == "failed"

    # after the cooldown the failed group is tried again, with or without news
    await alert_queue.sync(adeps, operation, ANALYST, now=NOW + timedelta(hours=1))
    assert (await _groups(adeps, operation))[(LSASS, "castelblack")].props.state == "failed"
    later = await alert_queue.sync(adeps, operation, ANALYST, now=NOW + timedelta(hours=25))
    assert later.reopened >= 1
    assert (await _groups(adeps, operation))[(LSASS, "castelblack")].props.state == "new"


async def test_an_inconclusive_mission_needs_review(
    adeps: Deps, operation: Operation, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def nothing(*_: Any, **__: Any) -> None:
        return None

    async def cut_short(deps: Deps, op: Operation, mission_id: uuid.UUID) -> MissionRun:
        return MissionRun(mission_id=mission_id, forced_close=True)

    monkeypatch.setattr(alert_queue.roles, "run_intake", nothing)
    monkeypatch.setattr(alert_queue, "run_mission", cut_short)
    monkeypatch.setattr(alert_queue, "build_report", nothing)
    rec = await _one_group(adeps, operation, PS, "castelblack")
    outcome = await alert_queue.triage_group(adeps, operation, rec, ANALYST, now=NOW)
    assert outcome.state == "triaged" and outcome.verdict == "needs_review"
    assert "closed by the engine" in (outcome.verdict_reason or "")


async def test_a_stale_triaging_group_is_failed_by_the_next_run(
    adeps: Deps, operation: Operation
) -> None:
    rec = await _one_group(adeps, operation, PS, "castelblack")
    await alert_queue._patch(adeps, rec.id, state="triaging", mission_id=str(uuid.uuid4()))
    await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    group = (await _groups(adeps, operation))[(PS, "castelblack")].props
    assert group.state == "failed" and "interrupted" in (group.error or "")


async def test_a_stale_group_takes_its_dead_mission_with_it(
    adeps: Deps, operation: Operation
) -> None:
    rec = await _one_group(adeps, operation, PS, "castelblack")
    mission = await adeps.hunt.create_mission(operation, title="t", input_text="x", actor=ANALYST)
    await adeps.hunt.set_status(mission.id, "running")
    await alert_queue._patch(adeps, rec.id, state="triaging", mission_id=str(mission.id))
    await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    group = (await _groups(adeps, operation))[(PS, "castelblack")].props
    assert group.state == "failed" and "interrupted" in (group.error or "")
    assert (await adeps.hunt.get_mission(mission.id)).status == "failed"  # not "running" forever


async def test_a_group_whose_mission_is_still_driven_stays_triaging(
    adeps: Deps, operation: Operation
) -> None:
    from ogar.hunt.lease import mission_lease

    rec = await _one_group(adeps, operation, PS, "castelblack")
    mission = await adeps.hunt.create_mission(operation, title="t", input_text="x", actor=ANALYST)
    await adeps.hunt.set_status(mission.id, "running")
    await alert_queue._patch(adeps, rec.id, state="triaging", mission_id=str(mission.id))
    async with mission_lease(adeps.sessions, mission.id):
        await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    group = (await _groups(adeps, operation))[(PS, "castelblack")].props
    assert group.state == "triaging"
    assert (await adeps.hunt.get_mission(mission.id)).status == "running"


async def test_startup_recovery_fails_the_mission_and_its_group_so_it_can_be_retriaged(
    adeps: Deps, operation: Operation
) -> None:
    from ogar.hunt.recovery import recover_interrupted

    rec = await _one_group(adeps, operation, PS, "castelblack")
    mission = await adeps.hunt.create_mission(operation, title="t", input_text="x", actor=ANALYST)
    await adeps.hunt.set_status(mission.id, "running")
    await alert_queue._patch(adeps, rec.id, state="triaging", mission_id=str(mission.id))
    done = await recover_interrupted(adeps)
    assert [r.mission_id for r in done] == [mission.id]
    group = (await _groups(adeps, operation))[(PS, "castelblack")].props
    assert group.state == "failed" and group.error == "interrupted: server restarted"
    assert (await adeps.hunt.get_mission(mission.id)).status == "failed"


# ------------------------------------------------------------------ lease


async def test_a_second_queue_run_is_busy_and_triages_nothing(
    adeps: Deps, operation: Operation, fake_triage: list[list[str]]
) -> None:
    async with queue_lease(adeps.sessions, operation.id):
        busy = await alert_queue.triage_next(adeps, operation, ANALYST, now=NOW)
        assert busy.busy and busy.sync is None and busy.triaged == []
        assert (await alert_queue.sync(adeps, operation, ANALYST, now=NOW)).busy
        rec_busy = await alert_queue.triage_one(
            adeps, operation, (await _any_ref(adeps, operation)), ANALYST
        )
        assert rec_busy.busy
    assert fake_triage == [] and len(await alert_queue.list_groups(adeps.sessions, operation)) == 1
    ok = await alert_queue.triage_next(adeps, operation, ANALYST, now=NOW)  # lease released
    assert not ok.busy and fake_triage


async def _any_ref(deps: Deps, op: Operation) -> str:
    # the lease is held by the caller, so this seeds a group directly instead of syncing
    async with deps.sessions() as session, session.begin():
        node = await store.upsert_node(
            session,
            graph=Graph.ENV,
            scope=str(op.id),
            kind="alert_group",
            props=AlertGroup(
                signature="x",
                kind="sensor",
                entity="-",
                entity_kind="none",
                count=1,
                first_seen=NOW.isoformat(),
                last_seen=NOW.isoformat(),
            ),
            classification="JAWNE",
            actor=ANALYST,
        )
    return node.hex[:8]


async def test_overlapping_queue_runs_triage_each_group_once(
    adeps: Deps, operation: Operation, fake_triage: list[list[str]]
) -> None:
    adeps.settings.alerts.max_per_run = 10
    first, second = await asyncio.gather(
        alert_queue.triage_next(adeps, operation, ANALYST, now=NOW),
        alert_queue.triage_next(adeps, operation, ANALYST, now=NOW),
    )
    flat = [g for batch in fake_triage for g in batch]
    assert sorted([first.busy, second.busy]) == [False, True] or len(set(flat)) == len(flat)
    assert len(flat) == len(set(flat)) == 4


# ------------------------------------------------------------------ API


@pytest.fixture
async def client(adeps: Deps) -> AsyncIterator[httpx.AsyncClient]:
    app.state.deps = adeps
    app.state.tasks = set()
    app.state.jobs = jobs.JobRegistry()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        yield http


async def _wait(client: httpx.AsyncClient, job_id: str) -> dict[str, Any]:
    for _ in range(600):
        job = (await client.get(f"/api/jobs/{job_id}")).json()
        if job["status"] != "running":
            return job  # type: ignore[no-any-return]
        await asyncio.sleep(0.01)
    raise AssertionError("job did not finish")


async def test_api_lists_groups_and_runs_both_job_kinds(
    client: httpx.AsyncClient, adeps: Deps, operation: Operation, fake_triage: list[list[str]]
) -> None:
    base = f"/api/operations/{operation.id}"
    assert (await client.get(f"{base}/alerts")).json() == []

    sync_job = (await client.post(f"{base}/jobs", json={"kind": "alert_sync"})).json()
    done = await _wait(client, sync_job["id"])
    assert done["status"] == "done", done
    assert done["result"] | {"ledger_ids": []} == {
        "busy": False,
        "groups": 4,
        "new": 4,
        "updated": 0,
        "reopened": 0,
        "inherited": 0,
        "queries": done["result"]["queries"],
        "ledger_ids": [],
        "errors": [],
        "dispositions": {"to_triage": 4},
        "incidents": 3,
        "hours_queries": done["result"]["hours_queries"],
        "warnings": done["result"]["warnings"],
    }

    listed = (await client.get(f"{base}/alerts")).json()
    assert len(listed) == 4
    keys = {
        "id", "ref", "classification", "created_at", "updated_at", "signature", "kind",
        "entity", "entity_kind", "count", "first_seen", "last_seen", "severity",
        "technique_ids", "state", "mission_id", "verdict", "verdict_reason", "triaged_at",
        "triaged_last_seen", "ledger_id", "error", "mission", "inherited_from", "related",
        "hours_active", "pretriage", "incident_id", "incident", "assessment", "review",
    }  # fmt: skip
    assert set(listed[0]) == keys and listed[0]["mission"] is None
    # severity first (critical, high, high, medium), the sensor alert without severity last
    assert [g["severity"] for g in listed] == ["critical", "high", "medium", "unknown"]

    queue_job = (
        await client.post(f"{base}/jobs", json={"kind": "alert_triage", "limit": 2})
    ).json()
    queue = await _wait(client, queue_job["id"])
    assert queue["status"] == "done", queue
    result = queue["result"]
    # two incident missions (winterfell; the two castelblack groups together): three groups
    assert result["busy"] is False and len(result["incidents"]) == 2
    assert len(result["triaged"]) == 3 and len(result["skipped"]) == 1
    assert set(result["triaged"][0]) == {
        "group", "ref", "signature", "entity", "state", "verdict", "verdict_reason",
        "mission_id", "error",
    }  # fmt: skip
    assert result["skipped"][0]["reason"] == "run_budget"
    assert set(result) == {
        "busy", "sync", "triaged", "incidents", "skipped", "sieved", "day_used", "day_max",
        "proposed_facts",
    }  # fmt: skip
    assert result["day_used"] == 2 and result["day_max"] == 20

    triaged = (await client.get(f"{base}/alerts", params={"state": "triaged"})).json()
    assert len(triaged) == 3
    assert (await client.get(f"{base}/alerts", params={"verdict": "needs_review"})).json()
    assert (await client.get(f"{base}/alerts", params={"verdict": "true_positive"})).json() == []
    assert len((await client.get(f"{base}/alerts", params={"state": "", "limit": 3})).json()) == 3
    assert (await client.get(f"{base}/alerts", params={"state": "nope"})).status_code == 422
    assert (await client.get(f"{base}/alerts", params={"limit": 0})).status_code == 422


async def test_api_triages_one_group_by_hand_with_a_mission(
    client: httpx.AsyncClient, adeps: Deps, operation: Operation
) -> None:
    adeps.llm = scripted_team()
    base = f"/api/operations/{operation.id}"
    rec = await _one_group(adeps, operation, LSASS, "castelblack")
    job = (
        await client.post(
            f"{base}/jobs",
            json={"kind": "alert_triage", "group": rec.ref},
            headers={"X-Ogar-User": "anna"},
        )
    ).json()
    done = await _wait(client, job["id"])
    assert done["status"] == "done", done
    [outcome] = done["result"]["triaged"]
    assert outcome["verdict"] == "true_positive" and outcome["ref"] == rec.ref
    assert done["result"]["sync"] is None

    row = (await client.get(f"{base}/alerts", params={"state": "triaged"})).json()[0]
    assert row["mission"] == {"id": outcome["mission_id"], "status": "closed"}
    async with adeps.sessions() as session:
        mission = await session.get(MissionRow, uuid.UUID(outcome["mission_id"]))
    assert mission is not None and mission.created_by == "human:anna"

    missing = await client.post(f"{base}/jobs", json={"kind": "alert_triage", "group": "abcdef12"})
    failed = await _wait(client, missing.json()["id"])
    assert failed["status"] == "failed" and "no alert group" in failed["error"]
    bad = await client.post(f"{base}/jobs", json={"kind": "alert_triage", "group": "zz"})
    assert bad.status_code == 422
    two = await client.post(f"{base}/jobs", json={"kind": "alert_triage", "limit": 0})
    assert two.status_code == 422


async def test_api_roles_viewers_read_analysts_start_jobs(
    client: httpx.AsyncClient, adeps: Deps, operation: Operation
) -> None:
    adeps.settings.api.auth = "token"
    try:
        async with adeps.sessions() as session, session.begin():
            viewer = await auth.create_token(session, name="v", role="viewer", actor=ANALYST)
            analyst = await auth.create_token(session, name="a", role="analyst", actor=ANALYST)
        v, a = {"Authorization": f"Bearer {viewer}"}, {"Authorization": f"Bearer {analyst}"}
        base = f"/api/operations/{operation.id}"
        assert (await client.get(f"{base}/alerts")).status_code == 401
        assert (await client.get(f"{base}/alerts", headers=v)).status_code == 200
        for body in ({"kind": "alert_sync"}, {"kind": "alert_triage"}):
            assert (await client.post(f"{base}/jobs", json=body, headers=v)).status_code == 403
        started = await client.post(f"{base}/jobs", json={"kind": "alert_sync"}, headers=a)
        assert started.status_code == 201
        for _ in range(300):
            job = (await client.get(f"/api/jobs/{started.json()['id']}", headers=a)).json()
            if job["status"] != "running":
                break
            await asyncio.sleep(0.01)
        assert job["status"] == "done"
    finally:
        adeps.settings.api.auth = "none"


async def test_the_environment_view_does_not_list_alert_groups(
    client: httpx.AsyncClient, adeps: Deps, operation: Operation
) -> None:
    await alert_queue.sync(adeps, operation, ANALYST, now=NOW)
    env = (await client.get(f"/api/operations/{operation.id}/environment")).json()
    assert all(n["kind"] != "alert_group" for n in env["nodes"])


# ------------------------------------------------------------------ CLI


def test_cli_alerts_list_on_a_seeded_database(tmp_path: Path) -> None:
    from sqlalchemy.ext.asyncio import create_async_engine
    from typer.testing import CliRunner

    from ogar.cli.main import app as cli
    from ogar.db.models import Base
    from ogar.db.session import make_session_factory
    from tests.conftest import add_operation

    url = f"sqlite+aiosqlite:///{tmp_path / 'ogar.db'}"
    config = tmp_path / "config.yaml"
    config.write_text(f"database: {{url: '{url}'}}\n", encoding="utf-8")

    async def seed() -> str:
        engine = create_async_engine(url)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        sessions = make_session_factory(engine)
        op = await add_operation(sessions, "op-alerts")
        async with sessions() as session, session.begin():
            for entity, state, verdict, minute in (
                ("castelblack", "triaged", "false_positive", 10),
                ("winterfell", "new", None, 20),
            ):
                await store.upsert_node(
                    session,
                    graph=Graph.ENV,
                    scope=str(op.id),
                    kind="alert_group",
                    props=AlertGroup(
                        signature=LSASS,
                        kind="detection_engine",
                        entity=entity,
                        entity_kind="host",
                        count=minute,
                        first_seen=ts(minute),
                        last_seen=ts(minute + 1),
                        severity="high",
                        state=state,  # type: ignore[arg-type]
                        verdict=verdict,  # type: ignore[arg-type]
                    ),
                    classification="JAWNE",
                    actor=ANALYST,
                )
        await engine.dispose()
        return op.name

    name = asyncio.run(seed())
    run = CliRunner().invoke
    cfg = ["--config", str(config)]
    listed = run(cli, ["alerts", "list", "-o", name, *cfg])
    assert listed.exit_code == 0, listed.output
    lines = listed.output.strip().splitlines()
    assert len(lines) == 2 and f"{LSASS} @ winterfell" in lines[0]  # newest first
    assert "high" in lines[0] and "new" in lines[0] and "mission=-" in lines[0]
    assert "to_triage" in lines[0]  # a group that was never synced is still to be triaged
    # the stored value stays false_positive; the CLI says what it means
    assert "event not confirmed" in lines[1] and "castelblack" in lines[1]
    only = run(cli, ["alerts", "list", "-o", name, "--state", "triaged", *cfg])
    assert only.exit_code == 0 and len(only.output.strip().splitlines()) == 1
