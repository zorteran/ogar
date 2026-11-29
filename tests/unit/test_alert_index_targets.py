"""SIEM alert indices hold copies of events: event queries must not read them by default."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.agents.worker_tools import WorkerContext, build_worker_tools
from ogar.attack.stix_loader import load_bundle
from ogar.backends.base import QueryLanguage
from ogar.backends.memory import MemorySiemBackend
from ogar.config import Settings
from ogar.detection import artifacts
from ogar.detection.engineer import engineer_detection
from ogar.discovery.job import run_discovery
from ogar.domain.models import SYSTEM, Operation, QueryContext, is_alert_index
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.hunt import alert_queue
from ogar.hunt.service import HuntService, short
from ogar.llm.client import ScriptedLLM, call
from ogar.services.query import QueryService, QueryStatus, SourceError
from tests.conftest import ANALYST, T0, add_operation, make_scope, sample_indices, ts
from tests.helpers import BUNDLE, beacon_docs, scripted_team
from tests.unit.test_detection import _spec

ALERTS = ".alerts-security.alerts-default"
NOW = T0 + timedelta(days=1)


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        (".alerts-security.alerts-default", True),
        (".alerts-*", True),
        (".internal.alerts-security.alerts-default-000001", True),
        (".siem-signals-default", True),
        ("sonda01:.alerts-security.alerts-default", True),
        ("*:.alerts-security.alerts-*", True),
        ("cluster:.alerts-x", True),
        ("logs-*", False),
        ("logs-alerts-default", False),
        ("sonda01:logs-*", False),
        ("filebeat-*", False),
        (".ds-logs-endpoint", False),
    ],
)
def test_is_alert_index(pattern: str, expected: bool) -> None:
    assert is_alert_index(pattern) is expected


def _alert_doc(minute: int, **extra: Any) -> dict[str, Any]:
    return {
        "@timestamp": ts(minute),
        "event.dataset": "windows.sysmon",
        "kibana.alert.rule.name": "Whoami Execution",
        "kibana.alert.severity": "high",
        "host.name": "castelblack",
        "process.name": "whoami.exe",
        **extra,
    }


def _indices() -> dict[str, list[dict[str, Any]]]:
    indices = sample_indices()
    indices["logs-zeek.connection-default"] += beacon_docs()
    indices["logs-windows.sysmon-default"] = [
        {
            "@timestamp": ts(m),
            "event.dataset": "windows.sysmon",
            "host.name": "castelblack",
            "process.name": "whoami.exe",
        }
        for m in (1, 2, 3)
    ]
    indices[ALERTS] = [_alert_doc(m) for m in (1, 2, 3, 4)]
    return indices


async def _deps(sessions: Any, tmp_path: Path, op: Operation) -> Deps:
    backend = MemorySiemBackend(_indices())
    async with sessions() as session, session.begin():
        await load_bundle(session, BUNDLE, classification="JAWNE", actor=SYSTEM)
    await run_discovery(sessions, backend, op, actor=SYSTEM)
    settings = Settings(language="en", api={"auth": "none"})
    settings.engine.planner_debounce_s = 0.0
    return Deps(
        settings=settings,
        sessions=sessions,
        llm=ScriptedLLM([]),
        hunt=HuntService(sessions),
        query=QueryService(sessions, backend, FilesystemEvidenceStore(tmp_path / "ev")),
    )


@pytest.fixture
async def aop(sessions: Any) -> Operation:
    scope = make_scope(index_patterns=["logs-*", ALERTS])
    return await add_operation(sessions, "op-alerts", environment="default", scope=scope)


@pytest.fixture
async def adeps(sessions: Any, aop: Operation, tmp_path: Path) -> Deps:
    return await _deps(sessions, tmp_path, aop)


# ------------------------------------------------------------------ targets


async def test_targets_for_defaults_to_event_patterns(adeps: Deps, aop: Operation) -> None:
    query = adeps.query
    assert query.targets_for(aop) == ["logs-*"]
    assert query.targets_for(aop, include_alerts=True) == ["logs-*", ALERTS]
    assert query.alert_targets_for(aop) == [ALERTS]
    assert list((await query.fields_for(aop)).keys()).count("kibana.alert.rule.name") == 0
    assert "kibana.alert.rule.name" in await query.fields_for(aop, include_alerts=True)


async def test_scope_without_alert_indices_is_unchanged(deps: Deps, operation: Operation) -> None:
    assert deps.query.targets_for(operation) == ["logs-*"]
    assert deps.query.targets_for(operation, include_alerts=True) == ["logs-*"]
    assert deps.query.alert_targets_for(operation) == []


async def test_source_with_only_alert_patterns_is_an_error(sessions: Any, tmp_path: Path) -> None:
    op = await add_operation(
        sessions,
        "op-only-alerts",
        environment="default",
        scope=make_scope(index_patterns=[ALERTS]),
    )
    deps = await _deps(sessions, tmp_path, op)
    with pytest.raises(SourceError, match="only alert indices"):
        deps.query.targets_for(op)
    assert deps.query.targets_for(op, include_alerts=True) == [ALERTS]


async def test_guard_still_allows_naming_the_alert_index_explicitly(
    adeps: Deps, aop: Operation
) -> None:
    ctx = QueryContext(operation=aop, actor=ANALYST)
    both = await adeps.query.run(
        ctx,
        language=QueryLanguage.ESQL,
        text=f'FROM logs-*, {ALERTS} | WHERE process.name == "whoami.exe" | STATS c = COUNT(*)',
    )
    only_events = await adeps.query.run(
        ctx,
        language=QueryLanguage.ESQL,
        text='FROM logs-* | WHERE process.name == "whoami.exe" | STATS c = COUNT(*)',
    )
    only_alerts = await adeps.query.run(
        ctx,
        language=QueryLanguage.ESQL,
        text=f'FROM {ALERTS} | WHERE process.name == "whoami.exe" | STATS c = COUNT(*)',
    )
    assert [o.status for o in (both, only_events, only_alerts)] == [QueryStatus.OK] * 3
    counts = [adeps.query.load_rows(o.evidence_ref or "")[1][0][0] for o in (both, only_events)]
    assert counts == [7, 3]  # the polluted count vs the real one


# ------------------------------------------------------------------ worker


async def test_worker_context_from_excludes_the_alert_index(adeps: Deps, aop: Operation) -> None:
    mission = await adeps.hunt.create_mission(aop, title="m", input_text="x", actor=ANALYST)
    hyp_id, _ = await adeps.hunt.add_hypothesis(
        mission.id, statement="h", technique_ids=[], data_sources=["windows.sysmon"], actor=ANALYST
    )
    intent_id = await adeps.hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="d", profile="host", actor=ANALYST
    )
    ctx = WorkerContext(adeps, aop, mission.id, intent_id)
    assert ctx.source == "logs-*" and ctx.from_for() == "logs-*"
    assert ALERTS not in await ctx.source_for([])
    note = roles._alert_index_note(adeps, aop, ctx)
    assert ALERTS in note and "NOT in the FROM targets" in note
    tools = {t.name: t for t in build_worker_tools(ctx, "host")}
    tool = tools["esql_query"]
    out = await tool.handler(
        tool.args(query=f'FROM {ALERTS} | WHERE process.name == "whoami.exe" | STATS c = COUNT(*)')
    )
    assert "REJECTED" not in out  # naming it explicitly is still allowed


async def test_no_alert_note_without_alert_indices(deps: Deps, operation: Operation) -> None:
    mission = await deps.hunt.create_mission(operation, title="m", input_text="x", actor=ANALYST)
    hyp_id, _ = await deps.hunt.add_hypothesis(
        mission.id,
        statement="h",
        technique_ids=[],
        data_sources=["zeek.connection"],
        actor=ANALYST,
    )
    intent_id = await deps.hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="d", profile="host", actor=ANALYST
    )
    ctx = WorkerContext(deps, operation, mission.id, intent_id)
    assert roles._alert_index_note(deps, operation, ctx) == ""


# ------------------------------------------------------------------ discovery


async def test_discovery_does_not_count_alert_copies(adeps: Deps, aop: Operation) -> None:
    from ogar.graphs import store
    from ogar.graphs.kinds import Graph

    async with adeps.sessions() as session:
        nodes = await store.nodes(session, graph=Graph.ENV, scope=str(aop.id), kind="data_source")
    sysmon = next(n for n in nodes if n.props.get("dataset") == "windows.sysmon")
    assert sysmon.props["doc_count"] == 3
    async with adeps.sessions() as session:
        fields = await store.nodes(session, graph=Graph.ENV, scope=str(aop.id), kind="ecs_field")
    assert not any(n.props["name"].startswith("kibana.alert") for n in fields)


# ------------------------------------------------------------------ detection


async def test_generated_rule_lists_event_patterns_only(adeps: Deps, aop: Operation) -> None:
    adeps.llm = scripted_team()
    mission = await adeps.hunt.create_mission(aop, title="C2", input_text="C2", actor=ANALYST)
    await roles.run_intake(adeps, aop, mission.id)
    await run_mission(adeps, aop, mission.id)
    (finding,) = (await adeps.hunt.snapshot(mission.id)).of("finding")
    adeps.llm = ScriptedLLM([call("propose_elastic_rule", **_spec().model_dump())])
    _, built = await engineer_detection(adeps, aop, mission.id, short(finding.id))
    # the engineer is told, and writes the rule against, the event patterns only
    prompt = adeps.llm.calls[0][1][1]["content"]  # type: ignore[attr-defined]
    assert "QUERY TEMPLATE: FROM logs-* METADATA _id, _index, _version" in prompt
    assert ALERTS not in prompt and ALERTS not in json.dumps(built.files)
    assert built.kibana_rule is not None and ALERTS not in json.dumps(built.kibana_rule)
    # an EQL / threshold rule carries its ``index`` list: the same targets feed it
    eql = artifacts.kibana_rule(
        _spec(language="eql", query="process where true"),
        rule_id="x",
        index_patterns=adeps.query.targets_for(aop),
        threat=[],
        note="",
    )
    assert eql["index"] == ["logs-*"]


# ------------------------------------------------------------------ alert queue


async def test_alert_queue_sync_still_reads_the_alert_index(adeps: Deps, aop: Operation) -> None:
    result = await alert_queue.sync(adeps, aop, ANALYST, now=NOW)
    assert not result.errors
    groups = {g.props.signature: g for g in await alert_queue.list_groups(adeps.sessions, aop)}
    group = groups["Whoami Execution"]
    assert group.props.signature == "Whoami Execution" and group.props.count == 4
