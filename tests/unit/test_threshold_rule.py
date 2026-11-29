"""propose_threshold_rule: the model supplies structure, the program writes KQL and backtests."""

from __future__ import annotations

import json
import tomllib
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from ogar.agents.deps import Deps
from ogar.detection.engineer import engineer_detection
from ogar.detection.models import ThresholdRuleSpec
from ogar.detection.publish import export_files
from ogar.domain.models import Operation
from ogar.llm.client import ScriptedLLM, call
from tests.conftest import T0
from tests.unit.test_detection import _finding
from tests.unit.test_per_source_consumers import (  # noqa: F401
    C2,
    Env,
    engineer_rows,
    make_env,
    make_finding,
)


def _threshold(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "name": "Connection flood from one source",
        "description": "A single source opens many connections within an hour",
        "dataset": "zeek.connection",
        "filters": [{"field": "destination.port", "op": "eq", "values": ["443"]}],
        "group_by": ["source.ip"],
        "min_count": 20,
        "window_minutes": 60,
        "severity": "medium",
        "technique_ids": ["T1059"],
        "false_positives": ["vulnerability scanners"],
        "triage_steps": ["Check the source", "Check the targets", "Pull the PCAP"],
        "evasion_variants": ["a renamed binary"],
    }
    return base | over


def _add_scan_docs(deps: Deps) -> None:
    backend = next(iter(deps.query._backends.values()))
    backend.indices["logs-zeek.connection-default"] += [  # type: ignore[attr-defined]
        {
            "@timestamp": (T0 + timedelta(seconds=i)).isoformat(),
            "event.dataset": "zeek.connection",
            "source.ip": "10.0.0.77",
            "destination.ip": f"192.0.2.{i}",
            "destination.port": 1000 + i,
        }
        for i in range(25)
    ]


def _feedback(deps: Deps) -> list[str]:
    llm = deps.llm
    assert isinstance(llm, ScriptedLLM)
    return [m["content"] for m in llm.calls[-1][1] if m["role"] == "tool"]


async def test_engineer_builds_a_threshold_rule_the_program_writes_the_query_for(
    deps: Deps, operation: Operation
) -> None:
    mission_id, finding = await _finding(deps, operation)
    deps.llm = ScriptedLLM([call("propose_threshold_rule", **_threshold())])
    node_id, built = await engineer_detection(deps, operation, mission_id, finding)
    rule = built.kibana_rule
    assert rule is not None and built.kind == "elastic" and built.validation.ok
    assert rule["type"] == "threshold" and rule["language"] == "kuery"
    assert rule["query"] == 'event.dataset: "zeek.connection" and destination.port: 443'
    assert rule["threshold"] == {"field": ["source.ip"], "value": 20, "cardinality": []}
    assert rule["from"] == "now-60m" and rule["interval"] == "5m" and rule["enabled"] is False
    assert rule["index"] == ["logs-*"]
    # 10.0.0.77 (the finding's entity) opens 30 connections on 443 on one day
    bt = built.backtest
    assert bt.fires_on_attack and bt.hits_on_finding_entities == 1 and bt.total_hits == 1
    assert bt.quiet_on_baseline and bt.other_hits == 0
    assert sum(n for _, n in bt.by_day) == 1 and len(bt.by_day) == 8
    assert any("per 24-hour day" in n for n in built.validation.notes)
    assert any("sigma" in s for s in built.validation.skipped)
    toml = tomllib.loads(built.files[f"rules/{built.slug}.toml"])["rule"]
    assert toml["type"] == "threshold" and toml["threshold"]["value"] == 20
    assert toml["query"] == rule["query"] and "enabled" not in toml
    assert not any(p.startswith("sigma/") for p in built.files)
    snap = await deps.hunt.snapshot(mission_id)
    (cand,) = snap.of("detection_candidate")
    assert cand.id == node_id and cand.props["status"] == "validated"
    stored = json.loads(export_files(deps, cand)["kibana_rule.json"])
    assert stored["threshold"]["field"] == ["source.ip"]


async def test_threshold_too_high_is_rejected_then_accepted_when_lowered(
    deps: Deps, operation: Operation
) -> None:
    mission_id, finding = await _finding(deps, operation)
    deps.llm = ScriptedLLM(
        [
            call("propose_threshold_rule", **_threshold(min_count=500)),
            call("propose_threshold_rule", **_threshold(min_count=25)),
        ]
    )
    _, built = await engineer_detection(deps, operation, mission_id, finding)
    assert "none of them involves the finding's entities" in _feedback(deps)[0]
    assert built.kibana_rule is not None and built.kibana_rule["threshold"]["value"] == 25


async def test_threshold_with_distinct_count_adds_the_cardinality_block(
    deps: Deps, operation: Operation
) -> None:
    _add_scan_docs(deps)
    mission_id, finding = await _finding(deps, operation)
    spec = _threshold(
        filters=[{"field": "destination.port", "op": "gte", "values": ["1000"]}],
        min_count=10,
        distinct_field="destination.port",
        distinct_at_least=20,
        window_minutes=1440,
    )
    deps.llm = ScriptedLLM([call("propose_threshold_rule", **spec)])
    _, built = await engineer_detection(deps, operation, mission_id, finding)
    rule = built.kibana_rule
    assert rule is not None
    assert rule["query"] == 'event.dataset: "zeek.connection" and destination.port >= 1000'
    assert rule["threshold"]["cardinality"] == [{"field": "destination.port", "value": 20}]
    assert rule["from"] == "now-1440m"
    assert built.backtest.hits_on_finding_entities == 1 and built.backtest.other_hits == 0
    assert not built.validation.notes  # whole-day window: same counting as the backtest


async def test_threshold_distinct_too_high_does_not_fire(deps: Deps, operation: Operation) -> None:
    _add_scan_docs(deps)
    mission_id, finding = await _finding(deps, operation)
    spec = _threshold(filters=[], min_count=1, distinct_field="destination.port")
    deps.llm = ScriptedLLM(
        [
            call("propose_threshold_rule", **spec, distinct_at_least=27),
            call("propose_threshold_rule", **spec, distinct_at_least=26),
        ]
    )
    _, built = await engineer_detection(deps, operation, mission_id, finding)
    assert "none of them involves" in _feedback(deps)[0]
    assert built.kibana_rule is not None
    assert built.kibana_rule["threshold"]["cardinality"][0]["value"] == 26


async def test_threshold_refuses_text_ops_and_bad_fields(deps: Deps, operation: Operation) -> None:
    mission_id, finding = await _finding(deps, operation)
    bad_op = _threshold(filters=[{"field": "source.ip", "op": "contains", "values": ["10."]}])
    deps.llm = ScriptedLLM(
        [
            call("propose_threshold_rule", **bad_op),
            call("propose_threshold_rule", **_threshold(group_by=["src_ip"])),
            call("propose_threshold_rule", **_threshold(distinct_field="destination.ip")),
            call("propose_threshold_rule", **_threshold()),
        ]
    )
    _, built = await engineer_detection(deps, operation, mission_id, finding)
    feedback = _feedback(deps)
    assert "case-sensitive" in feedback[0]
    assert "Unknown field" in feedback[1]
    assert "together" in feedback[2]
    assert built.kibana_rule is not None


async def test_threshold_rule_runs_on_the_search_path_where_esql_is_blocked(
    make_env: Callable[..., Awaitable[Env]],  # noqa: F811
) -> None:
    env = await make_env(second=False, blocked=True)
    mission_id, finding = await make_finding(env)
    spec = _threshold(
        filters=[{"field": "destination.ip", "op": "eq", "values": [C2]}],
        min_count=1,
        severity="high",
    )
    llm = ScriptedLLM([call("propose_threshold_rule", **spec)])
    env.deps.llm = llm
    _, built = await engineer_detection(env.deps, env.op, mission_id, finding)
    prompt = llm.calls[0][1][1]["content"]
    assert "must use propose_threshold_rule" in prompt
    assert built.backtest.fires_on_attack and built.backtest.hits_on_finding_entities >= 1
    rows = engineer_rows(await env.ledger())
    assert rows and {r.language for r in rows} == {"dsl"}  # never ES|QL
    assert env.central.sent()[0] == 0
    assert built.kibana_rule is not None and built.kibana_rule["index"] == [
        "logs-*",
        "sonda01:logs-*",
    ]
    assert f'destination.ip: "{C2}"' in built.kibana_rule["query"]


def test_threshold_spec_validation() -> None:
    ThresholdRuleSpec(**_threshold())
    for over in (
        {"min_count": 0},
        {"window_minutes": 4},
        {"window_minutes": 1441},
        {"group_by": []},
        {"group_by": ["a", "b", "c", "d"]},
        {"group_by": ["a", "a"]},
        {"distinct_field": "x", "distinct_at_least": 1},
        {"distinct_field": "source.ip", "distinct_at_least": 2},
        {"distinct_field": "x", "distinct_at_least": 2, "group_by": ["a", "b", "c"]},
        {"filters": [{"field": "a", "op": "eq", "values": ["1"]}] * 7},
    ):
        with pytest.raises(ValidationError):
            ThresholdRuleSpec(**_threshold(**over))
