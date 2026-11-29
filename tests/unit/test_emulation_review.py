"""Stage 6: lab-only emulation behind the approval gate, verification, Detection Review."""

from __future__ import annotations

import uuid
from typing import Any

import pytest

from ogar.actuator import detections as actions
from ogar.actuator.service import ActionError, Actuator
from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.config import EmulationHost, Settings
from ogar.detection import review as detection_review
from ogar.detection.engineer import engineer_detection
from ogar.detection.publish import find_candidate, request_publication
from ogar.domain.models import Operation
from ogar.emulation import service as emulation
from ogar.emulation.atomics import find_test, load_tests
from ogar.hunt.service import short
from ogar.llm.client import ScriptedLLM, call
from tests.conftest import ANALYST, make_scope
from tests.helpers import C2, scripted_team

RULE = {
    "name": "Connection to known C2 address",
    "description": "d",
    "language": "esql",
    "query": (
        f'FROM logs-zeek* METADATA _id, _index, _version | WHERE destination.ip == "{C2}" '
        "| KEEP _id, _index, _version, @timestamp, source.ip, destination.ip"
    ),
    "severity": "high",
    "technique_ids": ["T1059"],
    "triage_steps": ["a", "b", "c"],
    "evasion_variants": ["a renamed binary"],
}


def test_builtin_tests_load_and_arguments_cannot_inject_commands() -> None:
    tests = load_tests(None)
    assert {t.technique_id for t in tests} == {"T1071.001", "T1071.004", "T1059.004"}
    beacon = find_test(tests, "T1071.001")
    command, cleanup = beacon.render({"count": "3", "c2_url": "http://203.0.113.7/x"})
    assert "seq 1 3" in command and "http://203.0.113.7/x" in command and cleanup is None
    assert find_test(tests, "0a000002").technique_id == "T1071.004"
    for bad in (
        {"count": "3; rm -rf /"},
        {"c2_url": "http://x/$(id)"},
        {"c2_url": "x`id`"},
        {"nope": "1"},
    ):
        with pytest.raises(ValueError):
            beacon.render(bad)
    with pytest.raises(LookupError):
        find_test(tests, "T9999")


def test_only_allowlisted_hosts_and_known_runners() -> None:
    settings = Settings()
    with pytest.raises(emulation.EmulationError, match="allowed: none"):
        emulation.allowed_host(settings, "dc-01")
    settings.emulation.hosts = [
        EmulationHost(name="lab-victim", runner="docker", target="ogar-lab-victim-1"),
        EmulationHost(name="lab-vm", runner="ssh", target="lab@192.0.2.10"),
    ]
    with pytest.raises(emulation.EmulationError, match="not on the emulation allowlist"):
        emulation.allowed_host(settings, "prod-db-01")
    docker = emulation._argv(settings, settings.emulation.hosts[0], "sh", "echo hi; id")
    assert docker == ["docker", "exec", "ogar-lab-victim-1", "sh", "-c", "echo hi; id"]
    ssh = emulation._argv(settings, settings.emulation.hosts[1], "sh", "echo hi; id")
    assert ssh[0] == "ssh" and "BatchMode=yes" in ssh and ssh[-2] == "lab@192.0.2.10"
    assert ssh[-1] == "sh -c 'echo hi; id'"  # one quoted remote argument
    with pytest.raises(emulation.EmulationError):
        emulation._argv(settings, settings.emulation.hosts[0], "python", "x")


async def _candidate(deps: Deps, operation: Operation) -> tuple[uuid.UUID, str]:
    deps.llm = scripted_team()
    deps.settings.engine.planner_debounce_s = 0.0
    mission = await deps.hunt.create_mission(
        operation, title="C2", input_text="C2 beaconing", actor=ANALYST
    )
    await roles.run_intake(deps, operation, mission.id)
    await run_mission(deps, operation, mission.id)
    (finding,) = (await deps.hunt.snapshot(mission.id)).of("finding")
    deps.llm = ScriptedLLM([call("propose_elastic_rule", **RULE)])
    node_id, _ = await engineer_detection(deps, operation, mission.id, short(finding.id))
    return mission.id, short(node_id)


async def test_emulation_is_gated_runs_on_the_lab_host_and_is_verified(
    deps: Deps, operation: Operation, monkeypatch: pytest.MonkeyPatch
) -> None:
    mission_id, cand = await _candidate(deps, operation)
    settings = deps.settings
    settings.emulation.hosts = [
        EmulationHost(name="lab-victim", target="ogar-lab-victim-1", entities=["10.0.0.77"]),
        EmulationHost(name="quiet-host", target="other", entities=["10.9.9.9"]),
        EmulationHost(name="win-lab", target="w", platform="windows"),
    ]
    settings.emulation.post_command = ["lab/replay_pcap.sh", "x.pcap"]
    ran: list[list[str]] = []

    async def fake_run(argv: list[str], timeout_s: int) -> dict[str, Any]:
        ran.append(argv)
        return {"exit_code": 0, "output": "ok"}

    monkeypatch.setattr(emulation, "_run", fake_run)
    deps.actuator = Actuator(deps.sessions, settings)
    deps.actuator.register(emulation.EMULATION_RUN, emulation.execute)
    allowed = operation.model_copy(
        update={"scope": make_scope(allowed_actions=[emulation.EMULATION_RUN])}
    )

    async def request(op: Operation, host: str, **kw: Any) -> Any:
        return await emulation.request_emulation(
            deps, op, mission_id, cand, test_ref="T1071.001", host_name=host, actor=ANALYST, **kw
        )

    with pytest.raises(emulation.EmulationError, match="not on the emulation allowlist"):
        await request(allowed, "prod-db-01")
    with pytest.raises(emulation.EmulationError, match="host win-lab is windows"):
        await request(allowed, "win-lab")
    with pytest.raises(emulation.EmulationError, match="shell metacharacters"):
        await request(allowed, "lab-victim", arguments={"count": "1;reboot"})
    with pytest.raises(ActionError, match="not allowed in operation"):
        await request(operation, "lab-victim")

    row = await request(allowed, "lab-victim", arguments={"count": "2", "interval": "1"})
    assert row.status == "pending" and ran == []  # nothing runs before a human approves
    assert "lab host lab-victim" in row.summary and "seq 1 2" in row.params["command"]

    not_run = await emulation.verify(deps, allowed, row)
    assert not_run.verdict == "not_run"

    done = await deps.actuator.decide(allowed, row.id, approve=True, actor=ANALYST)
    assert done.status == "executed" and (done.result or {})["test"]["exit_code"] == 0
    assert ran[0][:3] == ["docker", "exec", "ogar-lab-victim-1"] and ran[1] == [
        "lab/replay_pcap.sh",
        "x.pcap",
    ]

    # the host was removed from the allowlist between approval and a later run: refused
    settings.emulation.hosts = settings.emulation.hosts[1:]
    with pytest.raises(emulation.EmulationError):
        await emulation.execute(settings, allowed, row.params)
    settings.emulation.hosts.insert(
        0, EmulationHost(name="lab-victim", target="x", entities=["10.0.0.77"])
    )

    # verification window = the operation's data here: widen it to where the fixture data is
    done.result = (done.result or {}) | {
        "started_at": "2026-11-01T00:00:00+00:00", "finished_at": "2026-11-01T00:40:00+00:00",
    }  # fmt: skip
    detected = await emulation.verify(deps, allowed, done)
    assert detected.verdict == "detected" and detected.hits == 30 and detected.ledger_id

    quiet = await request(allowed, "quiet-host")
    quiet_done = await deps.actuator.decide(allowed, quiet.id, approve=True, actor=ANALYST)
    quiet_done.result = (quiet_done.result or {}) | {
        "started_at": "2026-11-01T00:00:00+00:00", "finished_at": "2026-11-01T00:40:00+00:00",
    }  # fmt: skip
    missed = await emulation.verify(deps, allowed, quiet_done)
    assert missed.verdict == "missed" and missed.hits == 0

    snap = await deps.hunt.snapshot(mission_id)
    assert [e.props["verdict"] for e in snap.of("emulation_result")] == [
        "not_run",
        "detected",
        "missed",
    ]
    (candidate,) = snap.of("detection_candidate")
    assert sum(1 for _, dst, kind in snap.edges if dst == candidate.id and kind == "tests") == 3


async def test_detection_review_counts_what_happened(
    deps: Deps, operation: Operation, tmp_path: Any
) -> None:
    mission_id, cand = await _candidate(deps, operation)
    settings = deps.settings
    settings.evidence.root = deps.query.store.root  # type: ignore[attr-defined]
    settings.detection.repo_path = tmp_path / "repo"
    deps.actuator = Actuator(deps.sessions, settings)
    deps.actuator.register(actions.REPO_COMMIT, actions.repo_commit)
    allowed = operation.model_copy(
        update={"scope": make_scope(allowed_actions=[actions.REPO_COMMIT])}
    )

    before = await detection_review.review(deps, allowed)
    (rule,) = before.rules
    assert rule.stage == "build" and rule.validated and rule.has_tests and rule.has_triage_guide
    assert rule.emulation == "none" and rule.published == "none" and rule.fp_rate is None
    assert rule.backtest_hits == 30 and rule.alerts is None  # no alerts index in scope
    assert (
        rule.hours_hypothesis_to_candidate is not None and rule.hours_hypothesis_to_candidate >= 0
    )
    assert (
        before.indicators["pct_never_emulated"] == 100.0
        and before.indicators["by_stage"]["build"] == 1
    )

    (row,) = await request_publication(deps, allowed, mission_id, cand, actor=ANALYST)
    await deps.actuator.decide(allowed, row.id, approve=True, actor=ANALYST)
    node = await find_candidate(deps, mission_id, cand)
    await detection_review.add_feedback(
        deps, allowed, node, verdict="true_positive", count=3, comment=None, actor=ANALYST
    )
    await detection_review.add_feedback(
        deps, allowed, node, verdict="false_positive", count=1, comment="updater", actor=ANALYST
    )
    await detection_review.set_stage(deps, node, "tuning")
    await detection_review.set_stage(
        deps, await find_candidate(deps, mission_id, cand), "production"
    )

    after = await detection_review.review(deps, allowed)
    (rule,) = after.rules
    assert rule.stage == "production" and rule.published == "executed"
    assert (rule.true_positives, rule.false_positives, rule.fp_rate) == (3, 1, 0.25)
    assert rule.hours_hypothesis_to_production is not None
    assert (
        after.indicators["pct_in_repository"] == 100.0
        and after.indicators["mean_fp_rate_from_feedback"] == 0.25
    )
    assert after.indicators["by_stage"] == {
        "requirements": 0,
        "build": 0,
        "tuning": 0,
        "runbook": 0,
        "production": 1,
    }


async def test_a_chain_step_can_keep_its_artifacts_and_the_request_says_so(
    deps: Deps, operation: Operation, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "T1053.005"
    folder.mkdir()
    (folder / "T1053.005.yaml").write_text(
        "attack_technique: T1053.005\n"
        "atomic_tests:\n"
        "- name: Scheduled task\n"
        "  auto_generated_guid: 11111111-2222-3333-4444-555555555555\n"
        "  supported_platforms: [windows]\n"
        "  input_arguments:\n"
        "    time: {default: '20:10'}\n"
        "  executor:\n"
        "    name: command_prompt\n"
        "    command: schtasks /Create /TN t /TR cmd /SC daily /ST #{time}\n"
        "    cleanup_command: schtasks /Delete /TN t /F\n"
    )
    settings = deps.settings
    settings.emulation.atomics_path = tmp_path
    settings.emulation.hosts = [EmulationHost(name="win-lab", target="w", platform="windows")]
    ran: list[list[str]] = []

    async def fake_run(argv: list[str], timeout_s: int) -> dict[str, Any]:
        ran.append(argv)
        return {"exit_code": 0, "output": "ok"}

    monkeypatch.setattr(emulation, "_run", fake_run)
    deps.actuator = Actuator(deps.sessions, settings)
    deps.actuator.register(emulation.EMULATION_RUN, emulation.execute)
    allowed = operation.model_copy(
        update={"scope": make_scope(allowed_actions=[emulation.EMULATION_RUN])}
    )

    plain = await emulation.request_scenario(
        deps, allowed, test_ref="11111111", host_name="win-lab", actor=ANALYST
    )
    assert plain.params["cleanup"] and "NO CLEANUP" not in plain.summary
    await deps.actuator.decide(allowed, plain.id, approve=True, actor=ANALYST)
    assert len(ran) == 2  # test, then cleanup

    kept = await emulation.request_scenario(
        deps, allowed, test_ref="11111111", host_name="win-lab",
        arguments={"time": "21:15"}, keep_artifacts=True, actor=ANALYST,
    )  # fmt: skip
    assert "NO CLEANUP" in kept.summary
    assert kept.params["cleanup"] is None and "Delete" in kept.params["skipped_cleanup"]
    done = await deps.actuator.decide(allowed, kept.id, approve=True, actor=ANALYST)
    assert len(ran) == 3 and "cleanup" not in (done.result or {})


def test_verification_query_replays_a_threshold_rule_with_its_own_threshold() -> None:
    from ogar.backends.base import QueryLanguage
    from ogar.emulation.service import EmulationError, verification_query

    rule = {
        "type": "threshold",
        "language": "kuery",
        "query": 'event.dataset: "system.security" and event.code: "4625"',
        "threshold": {
            "field": ["source.ip"],
            "value": 10,
            "cardinality": [{"field": "user.name", "value": 10}],
        },
    }
    language, text = verification_query(rule, ["logs-*"])
    assert language is QueryLanguage.ESQL
    assert text.startswith('FROM logs-* | WHERE KQL("event.dataset: \\"system.security\\"')
    assert "COUNT_DISTINCT(user.name) BY source.ip" in text
    assert text.endswith("WHERE hits >= 10 AND distinct_0 >= 10")
    # ES|QL and EQL rules run as written
    assert verification_query({"language": "esql", "query": "FROM x"}, ["logs-*"]) == (
        QueryLanguage.ESQL,
        "FROM x",
    )
    # anything else is "not run", never an exception out of the API and never "missed"
    with pytest.raises(EmulationError, match="cannot be replayed"):
        verification_query({"type": "query", "language": "kuery", "query": "a: b"}, ["logs-*"])
    with pytest.raises(EmulationError, match="field"):
        verification_query(
            {**rule, "threshold": {"field": ["source.ip | DROP x"], "value": 1}}, ["logs-*"]
        )
