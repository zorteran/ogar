"""Stage 3: detection artefacts, backtest, the detection engineer and gated publication."""

from __future__ import annotations

import json
import subprocess
import tomllib
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from pydantic import SecretStr

from ogar.actuator import detections as actions
from ogar.actuator.service import ActionError, Actuator
from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.backends.base import WriteBlockedError
from ogar.backends.elastic.actuator import KibanaRuleWriter
from ogar.config import Settings
from ogar.detection import artifacts, consistency
from ogar.detection.backtest import analyse
from ogar.detection.engineer import DetectionError, engineer_detection
from ogar.detection.models import ElasticRuleSpec, SigmaSpec, SuricataRuleSpec
from ogar.detection.publish import PublishError, export_files, find_candidate, request_publication
from ogar.domain.models import Operation, TimeRange
from ogar.hunt.service import short
from ogar.llm.client import LLMResponse, ScriptedLLM, call
from tests.conftest import ANALYST, T0, make_scope
from tests.helpers import C2, scripted_team

TECH = [
    {
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactics": ["execution"],
    },
    {
        "technique_id": "T1059.001",
        "name": "PowerShell",
        "tactics": ["execution"],
        "parent_name": "Command and Scripting Interpreter",
    },
]
TACTICS = {"execution": {"id": "TA0002", "name": "Execution"}}
GOOD_QUERY = (
    f'FROM logs-zeek* METADATA _id, _index, _version | WHERE destination.ip == "{C2}" '
    "| KEEP _id, _index, _version, @timestamp, source.ip, destination.ip"
)


def _spec(**over: Any) -> ElasticRuleSpec:
    base: dict[str, Any] = {
        "name": "Regular beaconing to rare destination",
        "description": "Periodic outbound connections",
        "language": "esql",
        "query": GOOD_QUERY,
        "severity": "high",
        "technique_ids": ["T1059"],
        "false_positives": ["software updaters"],
        "triage_steps": ["Check the process", "Check the destination", "Pull the PCAP"],
        "evasion_variants": ["a renamed binary"],
    }
    return ElasticRuleSpec(**(base | over))


def test_threat_block_nests_subtechniques_under_tactic() -> None:
    (block,) = artifacts.threat_block(TECH, TACTICS)
    assert block["tactic"] == {
        "id": "TA0002",
        "name": "Execution",
        "reference": "https://attack.mitre.org/tactics/TA0002/",
    }
    (tech,) = block["technique"]
    assert tech["id"] == "T1059" and tech["name"] == "Command and Scripting Interpreter"
    assert tech["subtechnique"][0]["reference"].endswith("/techniques/T1059/001/")
    assert (
        artifacts.threat_block([{"technique_id": "T1", "name": "x", "tactics": ["nope"]}], TACTICS)
        == []
    )


def test_rule_toml_is_valid_detection_rules_shape_and_always_disabled() -> None:
    rule = artifacts.kibana_rule(
        _spec(), rule_id="11111111-1111-4111-8111-111111111111", index_patterns=["logs-*"],
        threat=artifacts.threat_block(TECH, TACTICS), note="# guide",
    )  # fmt: skip
    assert rule["enabled"] is False and rule["risk_score"] == 73 and "index" not in rule
    doc = tomllib.loads(artifacts.rule_toml(rule))
    assert doc["metadata"]["maturity"] == "development"
    assert doc["rule"]["type"] == "esql" and doc["rule"]["query"] == GOOD_QUERY
    assert doc["rule"]["threat"][0]["technique"][0]["subtechnique"][0]["id"] == "T1059.001"
    assert "enabled" not in doc["rule"]
    eql = artifacts.kibana_rule(
        _spec(language="eql", query="process where true"), rule_id="x", index_patterns=["logs-*"], threat=[], note="",
    )  # fmt: skip
    assert eql["index"] == ["logs-*"]


def test_sigma_is_built_and_validated_by_pysigma() -> None:
    text = artifacts.sigma_yaml(
        SigmaSpec(category="process_creation", selection={"ParentImage|endswith": "\\WINWORD.EXE", "CommandLine|contains": [" -enc", " -e "]}),
        title="Office spawns encoded PowerShell", description="d", technique_ids=["T1059.001"], level="high",
    )  # fmt: skip
    doc = yaml.safe_load(text)
    assert doc["tags"] == ["attack.t1059.001"] and doc["logsource"]["product"] == "windows"
    ok, converted = artifacts.validate_sigma(text)
    assert ok and "process.parent.executable" in converted and "process.command_line" in converted
    bad, detail = artifacts.validate_sigma(
        "title: x\nlogsource: {product: windows}\ndetection: {condition: nope}\n"
    )
    assert bad is False and detail


def test_suricata_rule_is_normalised_to_house_rules() -> None:
    spec = SuricataRuleSpec(
        name="n", description="d", severity="medium", triage_steps=["a"],
        evasion_variants=["a renamed binary"], scope="behaviour",
        rule='alert http any any -> any any (msg:"OGAR beacon"; http.uri; content:"/api/v1/checkin"; sid:1; rev:7;)',
    )  # fmt: skip
    rule, problems = artifacts.normalise_suricata(spec, 9100042)
    assert problems == [] and rule.endswith("sid:9100042; rev:1;)") and rule.count("sid:") == 1
    drop = spec.model_copy(update={"rule": 'drop tcp any any -> any 80 (content:"x"; sid:5;)'})
    rule, problems = artifacts.normalise_suricata(drop, 9100001)
    assert rule.startswith("alert tcp") and len(problems) == 2  # never drop; msg missing
    _, problems = artifacts.normalise_suricata(
        spec.model_copy(update={"rule": "this is not a rule"}), 1
    )
    assert "well-formed" in problems[0]


def test_backtest_separates_hunted_activity_from_everything_else() -> None:
    window = TimeRange(start=T0, end=T0 + timedelta(days=2))
    rows = [[(T0 + timedelta(hours=i)).isoformat(), "ws-07", "powershell.exe"] for i in range(3)]
    rows += [
        [(T0 + timedelta(days=1, hours=i)).isoformat(), "srv-admin", "powershell.exe"]
        for i in range(6)
    ]
    result = analyse(["@timestamp", "host.name", "process.name"], rows, ["ws-07"], window, False)
    assert (result.total_hits, result.hits_on_finding_entities, result.other_hits) == (9, 3, 6)
    assert result.fires_on_attack and not result.quiet_on_baseline and result.fp_ratio == 0.667
    assert result.by_day == [("2026-11-01", 3), ("2026-11-02", 6)]
    assert any('host.name == "srv-admin"' in e for e in result.proposed_exclusions)
    empty = analyse(["@timestamp"], [], ["ws-07"], window, False)
    assert not empty.fires_on_attack and empty.quiet_on_baseline


# ------------------------------------------------------------------ the engineer


async def _finding(deps: Deps, operation: Operation) -> tuple[uuid.UUID, str]:
    deps.llm = scripted_team()
    deps.settings.engine.planner_debounce_s = 0.0
    mission = await deps.hunt.create_mission(
        operation, title="C2", input_text="C2 beaconing", actor=ANALYST
    )
    await roles.run_intake(deps, operation, mission.id)
    await run_mission(deps, operation, mission.id)
    (finding,) = (await deps.hunt.snapshot(mission.id)).of("finding")
    return mission.id, short(finding.id)


async def test_engineer_rejects_bad_rules_and_stores_a_validated_candidate(
    deps: Deps, operation: Operation
) -> None:
    mission_id, finding = await _finding(deps, operation)
    good = _spec(
        sigma={"category": "network_connection", "selection": {"DestinationIp": C2}}
    ).model_dump()
    deps.llm = ScriptedLLM(
        [
            call("propose_elastic_rule", **_spec(technique_ids=["T9999"]).model_dump()),
            call("propose_elastic_rule", **_spec(query="FROM secret-hr | LIMIT 1").model_dump()),
            call(
                "propose_elastic_rule",
                **_spec(
                    query='FROM logs-zeek* | WHERE destination.ip == "198.51.100.9"'
                ).model_dump(),
            ),
            call("propose_elastic_rule", **good),
        ]
    )
    node_id, built = await engineer_detection(deps, operation, mission_id, finding)
    llm = deps.llm
    assert isinstance(llm, ScriptedLLM)
    feedback = [m["content"] for m in llm.calls[-1][1] if m["role"] == "tool"]
    assert "T9999" in feedback[0] and "rejected_scope" in feedback[1]
    assert "none of them involves the finding's entities" in feedback[2]

    assert built.kind == "elastic" and built.validation.ok
    assert set(built.files) == {
        f"rules/{built.slug}.toml", f"triage/{built.slug}.md", f"tests/{built.slug}.backtest.json",
        f"sigma/{built.slug}.yml",
    }  # fmt: skip
    assert built.backtest.fires_on_attack and built.backtest.total_hits == 30
    assert built.backtest.note and "shorter than 30 days" in built.backtest.note
    rule = tomllib.loads(built.files[f"rules/{built.slug}.toml"])["rule"]
    assert rule["threat"][0]["tactic"]["id"] == "TA0002" and "Check the process" in rule["note"]
    assert built.kibana_rule is not None and built.kibana_rule["enabled"] is False

    snap = await deps.hunt.snapshot(mission_id)
    (cand,) = snap.of("detection_candidate")
    (finding_node,) = snap.of("finding")
    assert cand.id == node_id and (finding_node.id, cand.id, "promotes_to") in snap.edges
    assert cand.props["status"] == "validated" and cand.created_by == "agent:detection_engineer"
    files = export_files(deps, cand)
    assert files[f"rules/{built.slug}.toml"].decode() == built.files[f"rules/{built.slug}.toml"]
    assert json.loads(files["kibana_rule.json"])["rule_id"] == rule["rule_id"]


class FakeSuricata:
    def __init__(self) -> None:
        self.tested: list[str] = []

    async def test_rule(self, rule: str) -> tuple[bool, str]:
        self.tested.append(rule)
        return ('content:"/checkin"' in rule, "E: detect: unknown keyword 'conten'")

    async def replay(self, rule: str, pcap: bytes, sid: int) -> int:
        return 4


async def test_engineer_validates_suricata_signatures_with_the_engine(
    deps: Deps, operation: Operation
) -> None:
    mission_id, finding = await _finding(deps, operation)
    base = {
        "name": "Beacon check-in URI",
        "description": "d",
        "severity": "medium",
        "triage_steps": ["a", "b", "c"],
        "evasion_variants": ["a renamed binary"],
        "scope": "behaviour",
    }
    deps.llm = ScriptedLLM(
        [
            call(
                "propose_suricata_rule",
                **base,
                rule='drop http any any -> any any (msg:"x"; sid:1;)',
            ),
            call(
                "propose_suricata_rule",
                **base,
                rule='alert http any any -> any any (msg:"x"; conten:"/checkin"; sid:1;)',
            ),
            call(
                "propose_suricata_rule",
                **base,
                rule='alert http any any -> any any (msg:"x"; http.uri; content:"/checkin"; sid:1;)',
            ),
        ]
    )
    runner = FakeSuricata()
    _, built = await engineer_detection(deps, operation, mission_id, finding, runner=runner)
    llm = deps.llm
    assert isinstance(llm, ScriptedLLM)
    feedback = [m["content"] for m in llm.calls[-1][1] if m["role"] == "tool"]
    assert "action must be `alert`" in feedback[0] and "suricata -T rejected" in feedback[1]
    assert built.kind == "suricata" and "suricata -T passed" in built.validation.checks
    assert any("no PCAP evidence" in s for s in built.validation.skipped)
    text = built.files[f"suricata/{built.slug}.rules"]
    sid = int(text.split("sid:")[1].split(";")[0])
    assert 9_100_000 <= sid < 10_000_000 and len(runner.tested) == 2

    deps.llm = ScriptedLLM([LLMResponse(content="I cannot")] * 4)
    with pytest.raises(DetectionError, match="no valid rule"):
        await engineer_detection(deps, operation, mission_id, finding, runner=runner)
    with pytest.raises(DetectionError, match="not found"):
        await engineer_detection(deps, operation, mission_id, "deadbeef")


# ------------------------------------------------------------------ publication is gated


async def test_publication_goes_through_approval_into_a_local_git_branch(
    deps: Deps, operation: Operation, tmp_path: Path
) -> None:
    mission_id, finding = await _finding(deps, operation)
    deps.llm = ScriptedLLM([call("propose_elastic_rule", **_spec().model_dump())])
    node_id, built = await engineer_detection(deps, operation, mission_id, finding)
    settings = deps.settings
    settings.evidence.root = deps.query.store.root  # type: ignore[attr-defined]
    settings.detection.repo_path = tmp_path / "rules-repo"
    settings.detection.kibana_spaces_allowlist = ["dev"]
    settings.siem.elastic.kibana_url = "https://kibana.test"  # a Kibana request needs a Kibana
    deps.actuator = Actuator(deps.sessions, settings)
    deps.actuator.register(actions.REPO_COMMIT, actions.repo_commit)
    deps.actuator.register(actions.KIBANA_RULE, actions.kibana_rule_create)

    with pytest.raises(ActionError, match="not allowed in operation"):
        await request_publication(deps, operation, mission_id, short(node_id), actor=ANALYST)
    allowed = operation.model_copy(
        update={"scope": make_scope(allowed_actions=[actions.REPO_COMMIT, actions.KIBANA_RULE])}
    )
    with pytest.raises(PublishError, match="not on the allowlist"):
        await request_publication(
            deps, allowed, mission_id, short(node_id), actor=ANALYST, kibana_space="production"
        )
    rows = await request_publication(
        deps, allowed, mission_id, short(node_id), actor=ANALYST, kibana_space="dev"
    )
    assert [r.kind for r in rows] == [actions.REPO_COMMIT, actions.KIBANA_RULE]
    assert all(r.status == "pending" for r in rows)
    assert not settings.detection.repo_path.exists()  # nothing written before approval
    assert "Backtest" in rows[0].params["description"] and rows[0].params["labels"] == [
        "DE::Budowa"
    ]

    done = await deps.actuator.decide(allowed, rows[0].id, approve=True, actor=ANALYST)
    assert done.status == "executed", done.result
    repo = settings.detection.repo_path
    branch = (done.result or {})["branch"]
    listed = subprocess.run(
        ["git", "-C", str(repo), "ls-tree", "-r", "--name-only", branch],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    assert f"rules/{built.slug}.toml" in listed and f"tests/{built.slug}.backtest.json" in listed
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert head == "main"  # the working branch is left as it was
    cand = await find_candidate(deps, mission_id, short(node_id))
    assert cand.props["title"] == _spec().name


async def test_repo_commit_refuses_paths_outside_rule_folders(
    deps: Deps, operation: Operation, tmp_path: Path
) -> None:
    settings = Settings()
    settings.evidence.root = tmp_path
    settings.detection.repo_path = tmp_path / "repo"
    with pytest.raises(ValueError, match="outside the rule folders"):
        await actions.repo_commit(
            settings,
            operation,
            {"files": {"../.git/hooks/pre-commit": "0" * 64}, "branch": "b", "title": "t"},
        )
    with pytest.raises(ValueError, match="invalid branch"):
        await actions.repo_commit(
            settings, operation, {"files": {}, "branch": "x; rm -rf /", "title": "t"}
        )


def _gitlab_settings(tmp_path: Path, content: bytes) -> tuple[Settings, str]:
    from ogar.evidence.store import FilesystemEvidenceStore

    sha, _ = FilesystemEvidenceStore(tmp_path).put(content)
    settings = Settings()
    settings.evidence.root = tmp_path
    settings.detection.gitlab.url = "https://gitlab.test"
    settings.detection.gitlab.project = "soc/rules"
    settings.detection.gitlab.token = SecretStr("glpat-test")
    return settings, sha


_MR = {"iid": 7, "web_url": "https://gitlab.test/soc/rules/-/merge_requests/7"}
_PARAMS = {"branch": "ogar/x", "title": "feat(detection): x", "description": "d", "labels": ["DE::Budowa"]}  # fmt: skip


async def test_gitlab_merge_request_commits_then_opens_mr_with_lifecycle_label(
    operation: Operation, tmp_path: Path
) -> None:
    settings, sha = _gitlab_settings(tmp_path, b"[rule]\nname = 'x'\n")
    seen: list[httpx.Request] = []

    def gitlab(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.raw_path.decode().endswith("/repository/branches/ogar%2Fx"):
            return httpx.Response(404, json={"message": "404 Branch Not Found"})
        if request.url.path.endswith("/repository/commits"):
            return httpx.Response(201, json={"id": "abc123"})
        return httpx.Response(201, json=_MR)

    result = await actions.gitlab_merge_request(
        settings, operation, {**_PARAMS, "files": {"rules/x.toml": sha}},
        transport=httpx.MockTransport(gitlab),
    )  # fmt: skip
    assert result == {
        "commit": "abc123",
        "merge_request": "https://gitlab.test/soc/rules/-/merge_requests/7",
        "iid": 7,
        "updated": False,
    }
    assert [r.method for r in seen] == ["GET", "POST", "POST"]
    commit, mr = (json.loads(r.content) for r in seen[1:])
    assert seen[0].url.raw_path.decode().startswith("/api/v4/projects/soc%2Frules/")
    assert seen[0].headers["private-token"] == "glpat-test"
    assert commit["actions"] == [
        {"action": "create", "file_path": "rules/x.toml", "content": "[rule]\nname = 'x'\n"}
    ]
    assert (
        commit["start_branch"] == "main"
        and mr["labels"] == "DE::Budowa"
        and mr["source_branch"] == "ogar/x"
    )


async def test_gitlab_republish_commits_on_existing_branch_and_reuses_open_mr(
    operation: Operation, tmp_path: Path
) -> None:
    import base64

    settings, sha = _gitlab_settings(tmp_path, b"new rule\n")
    seen: list[httpx.Request] = []

    def gitlab(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        path = request.url.raw_path.decode().split("?")[0]
        if path.endswith("/repository/branches/ogar%2Fx"):
            return httpx.Response(200, json={"name": "ogar/x", "commit": {"id": "old1"}})
        if path.endswith("/repository/files/rules%2Fx.toml"):
            return httpx.Response(200, json={"content": base64.b64encode(b"old rule\n").decode()})
        if path.endswith("/repository/files/tests%2Fx.json"):
            return httpx.Response(404, json={"message": "404 File Not Found"})
        if path.endswith("/repository/commits"):
            return httpx.Response(201, json={"id": "new2"})
        if path.endswith("/merge_requests") and request.method == "GET":
            assert request.url.params["source_branch"] == "ogar/x"
            assert request.url.params["state"] == "opened"
            return httpx.Response(200, json=[_MR])
        raise AssertionError(f"unexpected {request.method} {path}")

    result = await actions.gitlab_merge_request(
        settings, operation, {**_PARAMS, "files": {"rules/x.toml": sha, "tests/x.json": sha}},
        transport=httpx.MockTransport(gitlab),
    )  # fmt: skip
    assert result == {
        "commit": "new2",
        "merge_request": _MR["web_url"],
        "iid": 7,
        "updated": True,
    }
    (commit,) = (json.loads(r.content) for r in seen if r.url.path.endswith("/commits"))
    assert "start_branch" not in commit and commit["branch"] == "ogar/x"
    assert [(a["action"], a["file_path"]) for a in commit["actions"]] == [
        ("update", "rules/x.toml"),
        ("create", "tests/x.json"),
    ]
    assert not any(r.method == "POST" and r.url.path.endswith("/merge_requests") for r in seen)


async def test_gitlab_republish_of_identical_content_makes_no_commit_and_creates_missing_mr(
    operation: Operation, tmp_path: Path
) -> None:
    import base64

    settings, sha = _gitlab_settings(tmp_path, b"same\n")
    seen: list[httpx.Request] = []

    def gitlab(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        path = request.url.raw_path.decode().split("?")[0]
        if path.endswith("/repository/branches/ogar%2Fx"):
            return httpx.Response(200, json={"commit": {"id": "head1"}})
        if "/repository/files/" in path:
            return httpx.Response(200, json={"content": base64.b64encode(b"same\n").decode()})
        if path.endswith("/merge_requests") and request.method == "GET":
            return httpx.Response(200, json=[])
        if path.endswith("/merge_requests"):
            return httpx.Response(201, json=_MR)
        raise AssertionError(f"unexpected {request.method} {path}")

    result = await actions.gitlab_merge_request(
        settings, operation, {**_PARAMS, "files": {"rules/x.toml": sha}},
        transport=httpx.MockTransport(gitlab),
    )  # fmt: skip
    assert result["commit"] == "head1" and result["updated"] is True and result["iid"] == 7
    assert not any(r.url.path.endswith("/commits") for r in seen)


async def test_gitlab_client_refuses_requests_off_the_allowlist_before_any_io(
    tmp_path: Path,
) -> None:
    settings, _ = _gitlab_settings(tmp_path, b"x")
    hits: list[httpx.Request] = []

    def gitlab(request: httpx.Request) -> httpx.Response:
        hits.append(request)
        return httpx.Response(200, json={})

    client, project = actions._gitlab(settings, httpx.MockTransport(gitlab))
    try:
        await client.get(f"/projects/{project}/repository/branches/ogar%2Fx")  # allowed
        assert len(hits) == 1
        for method, path in [
            ("DELETE", f"/projects/{project}/repository/branches/ogar%2Fx"),
            ("PUT", f"/projects/{project}/merge_requests/7"),
            ("POST", f"/projects/{project}/repository/branches"),
            ("GET", "/projects/other%2Fproject/merge_requests"),
            ("GET", "/user"),
            ("GET", f"/projects/{project}/repository/files/..%2F..%2Fsecret"),
            ("GET", f"/projects/{project}/variables"),
        ]:
            with pytest.raises(WriteBlockedError):
                await client.request(method, path)
        assert len(hits) == 1  # nothing else reached the transport
    finally:
        await client.aclose()


def test_branch_validation_is_strict() -> None:
    assert actions._branch({"branch": "ogar/abc-1.2_x"}) == "ogar/abc-1.2_x"
    for bad in ("a..b", "a b", "a?x=1", "a;b", "", "a%2Fb"):
        with pytest.raises(ValueError, match="invalid branch"):
            actions._branch({"branch": bad})


async def test_repo_commit_republish_commits_on_top_of_existing_branch(
    operation: Operation, tmp_path: Path
) -> None:
    from ogar.evidence.store import FilesystemEvidenceStore

    store = FilesystemEvidenceStore(tmp_path)
    v1, _ = store.put(b"v1\n")
    v2, _ = store.put(b"v2\n")
    settings = Settings()
    settings.evidence.root = tmp_path
    settings.detection.repo_path = tmp_path / "repo"
    params = {"branch": "ogar/x", "title": "t", "description": "d"}
    first = await actions.repo_commit(
        settings, operation, {**params, "files": {"rules/x.toml": v1}}
    )
    again = await actions.repo_commit(
        settings, operation, {**params, "files": {"rules/x.toml": v1}}
    )
    assert first["updated"] is False and again["updated"] is True
    assert again["commit"] == first["commit"]  # identical content: no new commit
    third = await actions.repo_commit(
        settings, operation, {**params, "files": {"rules/x.toml": v2}}
    )
    assert third["updated"] is True and third["commit"] != first["commit"]
    repo = settings.detection.repo_path
    count = subprocess.run(
        ["git", "-C", str(repo), "rev-list", "--count", "main..ogar/x"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()  # fmt: skip
    assert count == "2"
    shown = subprocess.run(
        ["git", "-C", str(repo), "show", "ogar/x:rules/x.toml"],
        capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    assert shown == "v2\n"


async def test_kibana_writer_only_creates_disabled_rules_in_allowlisted_spaces() -> None:
    settings = Settings()
    settings.siem.elastic.kibana_url = "https://kibana.test"
    settings.detection.kibana_write_api_key = SecretStr("write-key")
    settings.detection.kibana_spaces_allowlist = ["dev"]
    seen: list[httpx.Request] = []

    def kibana(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"id": "so-1", "rule_id": "r-1", "enabled": False})

    writer = KibanaRuleWriter(settings, transport=httpx.MockTransport(kibana))
    with pytest.raises(WriteBlockedError):
        await writer.create_rule("default", {"name": "x"})
    with pytest.raises(WriteBlockedError):
        await writer.create_rule("dev/../default", {"name": "x"})
    assert seen == []
    result = await writer.create_rule("dev", {"name": "x", "enabled": True})
    assert result["space"] == "dev" and result["enabled"] is False
    (request,) = seen
    assert request.url.path == "/s/dev/api/detection_engine/rules" and request.headers["kbn-xsrf"]
    assert json.loads(request.content)["enabled"] is False  # forced, whatever the caller asked


async def test_issue_request_needs_gitlab_and_waits_for_approval(
    deps: Deps, operation: Operation
) -> None:
    from ogar.detection.publish import request_issue

    mission_id, finding = await _finding(deps, operation)
    deps.llm = ScriptedLLM([call("propose_elastic_rule", **_spec().model_dump())])
    node_id, _ = await engineer_detection(deps, operation, mission_id, finding)
    deps.actuator = Actuator(deps.sessions, deps.settings)
    deps.actuator.register(actions.GITLAB_ISSUE, actions.gitlab_issue)
    allowed = operation.model_copy(
        update={"scope": make_scope(allowed_actions=[actions.GITLAB_ISSUE])}
    )
    with pytest.raises(PublishError, match="no GitLab is configured"):
        await request_issue(deps, allowed, mission_id, short(node_id), actor=ANALYST)
    deps.settings.detection.gitlab.url = "https://gitlab.test"
    with pytest.raises(PublishError, match="unknown stage"):
        await request_issue(deps, allowed, mission_id, short(node_id), actor=ANALYST, stage="x")
    with pytest.raises(ActionError, match="not allowed in operation"):
        await request_issue(deps, operation, mission_id, short(node_id), actor=ANALYST)
    row = await request_issue(
        deps, allowed, mission_id, short(node_id), actor=ANALYST, note="too noisy on proxies"
    )
    assert row.status == "pending" and row.kind == actions.GITLAB_ISSUE
    assert row.params["labels"] == ["DE::Tuning"] and "too noisy" in row.params["description"]


# ------------------------------------------------------------------ sigma / rule consistency

ZEEK_QUERY = (
    'FROM logs-zeek* | WHERE event.dataset == "zeek.http" AND http.request.method == "GET" '
    'AND url.original LIKE "/api/v1/checkin?id=*" | KEEP @timestamp, source.ip'
)
ZEEK_SOURCES = [{"dataset": "zeek.http", "family": "zeek"}]
BAD_SIGMA = SigmaSpec(
    product="windows", category="network_connection",
    selection={"DestinationPort": "80", "Initiated": "true"},
)  # fmt: skip
GOOD_SIGMA = SigmaSpec(
    product="zeek", service="http",
    selection={"http.request.method": "GET", "url.original|startswith": "/api/v1/checkin?id="},
)  # fmt: skip


def _gate(spec: SigmaSpec, query: str = ZEEK_QUERY, known: set[str] | None = None) -> list[str]:
    text = artifacts.sigma_yaml(spec, title="t", description="d", technique_ids=[], level="low")
    ok, converted = artifacts.validate_sigma(text)
    assert ok  # pySigma is happy with both; that is exactly the problem
    return consistency.check_sigma(
        spec, converted=converted, language="esql", query=query,
        known_fields=known if known is not None else {"http.request.method", "url.original"},
        sources=ZEEK_SOURCES,
    )  # fmt: skip


def test_sigma_gate_rejects_the_observed_windows_port_80_twin() -> None:
    problems = _gate(BAD_SIGMA, known={"destination.port", "network.direction"})
    text = " | ".join(problems)
    assert "broader than the rule" in text and "/api/v1/checkin?id=*" in text
    assert "host logsource" in text and "'zeek'" in text


def test_sigma_gate_accepts_a_faithful_twin_and_flags_unknown_fields() -> None:
    assert _gate(GOOD_SIGMA) == []
    problems = _gate(GOOD_SIGMA, known={"http.request.method"})
    assert problems and "url.original" in problems[0] and "field caps" in problems[0]
    # contains-form of the same value is the same condition
    contains = GOOD_SIGMA.model_copy(
        update={"selection": {"url.original|contains": "/api/v1/checkin"}}
    )
    assert _gate(contains) == []


def test_sigma_gate_handles_in_or_and_endpoint_logsources() -> None:
    query = (
        'FROM logs-* | WHERE event.dataset == "endpoint.events.process" AND '
        '(process.name == "powershell.exe" OR process.name == "pwsh.exe")'
    )
    sources = [{"dataset": "endpoint.events.process", "family": "endpoint"}]
    spec = SigmaSpec(
        product="windows", category="process_creation", selection={"Image|endswith": "\\pwsh.exe"}
    )
    assert (
        consistency.check_sigma(
            spec,
            converted="process.executable:*",
            language="esql",
            query=query,
            known_fields={"process.executable"},
            sources=sources,
        )
        == []
    )
    sensor = spec.model_copy(update={"product": "zeek", "category": None, "service": "http"})
    (problem,) = consistency.check_sigma(
        sensor, converted="process.executable:*", language="esql", query=query,
        known_fields={"process.executable"}, sources=sources,
    )  # fmt: skip
    assert "network sensor" in problem


def test_sigma_gate_rejects_all_of_several_exact_values_on_one_field() -> None:
    # seen live: `destination.port|all: [23, 81, 5555, 2323]` next to a rule saying `in (...)`
    spec = GOOD_SIGMA.model_copy(
        update={
            "selection": {
                **GOOD_SIGMA.selection,
                "http.request.method|all": ["GET", "POST"],
            }
        }
    )
    text = " | ".join(_gate(spec))
    assert "never matches" in text and "http.request.method" in text
    # every fragment in one command line is a real condition, and one value is harmless
    fine = GOOD_SIGMA.model_copy(
        update={
            "selection": {
                **GOOD_SIGMA.selection,
                "url.original|contains|all": ["/api/", "checkin"],
                "http.request.method|all": ["GET"],
            }
        }
    )
    assert not [p for p in _gate(fine) if "never matches" in p]


async def test_engineer_gives_sigma_one_retry_then_drops_it_but_keeps_the_rule(
    deps: Deps, operation: Operation
) -> None:
    mission_id, finding = await _finding(deps, operation)
    wrong = {"category": "network_connection", "selection": {"DestinationPort": "443"}}
    spec = _spec(sigma=wrong).model_dump()
    deps.llm = ScriptedLLM(
        [call("propose_elastic_rule", **spec), call("propose_elastic_rule", **spec)]
    )
    _, built = await engineer_detection(deps, operation, mission_id, finding)
    llm = deps.llm
    assert isinstance(llm, ScriptedLLM)
    feedback = [m["content"] for m in llm.calls[-1][1] if m["role"] == "tool"]
    assert "inconsistent with it" in feedback[0] and "broader than the rule" in feedback[0]
    assert f"sigma/{built.slug}.yml" not in built.files
    assert any(
        s.startswith("sigma: dropped, inconsistent with the rule") for s in built.validation.skipped
    )
    assert not any("sigma" in c and "consistent" in c for c in built.validation.checks)
    assert built.validation.ok


# ------------------------------------------------------------------ suricata scope / recall


def test_suricata_scope_lint_and_fixed_sentence() -> None:
    pinned = 'alert tcp $HOME_NET any -> 203.0.113.7 80 (msg:"x"; content:"/checkin"; sid:1;)'
    wrong = consistency.check_suricata_scope(pinned, "behaviour")
    assert "203.0.113.7" in wrong.problems[0] and "scope" in wrong.problems[0]
    ioc = consistency.check_suricata_scope(pinned, "indicator")
    assert ioc.problems == []
    assert ioc.sentence == "Scope: indicator — fires only for destination 203.0.113.7"
    assert consistency.check_suricata_scope(pinned, "indicator", "pl").sentence.startswith(
        "Zakres: wskaźnik"
    )
    wide = 'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"x"; http.uri; content:"/c"; sid:1;)'
    ok = consistency.check_suricata_scope(wide, "behaviour")
    assert ok.problems == [] and ok.sentence == "Scope: behaviour — any destination"
    (pins_nothing,) = consistency.check_suricata_scope(wide, "indicator").problems
    assert "pins no address" in pins_nothing
    named = 'alert http any any -> any any (msg:"x"; http.host; content:"evil.test"; sid:1;)'
    assert consistency.check_suricata_scope(named, "indicator").sentence.endswith("name evil.test")
    assert consistency.check_suricata_scope(named, "behaviour").problems
    negated = 'alert tcp !10.0.0.0/8 any -> any 80 (msg:"x"; sid:1;)'
    assert consistency.check_suricata_scope(negated, "behaviour").problems == []


def test_low_recall_note_threshold() -> None:
    assert consistency.low_recall_note(2, 180, 2) is not None
    assert "2 time(s)" in (consistency.low_recall_note(2, 180, 2) or "")
    assert consistency.low_recall_note(90, 180, 5) is None  # exactly half is fine
    assert consistency.low_recall_note(3, None, 1) is None


async def test_engineer_rejects_scope_mismatch_and_records_low_recall(
    deps: Deps, operation: Operation
) -> None:
    mission_id, finding = await _finding(deps, operation)
    base = {"name": "Beacon", "description": "Beacon on any host", "severity": "medium",
            "triage_steps": ["a", "b", "c"], "evasion_variants": ["a renamed binary"]}  # fmt: skip
    pinned = 'alert tcp $HOME_NET any -> 203.0.113.7 80 (msg:"x"; content:"/checkin"; sid:1;)'
    deps.llm = ScriptedLLM(
        [
            call("propose_suricata_rule", **base, scope="behaviour", rule=pinned),
            call("propose_suricata_rule", **base, scope="indicator", rule=pinned),
        ]
    )
    _, built = await engineer_detection(deps, operation, mission_id, finding, runner=FakeSuricata())
    llm = deps.llm
    assert isinstance(llm, ScriptedLLM)
    feedback = [m["content"] for m in llm.calls[-1][1] if m["role"] == "tool"]
    assert "203.0.113.7" in feedback[0] and "behaviour" in feedback[0]
    text = built.files[f"triage/{built.slug}.md"]
    assert "Scope: indicator — fires only for destination 203.0.113.7" in text
    assert "Scope: indicator" in built.files[f"suricata/{built.slug}.rules"]


def test_report_lists_each_arkime_link_once() -> None:
    from ogar.agents.reporter import arkime_lines

    ref = {"deep_link": "http://arkime/x", "community_id": "1:abc"}
    lines = arkime_lines([ref, dict(ref), dict(ref), {"deep_link": None}], "sessions")
    assert lines == ["    - [Arkime](http://arkime/x) community_id `1:abc` (3 sessions)"]
    assert len(arkime_lines([ref, {**ref, "community_id": "1:def"}], "s")) == 2
