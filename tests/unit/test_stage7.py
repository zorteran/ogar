"""Stage 7: second SIEM (PPL), recurring hunts, hunt memory, MCP, RBAC, DOCX, environments."""

from __future__ import annotations

import io
import json
import uuid
import zipfile
from datetime import timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.api.app import app
from ogar.backends.base import QueryLanguage, QueryRequest, WriteBlockedError
from ogar.backends.opensearch import OpenSearchBackend
from ogar.config import ElasticConfig
from ogar.db.models import AuditLogRow
from ogar.domain.models import Operation, QueryContext, TimeRange
from ogar.export.docx import markdown_to_docx
from ogar.graphs.kinds import finding_match_key
from ogar.guard import ppl_inspect
from ogar.guard.esql_inspect import EsqlSyntaxError
from ogar.guard.policy import PolicyViolation
from ogar.hunt import recurring
from ogar.hunt.service import HuntError
from ogar.llm.client import ScriptedLLM
from ogar.mcpserver import server as mcp_server
from ogar.memory import store as memory
from ogar.services import auth
from ogar.services.query import QueryStatus
from tests.conftest import ANALYST, T0
from tests.helpers import C2, scripted_team

WINDOW = TimeRange(start=T0, end=T0 + timedelta(hours=1))


# ------------------------------------------------------------------ PPL guard + OpenSearch


def test_ppl_inspection_finds_targets_and_enforces_an_allowlist() -> None:
    info = ppl_inspect.inspect(
        "search source=logs-zeek*, `sonda1:logs-x` | where a = 'x|y' | stats count() by b | head 5"
    )
    assert info.targets == ["logs-zeek*", "sonda1:logs-x"] and info.commands == [
        "where",
        "stats",
        "head",
    ]
    assert info.tail.startswith("where a = 'x|y'")
    for bad in ("describe logs-a", "show datasources", "source=logs-a | lookup secret id",
                "source=logs-a | join secret", "source=[source=secret | fields x]",
                "source=logs-a | where a in [source=secret | fields a]", "source=logs-a | delete"):  # fmt: skip
        with pytest.raises((PolicyViolation, EsqlSyntaxError)):
            ppl_inspect.inspect(bad)
    for bad in ("", "where a = 1", "source=logs a", "source=logs-a | where a = 'unterminated"):
        with pytest.raises(EsqlSyntaxError):
            ppl_inspect.inspect(bad)


async def test_opensearch_backend_imposes_window_and_row_cap() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/_plugins/_ppl/_explain":
            return httpx.Response(
                500, text="Failed to explain the query due to error: no.such.field"
            )
        return httpx.Response(200, json={"schema": [{"name": "source.ip", "type": "string"}],
                                         "datarows": [["a"], ["b"], ["c"]]})  # fmt: skip

    backend = OpenSearchBackend(
        ElasticConfig(url="https://os.test:9200"), transport=httpx.MockTransport(handler)
    )
    request = QueryRequest(
        language=QueryLanguage.PPL,
        text="source=logs-* | where x = 1 | fields source.ip",
        time_range=WINDOW,
        max_rows=2,
    )
    result = await backend.execute(request)
    sent = json.loads(seen[0].content)["query"]
    assert sent == (
        "source=logs-* | where `@timestamp` >= TIMESTAMP('2026-11-01 00:00:00') and "
        "`@timestamp` < TIMESTAMP('2026-11-01 01:00:00') | where x = 1 | fields source.ip | head 3"
    )
    assert result.rows == [["a"], ["b"]] and result.truncated
    verdict = await backend.validate(request)
    assert verdict.ok is False and "no.such.field" in (verdict.error or "")
    with pytest.raises(WriteBlockedError):
        await backend._http.request("POST", "/_bulk")
    with pytest.raises(WriteBlockedError):
        await backend._http.request("POST", "/_plugins/_sql")


async def test_guard_applies_scope_to_ppl_and_refuses_the_wrong_environment(
    service: Any, ctx: QueryContext, backend: Any
) -> None:
    async def ppl_caps() -> Any:
        from ogar.backends.base import Capabilities

        return Capabilities(backend="memory", languages=(QueryLanguage.PPL,), dry_run=False)

    backend.capabilities = ppl_caps
    out = await service.run(ctx, language=QueryLanguage.PPL, text="source=secret-hr | head 5")
    assert out.status is QueryStatus.REJECTED_SCOPE
    out = await service.run(ctx, language=QueryLanguage.PPL, text="source=logs-zeek* | delete")
    assert out.status is QueryStatus.REJECTED_POLICY
    foreign = ctx.model_copy(
        update={"operation": ctx.operation.model_copy(update={"environment": "prod-east"})}
    )
    out = await service.run(foreign, language=QueryLanguage.PPL, text="source=logs-zeek* | head 5")
    assert out.status is QueryStatus.REJECTED_SCOPE and "prod-east" in (out.reason or "")
    assert backend.executed == []


# ------------------------------------------------------------------ recurring hunts


async def _mission(deps: Deps, operation: Operation) -> uuid.UUID:
    deps.llm = scripted_team()
    deps.settings.engine.planner_debounce_s = 0.0
    mission = await deps.hunt.create_mission(
        operation, title="C2", input_text="C2 beaconing", actor=ANALYST
    )
    await roles.run_intake(deps, operation, mission.id)
    await run_mission(deps, operation, mission.id)
    return mission.id


async def test_rerun_on_a_new_window_and_diff(deps: Deps, operation: Operation) -> None:
    first = await _mission(deps, operation)
    with pytest.raises(HuntError, match="inside the operation"):
        await recurring.clone_for_window(
            deps, operation, first, TimeRange(start=T0 - timedelta(days=60), end=T0), actor=ANALYST
        )
    # a window in which the beacon is absent: same hypotheses, different outcome
    quiet = TimeRange(start=T0 + timedelta(days=2), end=T0 + timedelta(days=3))
    again = await recurring.clone_for_window(deps, operation, first, quiet, actor=ANALYST)
    assert again.parent_mission_id == first and again.window_from is not None
    snap = await deps.hunt.snapshot(again.id)
    assert [h.props["status"] for h in snap.of("hypothesis")] == [
        "open"
    ]  # the telemetry-gap one is not copied

    seen: dict[str, str] = {}

    def quiet_team(messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> Any:
        import re

        from ogar.llm.client import call

        system, user = messages[0]["content"], messages[1]["content"]
        done = [
            c["function"]["name"]
            for m in messages
            if m["role"] == "assistant"
            for c in m.get("tool_calls", [])
        ]
        last = next((m["content"] for m in reversed(messages) if m["role"] == "tool"), "")
        if system.startswith("You are the planner"):
            if done:
                return (
                    call("close_mission", summary="quiet")
                    if "conclude_hypothesis" in done
                    else call("done")
                )
            if m := re.search(r"HYPOTHESIS (\w{8}) \[open\]", user):
                return call(
                    "assign_intent",
                    hypothesis_id=m.group(1),
                    description="check",
                    profile="network",
                )
            m = re.search(r"HYPOTHESIS (\w{8}) \[testing\]", user)
            assert m
            return call(
                "conclude_hypothesis",
                hypothesis_id=m.group(1),
                verdict="inconclusive",
                reason="nothing in this window",
            )
        if not done:
            seen["window"] = user
            return call("beacon_stats", dataset="zeek.connection")
        if done[-1] == "beacon_stats":
            seen["stats"] = last
            ledger = re.search(r"ledger_id: (\w{8})", last)
            assert ledger
            return call(
                "record_observation",
                text="no regular traffic",
                ledger_id=ledger.group(1),
                stance="refutes",
            )
        return call("finish", outcome="nothing")

    deps.llm = ScriptedLLM(quiet_team)
    await run_mission(deps, operation, again.id)
    assert "connections analysed: 0" in seen["stats"]  # the mission window was applied to the query
    assert quiet.start.isoformat() in seen["window"]

    diff = await recurring.diff_missions(deps, first, again.id)
    assert diff.gone_findings == [f"Regular beaconing to {C2}"] and C2 in diff.gone_entities
    assert any("supported -> inconclusive" in v for v in diff.verdict_changes)
    assert not diff.new_findings and "no longer present" in diff.render()
    assert (
        await recurring.diff_missions(deps, first, first)
    ).render() == "no change against the previous run"

    schedule = await recurring.add_schedule(
        deps, operation, first, interval_hours=24, window_hours=6, actor=ANALYST
    )
    assert [s.id for s in await recurring.due_schedules(deps)] == [schedule.id]
    now = T0 + timedelta(days=1)
    window = recurring.schedule_window(schedule, operation, now)
    assert window is not None and window.end == now and window.start == now - timedelta(hours=6)
    assert recurring.schedule_window(schedule, operation, T0 - timedelta(days=30)) is None
    await recurring.mark_run(deps, schedule.id, again.id, now)
    assert await recurring.due_schedules(deps, now + timedelta(hours=23)) == []
    assert len(await recurring.due_schedules(deps, now + timedelta(hours=25))) == 1

    # overlapping run-due calls: only one may take the slot; a released slot is due again
    (due,) = await recurring.due_schedules(deps, now + timedelta(hours=25))
    previous = due.last_run_at
    assert await recurring.claim_schedule(deps, due, now + timedelta(hours=25))
    assert not await recurring.claim_schedule(deps, due, now + timedelta(hours=25))
    assert await recurring.due_schedules(deps, now + timedelta(hours=26)) == []
    await recurring.release_schedule(deps, due, previous, reason="sigterm")
    assert len(await recurring.due_schedules(deps, now + timedelta(hours=25))) == 1
    async with deps.sessions() as session:
        actions = [
            a.action
            for a in (await session.execute(select(AuditLogRow).order_by(AuditLogRow.id))).scalars()
            if a.action.startswith("schedule.")
        ]
    assert actions == [
        "schedule.created", "schedule.completed", "schedule.fired", "schedule.skipped",
        "schedule.released",
    ]  # fmt: skip


# ------------------------------------------------------------------ hunt memory


async def test_memory_remembers_missions_and_recalls_lexically(
    deps: Deps, operation: Operation
) -> None:
    mission_id = await _mission(deps, operation)
    assert await memory.remember_mission(deps, mission_id) == 4  # 2 hypotheses, 1 query, 1 gap
    assert await memory.remember_mission(deps, mission_id) == 0  # idempotent
    found = await memory.recall(deps, "regular connections beacon C2 zeek.connection")
    assert found and found[0].kind == "hypothesis" and "supported" in found[0].text
    assert found[0].meta["mission"] == "C2" and found[0].score > 0.2
    gaps = await memory.recall(
        deps, "SMB lateral movement admin shares", kinds=("gap", "hypothesis")
    )
    assert any("zeek.smb" in m.text for m in gaps)
    assert await memory.recall(deps, "kubernetes pod escape") == []
    assert "RELEVANT PAST HUNTS" in memory.render(found) and memory.render([]) == ""

    # a new mission's intake is shown what earlier hunts established
    deps.llm = scripted_team()
    new = await deps.hunt.create_mission(
        operation, title="again", input_text="regular beacon connections to C2", actor=ANALYST
    )
    await roles.run_intake(deps, operation, new.id)
    llm = deps.llm
    assert isinstance(llm, ScriptedLLM)
    assert "RELEVANT PAST HUNTS" in llm.calls[0][1][1]["content"]


async def test_memory_uses_embeddings_when_a_model_is_configured(
    deps: Deps, operation: Operation
) -> None:
    mission_id = await _mission(deps, operation)
    deps.settings.llm.embedding_model = "test-embed"
    calls: list[list[str]] = []

    def embed(request: httpx.Request) -> httpx.Response:
        texts = json.loads(request.content)["input"]
        calls.append(texts)

        # toy embedding: [mentions beacon/regular, mentions smb, bias]
        def vec(t):
            return [
                float("regular" in t.lower() or "beacon" in t.lower()),
                float("smb" in t.lower()),
                0.1,
            ]

        return httpx.Response(
            200, json={"data": [{"index": i, "embedding": vec(t)} for i, t in enumerate(texts)]}
        )

    deps.embedding_transport = httpx.MockTransport(embed)
    assert await memory.remember_mission(deps, mission_id) == 4
    found = await memory.recall(deps, "beacon", k=2)
    assert len(calls) == 2 and found[0].score > 0.9 and "regular" in found[0].text.lower()
    smb = await memory.recall(deps, "smb", k=1)
    assert "smb" in smb[0].text.lower()


# ------------------------------------------------------------------ MCP


async def test_mcp_tools_go_through_the_same_rules(deps: Deps, operation: Operation) -> None:
    mission_id = await _mission(deps, operation)
    ops = await mcp_server.tool_list_operations(deps)
    assert ops[0]["name"] == "op-test" and ops[0]["index_patterns"] == ["logs-*"]
    findings = await mcp_server.tool_get_findings(deps, str(mission_id))
    assert findings["status"] == "closed" and findings["findings"][0]["title"].endswith(C2)
    assert len(findings["findings"][0]["evidence"][0]["sha256"]) == 64 and findings["gaps"]
    ok = await mcp_server.tool_run_query(deps, "op-test", "FROM logs-zeek* | STATS n = COUNT(*)")
    assert "status: ok" in ok and "n=40" in ok
    blocked = await mcp_server.tool_run_query(deps, "op-test", "FROM secret-hr | LIMIT 1")
    assert "rejected_scope" in blocked and "REJECTED" in blocked
    created = await mcp_server.tool_create_mission(deps, "op-test", "Check DNS tunnelling")
    assert created["status"] == "open"
    mission = await deps.hunt.get_mission(uuid.UUID(created["mission_id"]))
    assert mission.created_by == "agent:mcp-client" and mission.input_kind == "mcp"
    rows = await mcp_server.tool_coverage(deps, "op-test", only_focus=False)
    assert rows and {"technique", "host_telemetry", "gaps"} <= set(rows[0])
    names = [t.name for t in await mcp_server.build_server(deps.settings).list_tools()]
    assert names == ["list_operations", "create_mission", "get_findings", "coverage", "run_query"]


# ------------------------------------------------------------------ RBAC


async def test_api_roles_gate_reads_writes_and_approvals(deps: Deps, operation: Operation) -> None:
    from ogar.actuator.service import Actuator
    from ogar.config import Settings

    async def noop(settings: Settings, op: Operation, params: dict[str, Any]) -> dict[str, Any]:
        return {"done": True}

    deps.settings.api.auth = "token"
    deps.actuator = Actuator(deps.sessions, deps.settings)
    deps.actuator.register("arkime.tag_sessions", noop)
    async with deps.sessions() as session, session.begin():
        tokens = {
            role: await auth.create_token(session, name=f"user-{role}", role=role, actor=ANALYST)
            for role in ("viewer", "analyst", "lead")
        }
        with pytest.raises(auth.AuthError):
            await auth.create_token(session, name="x", role="root", actor=ANALYST)
        from ogar.db.models import OperationRow

        row = await session.get(OperationRow, operation.id)
        assert row is not None
        row.scope = row.scope | {"allowed_actions": ["arkime.tag_sessions"]}
    allowed = operation.model_copy(
        update={
            "scope": operation.scope.model_copy(update={"allowed_actions": ["arkime.tag_sessions"]})
        }
    )
    action = await deps.actuator.request(
        allowed, kind="arkime.tag_sessions", summary="tag", params={}, actor=ANALYST
    )

    app.state.deps, app.state.tasks = deps, set()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:

        def hdr(role: str) -> dict[str, str]:
            return {"Authorization": f"Bearer {tokens[role]}"}

        assert (await http.get("/api/operations")).status_code == 401
        assert (
            await http.get("/api/operations", headers={"Authorization": "Bearer nope"})
        ).status_code == 401
        assert (await http.get("/healthz")).status_code == 200
        assert (await http.get("/api/operations", headers=hdr("viewer"))).status_code == 200
        url = f"/api/operations/{operation.id}/missions"
        body = {"input_text": "Look for C2", "start": False}
        assert (await http.post(url, json=body, headers=hdr("viewer"))).status_code == 403
        created = await http.post(url, json=body, headers=hdr("analyst"))
        assert created.status_code == 201
        state = (
            await http.get(f"/api/missions/{created.json()['id']}", headers=hdr("viewer"))
        ).json()
        assert state["mission"]["created_by"] == "human:user-analyst"  # attribution from the token

        decide = f"/api/operations/{operation.id}/actions/{action.id}/decision"
        assert (
            await http.post(decide, json={"approve": True}, headers=hdr("analyst"))
        ).status_code == 403
        listed = (
            await http.get(f"/api/operations/{operation.id}/actions", headers=hdr("viewer"))
        ).json()
        assert listed[0]["status"] == "pending"
        approved = await http.post(decide, json={"approve": True}, headers=hdr("lead"))
        assert approved.status_code == 200 and approved.json()["status"] == "executed"
        assert approved.json()["decided_by"] == "human:user-lead"
        assert (
            await http.post(decide, json={"approve": True}, headers=hdr("lead"))
        ).status_code == 409

        status = (
            await http.get(f"/api/operations/{operation.id}/status", headers=hdr("viewer"))
        ).json()
        assert status["phase"] == "prepare" and len(status["phases"]) == 5
        assert (await http.get("/", headers=hdr("viewer"))).headers["x-frame-options"] == "DENY"

        async with deps.sessions() as session, session.begin():
            await auth.revoke_token(session, name="user-viewer", actor=ANALYST)
        assert (await http.get("/api/operations", headers=hdr("viewer"))).status_code == 401


def test_docx_export_keeps_structure() -> None:
    md = "# Raport\n\n**Klauzula:** JAWNE\n\n## Ustalenia\n\n- pierwszy `kod`\n  - zagnieżdżony\n\n| a | b |\n|---|---|\n| 1 | x\\|y |\n\n1. krok\n\n[link](https://example.test)\n"
    data = markdown_to_docx(md, classification="JAWNE")
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        document = zf.read("word/document.xml").decode()
        header = zf.read("word/header1.xml").decode()
    assert "Raport" in document and "Ustalenia" in document and "zagnieżdżony" in document
    assert "x|y" in document and "link (https://example.test)" in document and "JAWNE" in header
    assert "<w:tbl>" in document and "**" not in document


# ------------------------------------------------------------------ diff matches findings by content


class _Node:
    def __init__(self, **props: Any) -> None:
        self.props = props
        self.dedup_key = "unused"


class _Snap:
    def __init__(self, findings: list[_Node]) -> None:
        self._findings = findings

    def of(self, kind: str) -> list[_Node]:
        return self._findings if kind == "finding" else []


async def _diff(old: list[_Node], new: list[_Node]) -> recurring.MissionDiff:
    snaps = {uuid.UUID(int=1): _Snap(old), uuid.UUID(int=2): _Snap(new)}

    class _Hunt:
        async def snapshot(self, mission_id: uuid.UUID) -> _Snap:
            return snaps[mission_id]

    class _Reviews:
        async def reviews_for(self, environment: str, keys: Any) -> dict[str, Any]:
            return {}

    class _Deps:
        hunt = _Hunt()
        reviews = _Reviews()

    return await recurring.diff_missions(
        _Deps(),  # type: ignore[arg-type]
        uuid.UUID(int=1),
        uuid.UUID(int=2),
        environment="default",
    )


async def test_diff_matches_findings_by_techniques_and_entities_not_title() -> None:
    old = _Node(title="DNS tunnelling to evil.example", technique_ids=["T1071.004", "T1048"],
                entities=["evil.example", "10.0.0.5"])  # fmt: skip
    new = _Node(title="Suspected DNS exfiltration via evil.example", technique_ids=["T1048", "T1071.004"],
                entities=["10.0.0.5", "evil.example"])  # fmt: skip
    diff = await _diff([old], [new])
    assert not diff.new_findings and not diff.gone_findings
    assert diff.still_present == ["Suspected DNS exfiltration via evil.example"]
    assert not diff.changed
    # the key also ignores case/whitespace noise in stored entities
    noisy = _Node(
        title="x", technique_ids=["t1048", "T1071.004"], entities=[" EVIL.example", "10.0.0.5"]
    )
    assert finding_match_key(noisy.props) == finding_match_key(old.props)


async def test_diff_reports_a_genuinely_new_entity_set_as_new() -> None:
    old = _Node(title="Beaconing", technique_ids=["T1071"], entities=["10.0.0.5"])
    new = _Node(title="Beaconing", technique_ids=["T1071"], entities=["10.0.0.5", "10.0.0.9"])
    diff = await _diff([old], [new])
    assert diff.new_findings == ["Beaconing"] and diff.gone_findings == ["Beaconing"]
    assert diff.new_entities == ["10.0.0.9"]


async def test_diff_falls_back_to_normalised_title_without_techniques_or_entities() -> None:
    a = _Node(title="Odd  Thing ", technique_ids=[], entities=[])
    same = _Node(title="odd thing", technique_ids=[], entities=[])
    other = _Node(title="Something else", entities=[])
    diff = await _diff([a], [same])
    assert not diff.new_findings and not diff.gone_findings
    diff = await _diff([a], [other])
    assert diff.new_findings == ["Something else"] and diff.gone_findings == ["Odd  Thing "]


def test_windows_ssh_runner_sends_the_test_as_one_encoded_argument() -> None:
    import base64

    from ogar.config import EmulationConfig, EmulationHost, Settings
    from ogar.emulation.service import _argv

    host = EmulationHost(name="dc", runner="ssh", target="lab\\admin@10.0.0.1", platform="windows")
    settings = Settings(
        emulation=EmulationConfig(hosts=[host], ssh_options=["-o", "BatchMode=yes"])
    )
    ps = "Get-ADUser -Filter \"name -like 'a*'\" | % { $_.Name }"
    argv = _argv(settings, host, "powershell", ps)
    assert argv[:4] == ["ssh", "-o", "BatchMode=yes", "lab\\admin@10.0.0.1"]
    remote = argv[4]
    assert remote.startswith("powershell -NoProfile -NonInteractive -EncodedCommand ")
    assert base64.b64decode(remote.rsplit(" ", 1)[1]).decode("utf-16-le") == ps  # untouched
    assert "'" not in remote and '"' not in remote  # nothing left for cmd.exe to reinterpret
    cmd = _argv(settings, host, "command_prompt", 'net group "Domain Admins" /domain\nwhoami /all')
    script = base64.b64decode(cmd[4].rsplit(" ", 1)[1]).decode("utf-16-le")
    assert 'net group "Domain Admins" /domain\nwhoami /all' in script and "cmd.exe /c $f" in script


def test_elevated_tests_need_an_explicit_lab_switch() -> None:
    from ogar.config import EmulationConfig, Settings
    from ogar.emulation.atomics import AtomicTest
    from ogar.emulation.service import EmulationError, _check_elevation

    test = AtomicTest(
        technique_id="T1003.001", name="x", guid="g", platforms=["windows"], executor="powershell",
        command="x", elevation_required=True,
    )  # fmt: skip
    with pytest.raises(EmulationError, match="allow_elevation"):
        _check_elevation(Settings(), test)
    _check_elevation(Settings(emulation=EmulationConfig(allow_elevation=True)), test)
