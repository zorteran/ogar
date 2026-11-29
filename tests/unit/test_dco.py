"""Stage 5: baseline and anomalies, terrain, phases, DCO reports, archive, mainagent."""

from __future__ import annotations

import io
import json
import zipfile
from datetime import timedelta
from pathlib import Path
from typing import Any, get_args

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import StaticPool

from ogar.agents import mainagent, roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.agents.reporter import build_report
from ogar.db.models import AuditLogRow, Base, GraphNodeRow, MissionRow, QueryLedgerRow
from ogar.db.session import make_session_factory
from ogar.dco import archive, phases, reports
from ogar.dco.baseline import Anomaly, anomaly_mission_input, compute_baseline, diff
from ogar.dco.terrain import TerrainError, import_terrain, parse_csv
from ogar.domain.models import Operation, Phase, TimeRange
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.graphs import store
from ogar.graphs.kinds import Baseline, Gap, Graph, HostInventory, KeyTerrain, Sensor
from ogar.llm.client import LLMResponse, ScriptedLLM, call
from tests.conftest import ANALYST, T0
from tests.helpers import C2, scripted_team

CSV = """type,name,cidrs,hosts,ips,segment,criticality,owner,note
segment,DMZ,10.0.0.0/24;10.0.1.0/24,,,,,,strefa zdemilitaryzowana
key_terrain,Kontroler domeny,,dc-01;dc-02,10.0.0.5,DMZ,critical,IT,AD
key_terrain,Serwer plików,,fs-01,10.0.0.77,,medium,,
"""


def test_terrain_csv_is_validated() -> None:
    segments, terrain = parse_csv(CSV)
    assert segments[0].cidrs == ["10.0.0.0/24", "10.0.1.0/24"]
    assert terrain[0].criticality == "critical" and terrain[0].hosts == ["dc-01", "dc-02"]
    for bad in ("name\nx\n", "type,name\nrouter,x\n", "type,name,cidrs\nsegment,A,not-a-cidr\n",
                "type,name,ips\nkey_terrain,A,999.1.1.1\n", "type,name,criticality\nkey_terrain,A,huge\n"):  # fmt: skip
        with pytest.raises(TerrainError):
            parse_csv(bad)


def _baseline(label: str, **sections: list[tuple[str, int]]) -> Baseline:
    return Baseline(label=label, window_from="a", window_to="b", computed_at="c", sections=sections)


def test_diff_finds_new_and_grown_and_ranks_key_terrain_first() -> None:
    reference = _baseline(
        "ref",
        destinations=[("198.51.100.9", 100), ("10.0.0.9", 50)],
        top_talkers=[("10.0.0.5", 10), ("10.0.0.8", 10)],
    )
    current = _baseline(
        "cur",
        destinations=[("198.51.100.9", 110), ("8.8.4.4", 40), ("10.0.0.200", 40), ("192.0.2.1", 2)],
        top_talkers=[("10.0.0.5", 90), ("10.0.0.8", 12), ("10.0.0.77", 3)],
        dns_domains=[("only-in-current.test", 99)],
    )
    terrain = [
        KeyTerrain(name="DC", ips=["10.0.0.5"], criticality="critical"),
        KeyTerrain(name="FS", ips=["10.0.0.77"], criticality="medium"),
    ]
    found = diff(reference, current, terrain)
    by_key = {a.key: a for a in found}
    assert set(by_key) == {"8.8.4.4", "10.0.0.200", "10.0.0.5", "10.0.0.77"}
    assert (
        by_key["8.8.4.4"].kind == "new" and by_key["8.8.4.4"].score > by_key["10.0.0.200"].score
    )  # external
    assert by_key["10.0.0.5"].kind == "volume" and by_key["10.0.0.5"].key_terrain == ["DC"]
    assert by_key["10.0.0.77"].count == 3  # below the noise floor, kept because it is key terrain
    assert (
        "192.0.2.1" not in by_key and "only-in-current.test" not in by_key
    )  # no reference section
    text = anomaly_mission_input(found)
    assert "ANOMALY AGAINST BASELINE" in text and "touches key terrain: DC" in text
    assert diff(reference, reference, terrain) == []
    assert isinstance(found[0], Anomaly)


async def test_baseline_is_computed_through_the_guard(deps: Deps, operation: Operation) -> None:
    window = TimeRange(start=T0, end=T0 + timedelta(minutes=5))
    result = await compute_baseline(deps, operation, label="Reference", window=window)
    assert (
        dict(result.sections["top_talkers"])["10.0.0.5"] == 8
    )  # 5 zeek + 3 suricata in the window
    assert set(result.sections) == {"top_talkers", "destinations"}
    assert "dns_domains" in result.skipped and "fields not present" in result.skipped["dns_domains"]
    async with deps.sessions() as session:
        node = await store.find_node(
            session,
            graph=Graph.ENV,
            scope=str(operation.id),
            kind="baseline",
            dedup_key="reference",
        )
        assert node is not None and len(node.props["ledger_ids"]) == 2
        actors = set((await session.execute(select(QueryLedgerRow.actor))).scalars())
    assert "system:baseline" in actors


async def _run_one_mission(deps: Deps, operation: Operation) -> MissionRow:
    deps.llm = scripted_team()
    deps.settings.engine.planner_debounce_s = 0.0
    mission = await deps.hunt.create_mission(
        operation, title="C2", input_text="C2 beaconing", actor=ANALYST
    )
    await roles.run_intake(deps, operation, mission.id)
    await run_mission(deps, operation, mission.id)
    await build_report(deps, operation, mission.id)
    return mission


async def test_phase_checklist_gates_advancement(
    deps: Deps, operation: Operation, tmp_path: Path
) -> None:
    async with deps.sessions() as session:
        items = {i.key: i for i in await phases.checklist(session, operation)}
        assert items["scope"].done and items["discovery"].done
        assert (
            not items["focus"].done
            and not items["visibility"].done
            and not items["key_terrain"].done
        )
        with pytest.raises(phases.PhaseError, match="Przygotowanie wywiadowcze"):
            await phases.advance(session, operation, actor=ANALYST)
    async with deps.sessions() as session, session.begin():
        assert await phases.advance(session, operation, actor=ANALYST, force=True) is Phase.TERRAIN
    terrain_op = operation.model_copy(update={"phase": Phase.TERRAIN})
    csv_path = tmp_path / "terrain.csv"
    csv_path.write_text(CSV)
    async with deps.sessions() as session, session.begin():
        assert await import_terrain(session, terrain_op, csv_path, actor=ANALYST) == (1, 2)
        for kind in ("zeek", "suricata"):
            await store.upsert_node(
                session, graph=Graph.ENV, scope=str(operation.id), kind="sensor",
                props=Sensor(name="sonda-dmz", sensor_kind=kind, direction="north-south"),  # type: ignore[arg-type]
                classification="JAWNE", actor=ANALYST,
            )  # fmt: skip
    await compute_baseline(deps, terrain_op, label="reference")
    async with deps.sessions() as session, session.begin():
        items = {i.key: i for i in await phases.checklist(session, terrain_op)}
        assert all(items[k].done for k in ("discovery", "visibility", "key_terrain", "baseline"))
        assert await phases.advance(session, terrain_op, actor=ANALYST) is Phase.HUNT
    async with deps.sessions() as session:
        audit = (
            (
                await session.execute(
                    select(AuditLogRow).where(AuditLogRow.action == "operation.phase")
                )
            )
            .scalars()
            .all()
        )
    assert [a.outcome for a in audit] == ["forced", "ok"]
    assert audit[0].detail["open_items"] and audit[1].detail["to"] == "hunt"


async def test_sitrep_final_report_handover_and_aar(deps: Deps, operation: Operation) -> None:
    mission = await _run_one_mission(deps, operation)
    await deps.hunt.record_lead(mission.id, text="sprawdzić 10.0.0.77", actor=ANALYST)
    deps.llm = ScriptedLLM(lambda m, t: LLMResponse(content="Sytuacja: potwierdzono beaconing."))

    text = await reports.sitrep(deps, operation, hours=24)
    assert (
        text.startswith("# SITREP — operacja op-test")
        and "Sytuacja: potwierdzono beaconing." in text
    )
    assert (
        f"Regular beaconing to {C2}" in text
        and "sprawdzić 10.0.0.77" in text
        and "(nieprzypisany)" in text
    )
    assert "Misje rozpoczęte: 1, zamknięte: 1" in text and "zeek.smb" in text
    assert "[x] Zakres/ROE zdefiniowany jako kod" in text

    # every gap kind must have a recommendation: an unknown kind used to crash the report
    for kind in get_args(Gap.model_fields["missing"].annotation):
        # data_source must name a dataset discovery does not have (ADR-029)
        subject = "zeek.smb" if kind == "data_source" else f"subject-{kind}"
        await deps.hunt.record_gap(
            mission.id,
            description=f"gap of kind {kind}",
            missing=kind,
            technique_ids=[],
            subject=subject,
            actor=ANALYST,
        )

    final = await reports.final_report(deps, operation)
    assert "| sonda-dmz | zeek |" in final and "## 7. Rekomendacje" in final
    assert "Zainstaluj agenta na hostach bez telemetrii:** subject-host_coverage" in final
    assert "Uruchom zbieranie brakującej telemetrii:** zeek.smb" in final
    assert "OGAR nie prowadzi response" in final

    package = await reports.handover_package(deps, operation)
    with zipfile.ZipFile(io.BytesIO(package)) as zf:
        names = set(zf.namelist())
        findings = json.loads(zf.read("findings.json"))
        layer = json.loads(zf.read("navigator/gaps.json"))
    assert {"README.md", "raport_koncowy.md", "findings.json", "luki_telemetryczne.json", "rekomendacje.md",
            "navigator/telemetry.json", f"misje/{mission.id}.md"} <= names  # fmt: skip
    assert findings[0]["title"].endswith(C2) and layer["domain"] == "enterprise-attack"

    aar = await reports.aar(deps, operation)
    assert "## Hipotezy jałowe i dlaczego" in aar and "zeek.smb" in aar
    assert "FROM logs-*" in aar  # the productive query is offered for reuse

    deps.llm = ScriptedLLM([])  # LLM down: reports still come out, and say so
    degraded = await reports.sitrep(deps, operation)
    assert "LLM summary unavailable" in degraded and f"Regular beaconing to {C2}" in degraded
    async with deps.sessions() as session:
        items = {i.key: i for i in await phases.checklist(session, operation)}
    assert items["handover"].done and items["aar"].done and items["missions_closed"].done


async def test_operation_archive_round_trip_loses_nothing(
    deps: Deps, operation: Operation, tmp_path: Path
) -> None:
    mission = await _run_one_mission(deps, operation)
    await deps.hunt.todo_add(mission.id, "krok 1", [])
    second = await deps.hunt.todo_add(mission.id, "krok 2", [1])
    async with deps.sessions() as session, session.begin():  # the host inventory must travel too
        await store.upsert_node(
            session, graph=Graph.ENV, scope=str(operation.id), kind="host_inventory",
            props=HostInventory(hosts=["ws-01"], source="t", imported_at="2026-01-01T00:00:00Z"),
            classification="JAWNE", actor=ANALYST,
        )  # fmt: skip
    source_store = deps.query.store
    data = await archive.export_operation(deps.sessions, source_store, operation.id, actor=ANALYST)
    before = await archive.digest(deps.sessions, operation.id)
    manifest, tables, evidence = archive.read_archive(data)
    assert manifest["operation_name"] == "op-test" and manifest["tables"]["mission"]["rows"] == 1
    assert (
        tables["query_ledger"]
        and len(evidence) == manifest["tables"]["evidence_object"]["rows"] >= 1
    )
    assert any(
        n["graph"] == "threat" for n in tables["graph_node"]
    )  # anchored technique travels too

    # a second, empty instance - but one that already has its own copy of the ATT&CK graph
    engine = create_async_engine(
        "sqlite+aiosqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    home = make_session_factory(engine)
    from ogar.attack.stix_loader import load_bundle
    from ogar.domain.models import SYSTEM
    from tests.helpers import BUNDLE

    async with home() as session, session.begin():
        await load_bundle(session, BUNDLE, classification="JAWNE", actor=SYSTEM)
    home_store = FilesystemEvidenceStore(tmp_path / "home-evidence")

    inserted = await archive.import_operation(home, home_store, data, actor=ANALYST)
    assert inserted["operation"] == 1 and inserted["mission"] == 1 and inserted["planner_todo"] == 2
    assert inserted["query_ledger"] == manifest["tables"]["query_ledger"]["rows"]
    assert await archive.digest(home, operation.id) == before  # nothing lost, nothing altered
    for sha in manifest["evidence"]:
        assert home_store.get(sha) == source_store.get(sha)
    async with home() as session:
        techniques = await session.scalar(
            select(func.count()).select_from(GraphNodeRow).where(GraphNodeRow.kind == "technique")
        )
        assert techniques == 4  # re-mapped onto the home instance's nodes, not duplicated
        from ogar.db.models import PlannerTodoRow

        todos = (
            (await session.execute(select(PlannerTodoRow).order_by(PlannerTodoRow.id)))
            .scalars()
            .all()
        )
        assert todos[1].depends_on == {"ids": [todos[0].id]} and second

    again = await archive.import_operation(home, home_store, data, actor=ANALYST)
    assert set(again.values()) == {0}  # idempotent
    assert await archive.digest(home, operation.id) == before

    tampered = bytearray(data)
    tampered[len(tampered) // 2] ^= 0xFF
    with pytest.raises(archive.ArchiveError):
        archive.read_archive(bytes(tampered))
    await engine.dispose()


async def test_mainagent_acts_for_the_analyst_and_answers_from_state(
    deps: Deps, operation: Operation
) -> None:
    mission = await _run_one_mission(deps, operation)
    await deps.hunt.set_status(mission.id, "running")  # a closed mission offers no hint tool
    lead_id = await deps.hunt.record_lead(mission.id, text="look at 10.0.0.77", actor=ANALYST)
    seen: dict[str, Any] = {}

    def script(messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> LLMResponse:
        seen["user"] = messages[1]["content"]
        done = [
            c["function"]["name"]
            for m in messages
            if m["role"] == "assistant"
            for c in m.get("tool_calls", [])
        ]
        steps = [
            call(
                "add_hypothesis",
                statement="If DNS is abused we see it in zeek.dns",
                data_sources=["zeek.dns"],
            ),
            call("add_hint", text="sprawdź też ruch do 198.51.100.9"),
            call("set_lead", lead_id=lead_id.hex[:8], status="accepted", assignee="anna"),
            call("answer", text=f"Potwierdzono beaconing do {C2}."),
        ]
        return steps[len(done)]

    deps.llm = ScriptedLLM(script)
    reply, actions = await mainagent.chat(
        deps, operation, mission.id, "co wiemy? dodaj trop DNS", analyst=ANALYST
    )
    assert (
        reply == f"Potwierdzono beaconing do {C2}." and len(actions) == 2
    )  # the bad hypothesis is not an action
    assert "ANALYST (tester): co wiemy?" in seen["user"] and "FINDING" in seen["user"]
    llm = deps.llm
    assert isinstance(llm, ScriptedLLM)
    feedback = [m["content"] for m in llm.calls[-1][1] if m["role"] == "tool"]
    assert "zeek.dns" in feedback[0] and "not present in this environment" in feedback[0]
    snap = await deps.hunt.snapshot(mission.id)
    (lead,) = snap.of("lead")
    assert lead.props["status"] == "accepted" and lead.props["assignee"] == "anna"
    note = snap.of("note")[-1]
    assert note.created_by == "agent:mainagent:for:tester"  # attribution: who asked
