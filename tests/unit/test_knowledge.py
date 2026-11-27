"""Environment knowledge: facts, assets, deterministic lookup, and where agents see them."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import BaseModel
from sqlalchemy import select

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.loop import Tool, ToolError
from ogar.agents.reporter import build_report
from ogar.agents.worker_tools import (
    EsqlArgs,
    FindingArgs,
    ObservationArgs,
    WorkerContext,
    build_worker_tools,
)
from ogar.api.app import app
from ogar.db.models import AuditLogRow
from ogar.domain.models import Actor, Operation
from ogar.hunt.service import short
from ogar.knowledge.context import render_known_assets, with_known_assets
from ogar.knowledge.importer import import_facts_csv
from ogar.knowledge.inventory import sync_assets_from_env
from ogar.knowledge.models import AssetInput, AssetKind, MatchedFact, Origin
from ogar.knowledge.service import KnowledgeError, KnowledgeService
from ogar.knowledge.subjects import (
    SubjectKind,
    detect_kind,
    extract_entities,
    normalise_subject,
)
from ogar.llm.client import ScriptedLLM, call
from ogar.services import auth
from tests.conftest import ANALYST

ENV = "default"
JAN = Actor(type="human", id="jkowalski")


@pytest.fixture
def kb(deps: Deps) -> KnowledgeService:
    return deps.knowledge


async def _scanner(kb: KnowledgeService, **over: Any) -> Any:
    args: dict[str, Any] = {
        "subject": "10.10.1.99",
        "role": "vulnerability_scanner",
        "statement": "Nessus, skanuje sieci wewnętrzne nocą",
        "actor": JAN,
        "expected": "port-scans internal ranges nightly",
    }
    return await kb.add_fact(ENV, **(args | over))


# ------------------------------------------------------------------ normalisation


def test_subjects_are_normalised_by_kind() -> None:
    assert detect_kind("10.0.0.1") is SubjectKind.IP
    assert detect_kind("10.0.0.0/8") is SubjectKind.CIDR
    assert detect_kind("CORP\\Admin") is SubjectKind.ACCOUNT
    assert detect_kind("ws-01.corp.local") is SubjectKind.HOST
    assert normalise_subject(SubjectKind.HOST, " WS-01.Corp.Local ") == "ws-01"
    assert normalise_subject(SubjectKind.IP, "2001:DB8:0:0::1") == "2001:db8::1"
    assert normalise_subject(SubjectKind.CIDR, "10.1.2.3/24") == "10.1.2.0/24"
    assert normalise_subject(SubjectKind.ACCOUNT, "CORP\\Svc-Backup") == "corp\\svc-backup"
    with pytest.raises(ValueError, match="not an IP"):
        normalise_subject(SubjectKind.IP, "nope")


async def test_add_fact_validates_input(kb: KnowledgeService) -> None:
    with pytest.raises(KnowledgeError, match="unknown role"):
        await _scanner(kb, role="wizard")
    with pytest.raises(KnowledgeError, match="empty"):
        await _scanner(kb, statement="   ")
    with pytest.raises(KnowledgeError, match="longer than 500"):
        await _scanner(kb, statement="x" * 501)
    with pytest.raises(KnowledgeError, match="past"):
        await _scanner(kb, valid_until="2020-01-01")
    with pytest.raises(KnowledgeError, match="not a CIDR"):
        await _scanner(kb, subject="10.0.0.1", kind="cidr")
    assert await kb.list_facts(ENV) == []


# ------------------------------------------------------------------ facts: lifecycle and audit


async def test_facts_are_revoked_never_edited_and_everything_is_audited(
    kb: KnowledgeService, deps: Deps
) -> None:
    fact = await _scanner(kb, subject="Scanner-01.corp.local")
    assert fact.subject == "scanner-01" and fact.subject_kind == "host"
    assert (
        fact.classification == "JAWNE" and len(fact.ref) == 8 and fact.author == "human:jkowalski"
    )
    assert not hasattr(kb, "update_fact") and not hasattr(kb, "delete_fact")

    revoked = await kb.revoke_fact(ENV, fact.ref, ANALYST)
    assert revoked.revoked_at is not None and revoked.revoked_by == "human:tester"
    with pytest.raises(KnowledgeError, match="already revoked"):
        await kb.revoke_fact(ENV, fact.id, ANALYST)
    with pytest.raises(KnowledgeError, match="no fact"):
        await kb.revoke_fact(ENV, "deadbeef", ANALYST)
    assert await kb.list_facts(ENV) == []
    (kept,) = await kb.list_facts(ENV, include_revoked=True)
    assert kept.statement == fact.statement and kept.revoked_by == "human:tester"
    assert await kb.list_facts("other-env", include_revoked=True) == []

    async with deps.sessions() as session:
        rows = (
            (
                await session.execute(
                    select(AuditLogRow).where(AuditLogRow.action.like("asset_fact.%"))
                )
            )
            .scalars()
            .all()
        )
    assert [(r.action, r.actor_id) for r in rows] == [
        ("asset_fact.add", "jkowalski"),
        ("asset_fact.revoke", "tester"),
    ]
    assert rows[0].object_ref == f"asset_fact:{fact.ref}"


# ------------------------------------------------------------------ lookup


async def test_lookup_matches_ip_cidr_host_and_account(kb: KnowledgeService) -> None:
    await _scanner(kb)
    await kb.add_fact(
        ENV, subject="10.20.0.0/16", role="printer", statement="print VLAN", actor=JAN
    )
    await kb.add_fact(
        ENV, subject="DC-01", role="domain_controller", statement="main DC", actor=JAN
    )
    await kb.add_fact(
        ENV, subject="CORP\\svc-backup", role="backup_server", statement="backup", actor=JAN
    )
    got = {
        m.entity: m
        for m in await kb.facts_for(
            ENV, ["10.10.1.99", "10.20.3.4", "dc-01.corp", "corp\\SVC-Backup", "8.8.8.8"]
        )
    }
    assert set(got) == {"10.10.1.99", "10.20.3.4", "dc-01.corp", "corp\\SVC-Backup"}
    assert got["10.10.1.99"].role == "vulnerability_scanner"
    assert got["10.10.1.99"].expected_behaviour == "port-scans internal ranges nightly"
    assert got["10.20.3.4"].via == "cidr" and got["10.20.3.4"].subject == "10.20.0.0/16"
    assert got["dc-01.corp"].via == "exact" and got["dc-01.corp"].author == "human:jkowalski"
    assert await kb.facts_for(ENV, ["10.20.0.0"]) != []  # network address is inside the CIDR
    assert await kb.facts_for("elsewhere", ["10.10.1.99"]) == []
    assert await kb.facts_for(ENV, ["2001:db8::1"]) == []  # IPv6 never matches an IPv4 CIDR


async def test_expired_and_revoked_facts_are_ignored(kb: KnowledgeService) -> None:
    soon = datetime.now(UTC) + timedelta(days=2)
    fact = await _scanner(kb, valid_until=soon)
    assert [m.fact_id for m in await kb.facts_for(ENV, ["10.10.1.99"])] == [fact.ref]
    assert await kb.facts_for(ENV, ["10.10.1.99"], at=soon + timedelta(hours=1)) == []
    await kb.revoke_fact(ENV, fact.ref, JAN)
    assert await kb.facts_for(ENV, ["10.10.1.99"]) == []
    # the date alone means "until the end of that day"
    day = (datetime.now(UTC) + timedelta(days=3)).date().isoformat()
    dated = await _scanner(kb, subject="10.10.1.98", valid_until=day)
    assert dated.valid_until is not None and dated.valid_until.hour == 23


async def test_lookup_orders_by_specificity_and_is_capped(kb: KnowledgeService) -> None:
    for prefix in (8, 12, 16, 20, 22, 23, 24, 25, 26):
        await kb.add_fact(
            ENV, subject=f"10.10.0.0/{prefix}", role="other", statement=f"net /{prefix}", actor=JAN
        )
    exact = await _scanner(kb, subject="10.10.0.7")
    out = await kb.facts_for(ENV, ["10.10.0.7"])
    assert len(out) == 8  # 10 matching facts, capped
    assert out[0].fact_id == exact.ref  # exact before CIDR
    assert [m.subject for m in out[1:4]] == ["10.10.0.0/26", "10.10.0.0/25", "10.10.0.0/24"]


async def test_names_and_addresses_are_linked_through_assets(kb: KnowledgeService) -> None:
    await kb.upsert_assets(
        ENV,
        [AssetInput(kind=AssetKind.HOST, key="WEB-01.corp", ips=["10.5.5.5"])],
        actor=JAN,
        origin=Origin.MANUAL,
    )
    ip_fact = await kb.add_fact(
        ENV, subject="10.5.5.5", role="web_server", statement="intranet", actor=JAN
    )
    host_fact = await kb.add_fact(ENV, subject="db-01", role="database", statement="db", actor=JAN)
    by_name = await kb.facts_for(ENV, ["web-01"])
    assert [(m.fact_id, m.via) for m in by_name] == [(ip_fact.ref, "asset")]
    await kb.upsert_assets(
        ENV, [AssetInput(kind=AssetKind.HOST, key="db-01", ips=["10.5.5.9"])], actor=JAN
    )
    await kb.add_fact(ENV, subject="10.5.5.9", role="monitoring", statement="x", actor=JAN)
    by_ip = await kb.facts_for(ENV, ["10.5.5.9"])
    assert {m.fact_id for m in by_ip} >= {host_fact.ref} and any(m.via == "asset" for m in by_ip)


async def test_upsert_assets_merges_and_counts(kb: KnowledgeService) -> None:
    item = AssetInput(
        kind=AssetKind.HOST, key="WS-01.corp", names=["ws-01.corp"], seen_in=[{"dataset": "a"}]
    )
    assert await kb.upsert_assets(ENV, [item, item], actor=JAN) == (1, 0)
    again = AssetInput(
        kind=AssetKind.HOST, key="ws-01", ips=["10.0.0.5"], seen_in=[{"dataset": "b"}]
    )
    assert await kb.upsert_assets(ENV, [again], actor=JAN) == (0, 1)
    (asset,) = await kb.list_assets(ENV)
    assert asset.key == "ws-01" and asset.ips == ["10.0.0.5"] and asset.origin == "discovery"
    assert asset.seen_in == [{"dataset": "a"}, {"dataset": "b"}] and asset.classification == "JAWNE"
    assert asset.last_seen >= asset.first_seen
    assert (await kb.get_asset(ENV, "10.0.0.5")) is not None
    assert [a.key for a in await kb.list_assets(ENV, contains="WS-")] == ["ws-01"]
    assert await kb.list_assets(ENV, kind="ip") == []


# ------------------------------------------------------------------ entity extraction


def test_extract_entities_is_conservative() -> None:
    text = (
        "src 10.10.1.99:443 -> 203.0.113.7. mac aa:bb:cc:dd:ee:ff at 12:30:45 "
        "v6 2001:db8::5 version 1.2.3 host ws-01.corp ran dc-01 and the printer words"
    )
    assert extract_entities(text) == ["10.10.1.99", "203.0.113.7", "2001:db8::5"]
    found = extract_entities(text, known_hosts={"ws-01"}, known_accounts={"corp\\svc"})
    assert found == ["10.10.1.99", "203.0.113.7", "2001:db8::5", "ws-01.corp"]
    assert extract_entities("user CORP\\SVC logged in", known_accounts={"corp\\svc"}) == [
        "CORP\\SVC"
    ]
    assert extract_entities("999.1.1.1 and 1.2.3.4.5") == []


async def test_facts_in_text_uses_known_names_only(kb: KnowledgeService) -> None:
    await kb.add_fact(ENV, subject="dc-01", role="domain_controller", statement="DC", actor=JAN)
    await _scanner(kb)
    out = await kb.facts_in_text(
        ENV, "traffic from DC-01.corp.local and 10.10.1.99; also proxy and printer"
    )
    assert {m.role for m in out} == {"domain_controller", "vulnerability_scanner"}
    assert await kb.facts_in_text(ENV, "nothing relevant here 1.1.1.1") == []


# ------------------------------------------------------------------ rendering and the tool wrapper


def _match(**over: Any) -> MatchedFact:
    base: dict[str, Any] = {
        "entity": "10.10.1.99",
        "fact_id": "1a2b3c4d",
        "role": "vulnerability_scanner",
        "statement": 'Nessus, "skanuje"\nnocą',
        "author": "human:jkowalski",
        "created_at": datetime(2026, 11, 20, tzinfo=UTC),
        "subject": "10.10.1.99",
        "subject_kind": "ip",
    }
    return MatchedFact(**(base | over))


def test_known_assets_block_format() -> None:
    block = render_known_assets([_match(), _match(entity="x", expected_behaviour="scans")])
    lines = block.splitlines()
    assert lines[0].startswith("KNOWN ASSETS (analyst-supplied context; verify against the data")
    assert lines[1] == (
        "  10.10.1.99 = vulnerability_scanner - \"Nessus, 'skanuje' nocą\" "
        "(human:jkowalski, 2026-11-20, fact 1a2b3c4d)"
    )
    assert '[expected: "scans"]' in lines[2]
    assert render_known_assets([]) == ""


class _Args(BaseModel):
    pass


def _tool(text: str) -> Tool:
    async def handler(_: _Args) -> str:
        return text

    return Tool("t", "d", _Args, handler, terminal=True)


async def test_wrapper_appends_block_nothing_or_survives_failure() -> None:
    async def hit(_: str) -> list[MatchedFact]:
        return [_match()]

    async def miss(_: str) -> list[MatchedFact]:
        return []

    async def boom(_: str) -> list[MatchedFact]:
        raise RuntimeError("db down")

    wrapped = with_known_assets(_tool("result"), hit)
    out = await wrapped.handler(_Args())
    assert out.startswith("result\n\nKNOWN ASSETS") and "fact 1a2b3c4d" in out
    assert wrapped.name == "t" and wrapped.terminal and wrapped.args is _Args
    assert await with_known_assets(_tool("result"), miss).handler(_Args()) == "result"
    # the block sits right after the head line: the agent loop cuts long results from the tail
    long = "ledger_id: 12345678 | rows: 900\n" + "row\n" * 900
    out = await with_known_assets(_tool(long), hit).handler(_Args())
    assert out.startswith("ledger_id: 12345678 | rows: 900\n\nKNOWN ASSETS")
    assert out.index("fact 1a2b3c4d") < out.index("row\n")
    assert await with_known_assets(_tool("result"), boom).handler(_Args()) == "result"

    async def failing(_: _Args) -> str:
        raise ToolError("bad args")

    with pytest.raises(ToolError, match="bad args"):
        await with_known_assets(Tool("t", "d", _Args, failing), hit).handler(_Args())


# ------------------------------------------------------------------ integration with agents


async def _worker(deps: Deps, operation: Operation) -> tuple[WorkerContext, dict[str, Tool], Any]:
    mission = await deps.hunt.create_mission(operation, title="t", input_text="x", actor=ANALYST)
    hyp_id, _ = await deps.hunt.add_hypothesis(
        mission.id,
        statement="s",
        technique_ids=[],
        data_sources=["zeek.connection"],
        actor=ANALYST,
    )
    intent_id = await deps.hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="d", profile="network", actor=ANALYST
    )
    ctx = WorkerContext(deps, operation, mission.id, intent_id)
    return ctx, {t.name: t for t in build_worker_tools(ctx, "network")}, mission


async def test_data_tools_get_known_assets_and_bookkeeping_tools_do_not(
    deps: Deps, operation: Operation, kb: KnowledgeService
) -> None:
    _, tools, _ = await _worker(deps, operation)
    query = EsqlArgs(query="FROM logs-zeek* | KEEP source.ip | LIMIT 3")
    assert "KNOWN ASSETS" not in await tools["esql_query"].handler(query)  # no facts yet
    fact = await kb.add_fact(
        ENV, subject="10.0.0.5", role="admin_workstation", statement="admin box", actor=JAN
    )
    out = await tools["esql_query"].handler(query)
    assert "10.0.0.5" in out and f"fact {fact.ref}" in out and "admin_workstation" in out
    # a lookup that fails must not break the tool
    deps.knowledge.facts_in_text = _raise  # type: ignore[method-assign]
    assert "KNOWN ASSETS" not in await tools["esql_query"].handler(query)


async def _raise(*_: Any, **__: Any) -> Any:
    raise RuntimeError("boom")


async def test_finding_stores_context_facts_and_report_shows_them(
    deps: Deps, operation: Operation, kb: KnowledgeService
) -> None:
    ctx, tools, mission = await _worker(deps, operation)
    fact = await kb.add_fact(
        ENV, subject="10.0.0.5", role="vulnerability_scanner", statement="Nessus", actor=JAN
    )
    out = await ctx.esql("FROM logs-zeek* | STATS n = COUNT(*)")
    obs = await tools["record_observation"].handler(
        ObservationArgs(text="10.0.0.5 scans", ledger_id=short(out.ledger_id), stance="supports")
    )
    obs_id = obs.rsplit(" ", 1)[1]
    text = await tools["record_finding"].handler(
        FindingArgs(
            title="Internal scanning",
            description="d",
            severity="high",
            observation_ids=[obs_id],
            entities=["10.0.0.5", "8.8.8.8"],
        )
    )
    assert text.startswith("finding recorded")
    (finding,) = (await deps.hunt.snapshot(mission.id)).of("finding")
    assert finding.props["context_facts"] == [fact.ref]
    assert finding.props["severity"] == "high"  # context never changes the verdict

    report = await build_report(deps, operation, mission.id)
    assert "Analyst context: 10.0.0.5 = vulnerability_scanner" in report
    assert f"fact {fact.ref}" in report and "human:jkowalski" in report
    await kb.revoke_fact(ENV, fact.ref, JAN)
    assert "revoked)" in await build_report(deps, operation, mission.id)
    deps.settings.language = "pl"
    assert "Kontekst od analityka: 10.0.0.5" in await build_report(deps, operation, mission.id)


async def test_old_findings_without_context_facts_still_load() -> None:
    from ogar.graphs.kinds import Finding

    old = {"title": "t", "description": "d", "observation_ids": ["a"], "entities": []}
    assert Finding.model_validate(old).context_facts == []


async def test_intake_sees_known_assets_for_the_mission_request(
    deps: Deps, operation: Operation, kb: KnowledgeService
) -> None:
    await _scanner(kb)
    prompts: list[str] = []

    def script(messages: Any, tools: Any) -> Any:
        prompts.append(messages[1]["content"])
        if len(prompts) == 1:
            return call(
                "propose_hypothesis",
                statement="If a scanner sweeps, zeek.connection shows it",
                data_sources=["zeek.connection"],
            )
        return call("done")

    deps.llm = ScriptedLLM(script)
    mission = await deps.hunt.create_mission(
        operation, title="scan", input_text="Check 10.10.1.99 for lateral movement", actor=ANALYST
    )
    await roles.run_intake(deps, operation, mission.id)
    assert "KNOWN ASSETS" in prompts[0] and "fact " in prompts[0]
    other = await deps.hunt.create_mission(
        operation, title="o", input_text="Check 192.0.2.1", actor=ANALYST
    )
    prompts.clear()
    await roles.run_intake(deps, operation, other.id)
    assert "KNOWN ASSETS" not in prompts[0]


# ------------------------------------------------------------------ CSV import


async def test_csv_import_reports_bad_rows_and_imports_the_rest(
    kb: KnowledgeService, deps: Deps, tmp_path: Path
) -> None:
    path = tmp_path / "facts.csv"
    path.write_text(
        "subject,role,note,expected,until\n"
        "10.1.1.1,printer,floor 2 printer,,\n"
        "scanner-02,vulnerability_scanner,Nessus,scans nightly,2099-01-01\n"
        "10.1.1.2,toaster,not a role,,\n"
        "10.1.1.3,iot,,,\n"
        "10.1.1.4,iot,camera,,yesterday\n"
        "dc-02,domain_controller,second DC\n",
        encoding="utf-8",
    )
    report = await import_facts_csv(kb, ENV, path, JAN)
    assert report.imported == 3
    assert [line for line, _ in report.errors] == [4, 5, 6]
    assert "unknown role" in report.errors[0][1] and "empty" in report.errors[1][1]
    assert {f.subject for f in await kb.list_facts(ENV)} == {"10.1.1.1", "scanner-02", "dc-02"}
    async with deps.sessions() as session:
        actions = [
            r.action
            for r in (await session.execute(select(AuditLogRow))).scalars()
            if r.action.startswith("asset_fact.")
        ]
    assert actions.count("asset_fact.add") == 3 and actions.count("asset_fact.import") == 1

    bad = tmp_path / "bad.csv"
    bad.write_text("host,what\nx,y\n")
    with pytest.raises(KnowledgeError, match="missing column"):
        await import_facts_csv(kb, ENV, bad, JAN)


# ------------------------------------------------------------------ assets from discovery


async def test_discovery_populates_assets(
    deps: Deps, operation: Operation, kb: KnowledgeService
) -> None:
    created, updated = await sync_assets_from_env(kb, operation, sessions=deps.sessions)
    assert created > 0 and updated == 0
    keys = {(a.kind, a.key) for a in await kb.list_assets(ENV)}
    assert ("host", "ws-01") in keys and ("host", "sonda-dmz") in keys
    ws = await kb.get_asset(ENV, "WS-01")
    assert ws is not None and {"dataset": "endpoint.events.process"} in ws.seen_in
    assert ws.origin == "discovery" and ws.first_seen <= ws.last_seen
    again = await sync_assets_from_env(deps.sessions, operation)  # a session factory works too
    assert again == (0, created)


# ------------------------------------------------------------------ API


@pytest.fixture
async def client(deps: Deps) -> Any:
    app.state.deps = deps
    app.state.tasks = set()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        yield http


async def test_api_facts_and_assets_with_rbac(deps: Deps, client: httpx.AsyncClient) -> None:
    deps.settings.api.auth = "token"
    async with deps.sessions() as session, session.begin():
        tokens = {
            role: await auth.create_token(session, name=f"u-{role}", role=role, actor=ANALYST)
            for role in ("viewer", "analyst")
        }

    def hdr(role: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {tokens[role]}"}

    url = f"/api/environments/{ENV}/facts"
    body = {"subject": "10.10.1.99", "role": "vulnerability_scanner", "statement": "Nessus"}
    assert (await client.get(url)).status_code == 401
    assert (await client.post(url, json=body, headers=hdr("viewer"))).status_code == 403
    created = await client.post(url, json=body, headers=hdr("analyst"))
    assert created.status_code == 201
    fact = created.json()
    assert fact["author"] == "human:u-analyst" and fact["classification"] == "JAWNE"
    assert fact["subject_kind"] == "ip"
    bad = await client.post(url, json=body | {"role": "wizard"}, headers=hdr("analyst"))
    assert bad.status_code == 422 and "unknown role" in bad.json()["detail"]
    assert (await client.get(url, headers=hdr("viewer"))).json()[0]["ref"] == fact["ref"]

    revoke = f"{url}/{fact['ref']}/revoke"
    assert (await client.post(revoke, headers=hdr("viewer"))).status_code == 403
    done = await client.post(revoke, headers=hdr("analyst"))
    assert done.status_code == 200 and done.json()["revoked_by"] == "human:u-analyst"
    assert (await client.post(revoke, headers=hdr("analyst"))).status_code == 409
    assert (await client.post(f"{url}/00000000/revoke", headers=hdr("analyst"))).status_code == 404
    assert (await client.get(url, headers=hdr("viewer"))).json() == []
    assert len((await client.get(url + "?include_revoked=true", headers=hdr("viewer"))).json()) == 1

    await deps.knowledge.upsert_assets(
        ENV, [AssetInput(kind=AssetKind.HOST, key="ws-01")], actor=ANALYST
    )
    assets = (await client.get(f"/api/environments/{ENV}/assets", headers=hdr("viewer"))).json()
    assert assets[0]["key"] == "ws-01" and assets[0]["classification"] == "JAWNE"
    assert (
        await client.get("/api/environments/bad%20env/assets", headers=hdr("viewer"))
    ).status_code == 422


# ------------------------------------------------------------------ process and domain subjects (ADR-016)


def test_process_subjects_are_reduced_to_a_lower_case_base_name() -> None:
    def norm(value: str) -> str:
        return normalise_subject(SubjectKind.PROCESS, value)

    assert norm("C:\\IT\\Inventory.PS1") == "inventory.ps1"
    assert norm("/opt/tools/Backup") == "backup"
    assert norm("  PowerShell.exe ") == "powershell.exe"
    for bad in ("", "   ", "C:\\IT\\", "/usr/bin/", "two words.exe", "a" * 129, "x|y.exe", "..."):
        with pytest.raises(ValueError):
            norm(bad)
    assert len(norm("a" * 128)) == 128


def test_domain_subjects_are_normalised_and_need_a_dot() -> None:
    def norm(value: str) -> str:
        return normalise_subject(SubjectKind.DOMAIN, value)

    assert norm("Example.TEST.") == "example.test"
    assert norm("*.cdn.example.test") == "cdn.example.test"
    for bad in ("", "test", "10.0.0.5", "a b.test", "-bad.test", "x..test", "a.b.123"):
        with pytest.raises(ValueError):
            norm(bad)
    with pytest.raises(ValueError):
        norm("x" * 64 + ".test")
    # auto-detection never guesses these kinds: they must be asked for
    assert detect_kind("inventory.ps1") is SubjectKind.HOST


async def test_process_facts_match_whole_tokens_case_insensitively(kb: KnowledgeService) -> None:
    fact = await kb.add_fact(
        ENV,
        subject="C:\\IT\\Inventory.ps1",
        kind="process",
        role="other",
        statement="IT inventory script",
        actor=JAN,
    )
    assert fact.subject == "inventory.ps1" and fact.subject_kind == "process"
    for text in (
        "ran C:\\IT\\inventory.ps1 -full",
        "powershell.exe -File inventory.ps1",
        "powershell.exe -File INVENTORY.PS1",
        "script inventory.ps1.",  # a sentence ends with the name
        '"inventory.ps1"',
        "/opt/it/inventory.ps1\n",
    ):
        (match,) = await kb.facts_in_text(ENV, text)
        assert match.fact_id == fact.ref and match.via == "exact"
        assert match.subject_kind == "process"
    for text in (
        "myinventory.ps1x",
        "myinventory.ps1",
        "inventory.ps1x",
        "inventory.ps1.bak",
        "inventory.ps1-old",
        "x.inventory.ps1",
        "inventory ps1",
    ):
        assert await kb.facts_in_text(ENV, text) == [], text
    # entity lists use the same rule
    by_path = await kb.facts_for(ENV, ["C:\\Windows\\Inventory.PS1"])
    assert [m.fact_id for m in by_path] == [fact.ref]
    assert [m.fact_id for m in await kb.facts_for(ENV, ["cmd /c inventory.ps1 -q"])] == [fact.ref]
    assert await kb.facts_for(ENV, ["inventory.ps12"]) == []


async def test_domain_facts_match_exactly_or_at_a_label_boundary(kb: KnowledgeService) -> None:
    fact = await kb.add_fact(
        ENV, subject="Example.test.", kind="domain", role="web_server", statement="ours", actor=JAN
    )
    exact = await kb.facts_in_text(ENV, "lookup of example.test failed")
    assert [(m.fact_id, m.via) for m in exact] == [(fact.ref, "exact")]
    sub = await kb.facts_in_text(ENV, "GET http://cdn.eu.Example.TEST/x.js")
    assert [(m.fact_id, m.via, m.entity) for m in sub] == [
        (fact.ref, "suffix", "cdn.eu.example.test")
    ]
    assert [m.via for m in await kb.facts_for(ENV, ["cdn.example.test"])] == ["suffix"]
    assert [m.via for m in await kb.facts_for(ENV, ["example.test"])] == ["exact"]
    for text in (
        "badexample.test",
        "example.test.evil.com",
        "example.testing",
        "example-test",
        "test",
        "xexample.test",
    ):
        assert await kb.facts_in_text(ENV, text) == [], text
    assert await kb.facts_for(ENV, ["badexample.test", "test", "example.com"]) == []
    # a bare TLD-like label is not a valid domain fact at all
    with pytest.raises(KnowledgeError, match="at least one dot"):
        await kb.add_fact(
            ENV, subject="test", kind="domain", role="other", statement="s", actor=JAN
        )
    # the most specific domain fact comes first
    deeper = await kb.add_fact(
        ENV, subject="cdn.example.test", kind="domain", role="proxy", statement="cdn", actor=JAN
    )
    order = [m.fact_id for m in await kb.facts_for(ENV, ["a.cdn.example.test"])]
    assert order == [deeper.ref, fact.ref]


async def test_process_and_domain_facts_are_rendered_and_listed(kb: KnowledgeService) -> None:
    await kb.add_fact(
        ENV, subject="inventory.ps1", kind="process", role="other", statement="IT", actor=JAN
    )
    await kb.add_fact(
        ENV, subject="example.test", kind="domain", role="other", statement="ours", actor=JAN
    )
    matches = await kb.facts_in_text(ENV, "inventory.ps1 contacted cdn.example.test")
    block = render_known_assets(matches)
    assert "inventory.ps1 = other" in block and "cdn.example.test = other" in block
    assert {f.subject_kind for f in await kb.list_facts(ENV)} == {"process", "domain"}


async def test_matching_stays_linear_with_many_process_and_domain_facts(
    kb: KnowledgeService,
) -> None:
    import time

    for i in range(150):
        await kb.add_fact(
            ENV, subject=f"tool{i}.exe", kind="process", role="other", statement="t", actor=JAN
        )
        await kb.add_fact(
            ENV,
            subject=f"site{i}.example.test",
            kind="domain",
            role="other",
            statement="d",
            actor=JAN,
        )
    filler = ("lorem ipsum dolor sit amet tool-x.exe.exe sitex.example.tes " * 4000)[:190_000]
    text = filler + " tool149.exe at cdn.site149.example.test"
    started = time.perf_counter()
    found = await kb.facts_in_text(ENV, text)
    assert time.perf_counter() - started < 5.0
    assert {m.subject for m in found} == {"tool149.exe", "site149.example.test"}
