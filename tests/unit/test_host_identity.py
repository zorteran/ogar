"""Host identity for the agents: addresses from telemetry, the domain-controller role from the
directory, the ADDRESS MAP in tool results and the host table in the intake/planner context."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.loop import Tool
from ogar.agents.roles import run_intake, run_planner
from ogar.agents.worker_tools import EsqlArgs
from ogar.backends.memory import MemorySiemBackend
from ogar.db.session import SessionFactory
from ogar.discovery.job import host_addresses, run_discovery
from ogar.domain.models import SYSTEM, Operation, TimeRange
from ogar.graphs.kinds import MAX_HOST_IPS, clean_host_ips
from ogar.knowledge.context import (
    render_address_map,
    render_host_table,
    with_address_map,
    with_known_assets,
)
from ogar.knowledge.inventory import sync_assets_from_env
from ogar.knowledge.models import AssetInput, AssetKind, AssetView, HostMention, MatchedFact
from ogar.knowledge.service import KnowledgeService
from tests.conftest import ANALYST, ts
from tests.unit.test_directory_inventory import (
    FakeDirectories,
    _computer,
    _configure,
    _listing,
    _sync,
)
from tests.unit.test_knowledge import _worker

ENV = "default"


# ------------------------------------------------------------------ address filtering


def test_clean_host_ips_drops_loopback_link_local_unspecified_and_caps() -> None:
    raw = [
        "127.0.0.1",
        "::1",
        "169.254.10.1",
        "fe80::1%eth0",
        "0.0.0.0",
        "::",
        "not-an-ip",
        "10.10.20.11",
        "10.10.20.11",
        "[2001:db8::5]",
    ]
    assert clean_host_ips(raw) == ["10.10.20.11", "2001:db8::5"]
    many = [f"10.0.0.{i}" for i in range(1, 30)]
    assert clean_host_ips(many) == many[:MAX_HOST_IPS]
    assert MAX_HOST_IPS == 8


def _doc(i: int, host: str, ips: list[str]) -> dict[str, Any]:
    return {
        "@timestamp": ts(i),
        "event.dataset": "windows.security",
        "event.module": "windows",
        "host.os.type": "windows",
        "host.name": host,
        "host.ip": ips,
    }


def _backend() -> MemorySiemBackend:
    docs = [
        _doc(0, "WINTERFELL.north.local", ["127.0.0.1", "fe80::1", "10.10.20.11"]),
        _doc(1, "castelblack", ["169.254.3.3", "10.10.20.22"]),
        _doc(2, "braavos", [f"10.20.0.{i}" for i in range(1, 15)]),
        _doc(3, "quiet", []),
    ]
    return MemorySiemBackend({"logs-windows.security-default": docs})


async def test_discovery_records_host_addresses_and_assets_get_them(
    sessions: SessionFactory, operation: Operation
) -> None:
    backend = _backend()
    window = TimeRange(start=operation.scope.time_from, end=operation.scope.time_to)
    report = await backend.discover(["logs-*"], window)
    assert host_addresses(report) == {
        "braavos": [f"10.20.0.{i}" for i in range(1, 9)],
        "castelblack": ["10.10.20.22"],
        "winterfell": ["10.10.20.11"],
    }
    await run_discovery(sessions, backend, operation, actor=SYSTEM)
    kb = KnowledgeService(sessions)
    await sync_assets_from_env(kb, operation, sessions=sessions)
    wf = await kb.get_asset(ENV, "winterfell")
    assert wf is not None and wf.ips == ["10.10.20.11"] and wf.roles == []
    assert await kb.get_asset(ENV, "10.10.20.22") is not None  # castelblack, by its address
    quiet = await kb.get_asset(ENV, "quiet")
    assert quiet is not None and quiet.ips == []
    # a later run that no longer sees the hosts keeps what was known
    await run_discovery(sessions, MemorySiemBackend({}), operation, actor=SYSTEM)
    await sync_assets_from_env(kb, operation, sessions=sessions)
    again = await kb.get_asset(ENV, "winterfell")
    assert again is not None and again.ips == ["10.10.20.11"]


# ------------------------------------------------------------------ domain-controller role


async def test_domain_controller_role_reaches_the_asset(deps: Deps, operation: Operation) -> None:
    _configure(deps, "corp")
    reader = FakeDirectories(
        corp=_listing(_computer("winterfell", dc=True), _computer("castelblack"))
    )
    await _sync(deps, operation, reader)
    wf = await deps.knowledge.get_asset(ENV, "winterfell")
    cb = await deps.knowledge.get_asset(ENV, "castelblack")
    assert wf is not None and wf.domain_controller and wf.roles == ["domain_controller"]
    assert cb is not None and not cb.domain_controller and cb.roles == []
    assert {"dataset": "directory:corp"} in wf.seen_in
    # a later discovery sync of the environment graph carries the role too, and it is not a fact
    await sync_assets_from_env(deps.knowledge, operation, sessions=deps.sessions)
    again = await deps.knowledge.get_asset(ENV, "winterfell")
    assert again is not None and again.roles == ["domain_controller"]
    assert [f for f in await deps.knowledge.list_facts(ENV) if f.status == "active"] == []


async def test_roles_merge_as_a_union_on_upsert(deps: Deps) -> None:
    kb = deps.knowledge
    host = AssetInput(kind=AssetKind.HOST, key="dc01", roles=["domain_controller"])
    await kb.upsert_assets(ENV, [host], actor=SYSTEM)
    await kb.upsert_assets(ENV, [AssetInput(kind=AssetKind.HOST, key="dc01")], actor=SYSTEM)
    asset = await kb.get_asset(ENV, "dc01")
    assert asset is not None and asset.roles == ["domain_controller"]


# ------------------------------------------------------------------ address map


def _asset(
    key: str, ips: list[str], os: str | None = "Windows Server 2019", dc: bool = False
) -> AssetView:
    return AssetView(
        id=key,
        environment=ENV,
        kind="host",
        key=key,
        names=[key],
        ips=ips,
        os=os,
        first_seen=datetime(2026, 11, 1, tzinfo=UTC),
        last_seen=datetime(2026, 11, 1, tzinfo=UTC),
        seen_in=[],
        origin="discovery",
        classification="JAWNE",
        roles=["domain_controller"] if dc else [],
    )


def test_address_map_rendering() -> None:
    line = render_address_map(
        [
            HostMention(name="castelblack", address="10.10.20.22"),
            HostMention(name="winterfell", address="10.10.20.11", domain_controller=True),
            HostMention(name="winterfell", domain_controller=True),  # already shown by address
            HostMention(name="meereen", domain_controller=True),
        ]
    )
    assert line == (
        "ADDRESS MAP (from the asset inventory): 10.10.20.22 = castelblack; "
        "10.10.20.11 = winterfell [domain controller]; meereen [domain controller]"
    )
    assert render_address_map([]) == ""
    many = [HostMention(name=f"h{i}", address=f"10.0.0.{i}") for i in range(30)]
    assert render_address_map(many).count(" = ") == 12


class _Args(BaseModel):
    pass


def _tool(text: str) -> Tool:
    async def handler(_: _Args) -> str:
        return text

    return Tool("t", "d", _Args, handler)


async def _empty(_: str) -> list[HostMention]:
    return []


async def test_address_map_goes_after_head_before_known_assets_and_survives_failure() -> None:
    async def lookup(_: str) -> list[HostMention]:
        return [HostMention(name="castelblack", address="10.10.20.22")]

    async def facts(_: str) -> list[MatchedFact]:
        return [
            MatchedFact(
                entity="10.10.20.22",
                fact_id="1a2b3c4d",
                role="file_server",
                statement="files",
                author="human:j",
                created_at=datetime(2026, 11, 20, tzinfo=UTC),
                subject="10.10.20.22",
                subject_kind="ip",
            )
        ]

    async def boom(_: str) -> list[HostMention]:
        raise RuntimeError("down")

    text = "ledger_id: 12345678 | rows: 900\n" + "row 10.10.20.22\n" * 50
    out = await with_address_map(with_known_assets(_tool(text), facts), lookup).handler(_Args())
    head, _, rest = out.partition("\n\n")
    assert head == "ledger_id: 12345678 | rows: 900"
    assert rest.startswith("ADDRESS MAP (from the asset inventory): 10.10.20.22 = castelblack")
    assert out.index("ADDRESS MAP") < out.index("KNOWN ASSETS") < out.index("row 10")
    assert await with_address_map(_tool("result"), boom).handler(_Args()) == "result"
    assert await with_address_map(_tool("result"), _empty).handler(_Args()) == "result"


async def test_hosts_in_text_uses_only_addresses_and_dc_names_present(deps: Deps) -> None:
    kb = deps.knowledge
    await kb.upsert_assets(
        ENV,
        [
            AssetInput(kind=AssetKind.HOST, key="castelblack", ips=["10.10.20.22"]),
            AssetInput(
                kind=AssetKind.HOST,
                key="winterfell",
                names=["winterfell.north.local"],
                ips=["10.10.20.11"],
                roles=["domain_controller"],
            ),
            AssetInput(
                kind=AssetKind.HOST,
                key="meereen",
                ips=["10.10.30.11"],
                roles=["domain_controller"],
            ),
        ],
        actor=SYSTEM,
    )
    text = "src 10.10.20.22 and 10.99.0.1 ; WINTERFELL.north.local logged; castelblack too"
    got = await kb.hosts_in_text(ENV, text)
    assert [(m.name, m.address, m.domain_controller) for m in got] == [
        ("castelblack", "10.10.20.22", False),
        ("winterfell", None, True),
    ]
    assert await kb.hosts_in_text(ENV, "nothing here") == []


async def test_worker_data_tool_carries_the_address_map(deps: Deps, operation: Operation) -> None:
    await deps.knowledge.upsert_assets(
        ENV,
        [
            AssetInput(
                kind=AssetKind.HOST, key="ws-x", ips=["10.0.0.5"], roles=["domain_controller"]
            )
        ],
        actor=SYSTEM,
    )
    _, tools, _ = await _worker(deps, operation)
    query = EsqlArgs(query="FROM logs-zeek* | KEEP source.ip | LIMIT 3")
    out = await tools["esql_query"].handler(query)
    assert "ADDRESS MAP (from the asset inventory): 10.0.0.5 = ws-x [domain controller]" in out
    # a lookup that fails must not break the tool
    deps.knowledge.hosts_in_text = _boom  # type: ignore[method-assign]
    assert "ADDRESS MAP" not in await tools["esql_query"].handler(query)


async def _boom(*_: Any, **__: Any) -> Any:
    raise RuntimeError("boom")


# ------------------------------------------------------------------ host table


def test_host_table_small_environment() -> None:
    table = render_host_table(
        [
            _asset("winterfell", ["10.10.20.11"], dc=True),
            _asset("castelblack", ["10.10.20.22", "10.10.20.23"], os="Ubuntu 22.04"),
            _asset("noaddr", [], os=None),
        ]
    )
    assert table.splitlines() == [
        "HOSTS (from the asset inventory):",
        "  castelblack | 10.10.20.22,10.10.20.23 | linux",
        "  noaddr",
        "  winterfell | 10.10.20.11 | windows [domain controller]",
    ]
    assert render_host_table([]) == ""


def test_host_table_large_environment_lists_only_domain_controllers() -> None:
    hosts = [_asset(f"ws-{i:03}", [f"10.0.1.{i}"]) for i in range(41)]
    assert render_host_table(hosts) == "HOSTS (from the asset inventory): 41 hosts (list not shown)"
    table = render_host_table([*hosts, _asset("dc01", ["10.0.0.1"], dc=True)])
    assert table.splitlines() == [
        "HOSTS (from the asset inventory): 42 hosts; domain controllers only:",
        "  dc01 | 10.0.0.1 | windows [domain controller]",
    ]


def test_host_table_is_capped_in_characters() -> None:
    hosts = [_asset(f"workstation-{i:03}", [f"10.0.1.{i}"]) for i in range(40)]
    table = render_host_table(hosts, max_chars=300)
    assert len(table) < 400 and "more" in table.splitlines()[-1]


async def test_intake_and_planner_context_carry_the_host_table(
    deps: Deps, operation: Operation
) -> None:
    await deps.knowledge.upsert_assets(
        ENV,
        [
            AssetInput(
                kind=AssetKind.HOST,
                key="winterfell",
                ips=["10.10.20.11"],
                os="Windows Server 2019",
                roles=["domain_controller"],
            )
        ],
        actor=SYSTEM,
    )
    mission = await deps.hunt.create_mission(operation, title="t", input_text="x", actor=ANALYST)
    users: list[str] = []

    async def fake_run_agent(*_: Any, **kw: Any) -> Any:
        users.append(kw["user"])

    original = roles.run_agent
    roles.run_agent = fake_run_agent  # type: ignore[assignment]
    try:
        await run_intake(deps, operation, mission.id)
        await run_planner(deps, operation, mission.id)
    finally:
        roles.run_agent = original  # type: ignore[assignment]
    assert len(users) == 2
    assert all("winterfell | 10.10.20.11 | windows [domain controller]" in u for u in users)
