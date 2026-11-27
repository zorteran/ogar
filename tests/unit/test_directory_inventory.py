"""Host inventory from Active Directory computer objects: derivation, sync, retention, refute rule.

A fake reader stands in for the directory (``reader=`` of ``sync_inventory_from_directory``);
the LDAP search itself is covered with a fake connection."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from ogar.agents.deps import Deps
from ogar.backends.directory import (
    ComputerListing,
    DirectoryComputer,
    DirectoryError,
)
from ogar.backends.directory import computers as computers_mod
from ogar.backends.directory.computers import computer_from_attributes, filetime_to_datetime
from ogar.config import (
    DirectoryInventoryConfig,
    InventoryConfig,
    LdapConfig,
    load_settings,
)
from ogar.dco.directory_sync import (
    DirectoryReader,
    InventorySyncResult,
    is_stale,
    sync_inventory_from_directory,
)
from ogar.dco.inventory import InventoryError, coverage
from ogar.domain.models import Operation
from ogar.graphs import store
from ogar.graphs.kinds import Graph, HostInventory
from ogar.hunt.service import HuntError
from tests.conftest import ANALYST
from tests.unit.test_host_visibility import ENDPOINT, _hypothesis

NOW = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)


def _ticks(moment: datetime) -> int:
    return int((moment - datetime(1601, 1, 1, tzinfo=UTC)) / timedelta(microseconds=1)) * 10


def _cfg(name: str = "corp", **over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "name": name,
        "url": "ldaps://dc01.corp.example.internal",
        "bind_dn": "CN=svc-ogar,OU=Service,DC=corp,DC=example,DC=internal",
        "bind_password": "not-a-real-secret",
        "base_dn": "DC=corp,DC=example,DC=internal",
    }
    return base | over


def _computer(
    name: str,
    *,
    enabled: bool = True,
    dc: bool = False,
    days_ago: int | None = 1,
    os: str | None = "Windows 11 Enterprise",
) -> DirectoryComputer:
    return DirectoryComputer(
        name=name,
        fqdn=f"{name}.corp.example.internal",
        os=os,
        enabled=enabled,
        is_domain_controller=dc,
        last_logon=None if days_ago is None else NOW - timedelta(days=days_ago),
    )


class FakeDirectories:
    """name -> listing, or an exception to raise; counts the reads."""

    def __init__(self, **by_name: ComputerListing | Exception) -> None:
        self.by_name = by_name
        self.calls: list[str] = []

    def __call__(self, cfg: DirectoryInventoryConfig) -> ComputerListing:
        self.calls.append(cfg.name)
        result = self.by_name[cfg.name]
        if isinstance(result, Exception):
            raise result
        return result


def _listing(*computers: DirectoryComputer, truncated: bool = False) -> ComputerListing:
    return ComputerListing(list(computers), truncated=truncated)


def _configure(deps: Deps, *names: str, stale_days: int = 90) -> None:
    deps.settings.inventory = InventoryConfig(
        directories=[DirectoryInventoryConfig(**_cfg(n, stale_days=stale_days)) for n in names]
    )


async def _sync(
    deps: Deps,
    operation: Operation,
    reader: DirectoryReader,
    names: list[str] | None = None,
) -> InventorySyncResult:
    return await sync_inventory_from_directory(
        deps, operation, ANALYST, names, reader=reader, now=NOW
    )


async def _stored(deps: Deps, operation: Operation) -> HostInventory:
    async with deps.sessions() as session:
        node = await store.find_node(
            session,
            graph=Graph.ENV,
            scope=str(operation.id),
            kind="host_inventory",
            dedup_key="inventory",
        )
    assert node is not None
    return HostInventory.model_validate(node.props)


# ------------------------------------------------------------------ derivation


def test_filetime_conversion() -> None:
    moment = datetime(2026, 3, 1, 8, 30, tzinfo=UTC)
    assert filetime_to_datetime(_ticks(moment)) == moment
    assert filetime_to_datetime(0) is None
    assert filetime_to_datetime(9223372036854775807) is None
    assert filetime_to_datetime(-5) is None


def test_computer_attributes_uac_primary_group_and_filetime() -> None:
    moment = datetime(2026, 11, 20, 6, 0, tzinfo=UTC)
    raw = {
        "name": [b"WS-07"],
        "dNSHostName": [b"WS-07.Corp.Example.Internal"],
        "operatingSystem": [b"Windows 11 Enterprise"],
        "userAccountControl": [b"4096"],  # WORKSTATION_TRUST_ACCOUNT
        "lastLogonTimestamp": [str(_ticks(moment)).encode()],
        "primaryGroupID": [b"515"],
        "whenCreated": [b"20240105101500.0Z"],
    }
    c = computer_from_attributes(raw)
    assert c is not None
    assert (c.name, c.fqdn, c.os) == (
        "ws-07",
        "ws-07.corp.example.internal",
        "Windows 11 Enterprise",
    )
    assert c.enabled and not c.is_domain_controller
    assert c.last_logon == moment
    assert c.created == datetime(2024, 1, 5, 10, 15, 0, tzinfo=UTC)

    # SERVER_TRUST_ACCOUNT (0x2000) alone makes a DC; ACCOUNTDISABLE (0x2) clears "enabled"
    dc = computer_from_attributes({"name": ["DC01"], "userAccountControl": [0x2000 | 0x2]})
    assert dc is not None and dc.is_domain_controller and not dc.enabled
    # primaryGroupID 516 (DCs) and 521 (RODCs) without the UAC bit
    for group in ("516", "521"):
        rodc = computer_from_attributes(
            {"name": ["dc02"], "userAccountControl": ["4096"], "primaryGroupID": [group]}
        )
        assert rodc is not None and rodc.is_domain_controller
    # absent attributes: enabled by default, no timestamp, case-insensitive keys, name from FQDN
    bare = computer_from_attributes({"DNSHOSTNAME": [b"srv-1.corp.example.internal"]})
    assert bare is not None and bare.name == "srv-1" and bare.enabled
    assert bare.last_logon is None and bare.os is None
    assert computer_from_attributes({"operatingSystem": ["x"]}) is None
    never = computer_from_attributes({"name": ["x"], "lastLogonTimestamp": [b"0"]})
    assert never is not None and never.last_logon is None


def test_staleness_rule() -> None:
    assert is_stale(_computer("a", days_ago=91), NOW, 90)
    assert not is_stale(_computer("a", days_ago=89), NOW, 90)
    # no timestamp: stale only together with a disabled account
    assert not is_stale(_computer("a", days_ago=None), NOW, 90)
    assert is_stale(_computer("a", days_ago=None, enabled=False), NOW, 90)


# ------------------------------------------------------------------ config


def test_directory_config_follows_the_ldap_tls_rules() -> None:
    with pytest.raises(ValidationError, match="clear text"):
        DirectoryInventoryConfig(**_cfg(url="ldap://127.0.0.1:1389"))
    DirectoryInventoryConfig(**_cfg(url="ldap://127.0.0.1:1389", allow_insecure=True))
    DirectoryInventoryConfig(**_cfg(url="ldap://dc01.example.internal", start_tls=True))
    with pytest.raises(ValidationError, match=r"ldaps:// or ldap://"):
        DirectoryInventoryConfig(**_cfg(url="http://x"))
    with pytest.raises(ValidationError, match="anonymous bind"):
        DirectoryInventoryConfig(**_cfg(bind_password=""))
    with pytest.raises(ValidationError, match="unique"):
        InventoryConfig(directories=[_cfg("a"), _cfg("A")])  # type: ignore[list-item]
    # the sign-in config keeps its own messages
    with pytest.raises(ValidationError, match=r"api\.ldap: ldap:// without start_tls"):
        LdapConfig(url="ldap://x", user_dn_template="uid={username}", role_groups={"viewer": ["g"]})


def test_bind_password_from_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "config.yaml"
    config.write_text(
        "inventory:\n  directories:\n"
        "    - {name: corp, url: 'ldap://127.0.0.1:1389', allow_insecure: true,"
        " bind_dn: 'CN=svc,DC=corp', base_dn: 'DC=corp', bind_password: from-file}\n"
        "    - {name: north, url: 'ldaps://dc.north.example.internal',"
        " bind_dn: 'CN=svc,DC=north', base_dn: 'DC=north', bind_password: from-file}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("OGAR_INVENTORY__DIRECTORIES__1__BIND_PASSWORD", "from-env")
    dirs = load_settings(config).inventory.directories
    assert [d.bind_password.get_secret_value() for d in dirs] == ["from-file", "from-env"]
    assert "from-env" not in repr(dirs)  # SecretStr

    monkeypatch.setenv("OGAR_INVENTORY__DIRECTORIES__5__BIND_PASSWORD", "x")
    with pytest.raises(ValueError, match="names directory #5"):
        load_settings(config)

    # password only in the environment, entry otherwise complete without it: still refused
    monkeypatch.delenv("OGAR_INVENTORY__DIRECTORIES__5__BIND_PASSWORD")
    config.write_text(
        "inventory:\n  directories:\n"
        "    - {name: corp, url: 'ldaps://dc', bind_dn: 'CN=svc', base_dn: 'DC=corp'}\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("OGAR_INVENTORY__DIRECTORIES__1__BIND_PASSWORD")
    with pytest.raises(ValueError, match="bind_password"):
        load_settings(config)
    monkeypatch.setenv("OGAR_INVENTORY__DIRECTORIES__0__BIND_PASSWORD", "from-env")
    assert load_settings(config).inventory.directories[0].bind_password.get_secret_value() == (
        "from-env"
    )


# ------------------------------------------------------------------ the LDAP search (fake connection)


class _FakePaged:
    def __init__(self, entries: list[dict[str, Any]]) -> None:
        self.entries = entries
        self.args: dict[str, Any] = {}

    def paged_search(self, base: str, flt: str, **kw: Any) -> Any:
        self.args = {"base": base, "filter": flt, **kw}
        yield from self.entries


class _FakeConn:
    def __init__(self, entries: list[dict[str, Any]]) -> None:
        self.paged = _FakePaged(entries)
        self.extend = type("E", (), {"standard": self.paged})()
        self.unbound = False

    def unbind(self) -> None:
        self.unbound = True


def _entry(name: str) -> dict[str, Any]:
    return {"type": "searchResEntry", "raw_attributes": {"name": [name.encode()]}}


def test_read_computers_is_paged_capped_and_never_follows_referrals(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conn = _FakeConn(
        [
            _entry("a"),
            {"type": "searchResRef", "uri": ["ldap://elsewhere"]},
            _entry("b"),
            _entry("c"),
        ]
    )
    seen: dict[str, Any] = {}

    def fake_bind(server: Any, user: str, password: str, **kw: Any) -> _FakeConn:
        seen.update(user=user, password=password, **kw)
        return conn

    monkeypatch.setattr(computers_mod, "bind_connection", fake_bind)
    cfg = DirectoryInventoryConfig(**_cfg())
    full = computers_mod.read_computers(cfg)
    assert [c.name for c in full.computers] == ["a", "b", "c"] and not full.truncated
    assert conn.unbound
    args = conn.paged.args
    assert args["base"] == cfg.base_dn and args["filter"] == "(objectCategory=computer)"
    assert args["paged_size"] == 500 and args["generator"] is True
    assert set(args["attributes"]) == {
        "name", "dNSHostName", "operatingSystem", "userAccountControl",
        "lastLogonTimestamp", "primaryGroupID", "whenCreated",
    }  # fmt: skip
    assert seen["user"] == cfg.bind_dn and seen["password"] == "not-a-real-secret"

    cut = computers_mod.read_computers(cfg, max_computers=2)
    assert [c.name for c in cut.computers] == ["a", "b"] and cut.truncated

    def refuse(*a: Any, **kw: Any) -> Any:
        from ldap3.core.exceptions import LDAPBindError

        raise LDAPBindError("invalid credentials")

    monkeypatch.setattr(computers_mod, "bind_connection", refuse)
    with pytest.raises(DirectoryError, match="service account was refused"):
        computers_mod.read_computers(cfg)

    def unreachable(*a: Any, **kw: Any) -> Any:
        raise ConnectionRefusedError("secret detail")

    monkeypatch.setattr(computers_mod, "bind_connection", unreachable)
    with pytest.raises(DirectoryError, match="ConnectionRefusedError") as exc:
        computers_mod.read_computers(cfg)
    assert "secret detail" not in str(exc.value)


# ------------------------------------------------------------------ the sync


async def test_sync_keeps_enabled_fresh_hosts_and_lists_the_rest(
    deps: Deps, operation: Operation
) -> None:
    _configure(deps, "corp")
    reader = FakeDirectories(
        corp=_listing(
            _computer("WS-01"),
            _computer("ws-02", days_ago=200),  # stale
            _computer("ws-03", enabled=False),  # disabled, fresh logon
            _computer("ws-04", enabled=False, days_ago=None),  # disabled without timestamp
            _computer("ws-05", days_ago=None),  # enabled without timestamp: expected
            _computer("dc01", dc=True, os="Windows Server 2022"),
        )
    )
    res = await _sync(deps, operation, reader)
    assert res.expected_hosts == ["dc01", "ws-01", "ws-05"]
    (d,) = res.directories
    assert d.model_dump() == {
        "name": "corp", "ok": True, "error": None, "computers": 6, "enabled": 4,
        "stale": 2, "disabled": 2, "domain_controllers": 1, "truncated": False,
    }  # fmt: skip
    assert {(e.host, tuple(e.reasons)) for e in res.excluded} == {
        ("ws-02", ("stale",)),
        ("ws-03", ("disabled",)),
        ("ws-04", ("disabled", "stale")),
    }
    assert res.first_inventory and res.new_hosts == res.expected_hosts
    assert (res.computers, res.total_expected, res.domain_controllers) == (6, 3, 1)

    stored = await _stored(deps, operation)
    assert stored.hosts == ["dc01", "ws-01", "ws-05"]
    assert stored.origins == {"dc01": ["corp"], "ws-01": ["corp"], "ws-05": ["corp"]}
    assert stored.os["dc01"] == "Windows Server 2022" and stored.domain_controllers == ["dc01"]
    assert stored.source == "directory:corp"

    # assets of the environment, with the OS
    assets = {a.key: a for a in await deps.knowledge.list_assets(operation.environment)}
    assert assets["dc01"].os == "Windows Server 2022" and assets["ws-01"].origin == "import"
    assert "dc01.corp.example.internal" in assets["dc01"].names
    assert "ws-03" not in assets

    # audit: counts only
    from sqlalchemy import select

    from ogar.db.models import AuditLogRow

    async with deps.sessions() as session:
        rows = (
            (
                await session.execute(
                    select(AuditLogRow).where(AuditLogRow.action == "inventory.sync")
                )
            )
            .scalars()
            .all()
        )
    (row,) = rows
    assert row.outcome == "ok" and row.actor_id == ANALYST.id
    assert row.detail["expected"] == 3 and row.detail["excluded"] == 3
    assert "ws-01" not in str(row.detail)


async def test_two_directories_merge_by_host_name(deps: Deps, operation: Operation) -> None:
    _configure(deps, "corp", "north")
    reader = FakeDirectories(
        corp=_listing(_computer("ws-01"), _computer("shared", os=None)),
        north=_listing(_computer("jump-1", dc=True), _computer("SHARED", os="Windows 10")),
    )
    res = await _sync(deps, operation, reader)
    assert res.expected_hosts == ["jump-1", "shared", "ws-01"]
    stored = await _stored(deps, operation)
    assert stored.origins["shared"] == ["corp", "north"]
    assert stored.os["shared"] == "Windows 10" and stored.domain_controllers == ["jump-1"]
    assert stored.source == "directory:corp,north"
    # only one of them
    only = FakeDirectories(north=_listing(_computer("jump-1")))
    again = await _sync(deps, operation, only, ["north"])
    assert only.calls == ["north"]
    assert "ws-01" in again.expected_hosts  # corp was not read: its hosts stay
    assert (await _stored(deps, operation)).origins["ws-01"] == ["corp"]
    assert again.disappeared_hosts == []


async def test_unknown_or_missing_directory_is_refused(deps: Deps, operation: Operation) -> None:
    reader = FakeDirectories()
    with pytest.raises(InventoryError, match="no directories are configured"):
        await _sync(deps, operation, reader)
    _configure(deps, "corp")
    with pytest.raises(InventoryError, match="unknown directory: nope; configured: corp"):
        await _sync(deps, operation, reader, ["nope"])
    assert reader.calls == []


async def test_failed_or_truncated_directory_never_shrinks_the_inventory(
    deps: Deps, operation: Operation
) -> None:
    _configure(deps, "corp", "north")
    await _sync(
        deps,
        operation,
        FakeDirectories(
            corp=_listing(_computer("ws-01"), _computer("dc01", dc=True)),
            north=_listing(_computer("n-1"), _computer("n-2")),
        ),
    )
    res = await _sync(
        deps,
        operation,
        FakeDirectories(
            corp=DirectoryError("directory corp unreachable: TimeoutError"),
            north=_listing(_computer("n-1"), truncated=True),  # n-2 not seen: cut at the cap
        ),
    )
    corp, north = res.directories
    assert not corp.ok and "unreachable" in (corp.error or "") and corp.computers == 0
    assert north.ok and north.truncated
    assert res.expected_hosts == ["dc01", "n-1", "n-2", "ws-01"]
    assert res.disappeared_hosts == [] and res.new_hosts == [] and res.retained_hosts == 3
    assert len(res.notes) == 2
    stored = await _stored(deps, operation)
    assert stored.domain_controllers == ["dc01"]  # a kept host keeps its DC flag
    assert stored.origins["ws-01"] == ["corp"]
    # an unexpected reader failure is reported without its message
    res = await _sync(
        deps,
        operation,
        FakeDirectories(corp=RuntimeError("secret"), north=_listing(_computer("n-1"))),
    )
    assert res.directories[0].error == "RuntimeError" and "secret" not in str(res.notes)
    assert "ws-01" in res.expected_hosts
    # a complete read of north now drops n-2
    assert res.disappeared_hosts == ["n-2"]


async def test_second_sync_reports_new_and_disappeared_hosts(
    deps: Deps, operation: Operation
) -> None:
    _configure(deps, "corp")
    await _sync(deps, operation, FakeDirectories(corp=_listing(_computer("a"), _computer("b"))))
    res = await _sync(
        deps,
        operation,
        FakeDirectories(
            corp=_listing(_computer("b"), _computer("c"), _computer("a", enabled=False))
        ),
    )
    assert not res.first_inventory
    assert res.expected_hosts == ["b", "c"]
    assert res.new_hosts == ["c"] and res.disappeared_hosts == ["a"]
    assert [(e.host, e.reasons) for e in res.excluded] == [("a", ["disabled"])]


async def test_file_imported_hosts_survive_a_sync(
    deps: Deps, operation: Operation, tmp_path: Path
) -> None:
    from ogar.dco.inventory import import_inventory

    file = tmp_path / "hosts.txt"
    file.write_text("legacy-1\nws-01\n", encoding="utf-8")
    async with deps.sessions() as session, session.begin():
        await import_inventory(session, operation, file, actor=ANALYST)
    _configure(deps, "corp")
    res = await _sync(deps, operation, FakeDirectories(corp=_listing(_computer("ws-01"))))
    assert res.expected_hosts == ["legacy-1", "ws-01"] and res.new_hosts == []
    stored = await _stored(deps, operation)
    assert stored.origins == {"ws-01": ["corp"]} and stored.source == "directory:corp + file"


async def test_domain_controller_is_proposed_once_and_never_active(
    deps: Deps, operation: Operation
) -> None:
    _configure(deps, "corp")
    reader = FakeDirectories(corp=_listing(_computer("dc01", dc=True), _computer("dc02", dc=True)))
    first = await _sync(deps, operation, reader)
    assert first.dc_facts_proposed == 2
    env = operation.environment
    proposed = await deps.knowledge.list_facts(env, status="proposed")
    assert {f.subject for f in proposed} == {"dc01", "dc02"}
    assert all(f.role == "domain_controller" and f.proposed_by == "system:ogar" for f in proposed)
    assert all(f.source_ref == "inventory.sync:corp" for f in proposed)
    assert await deps.knowledge.list_facts(env) == []  # nothing active

    again = await _sync(deps, operation, reader)
    assert again.dc_facts_proposed == 0
    assert len(await deps.knowledge.list_facts(env, status="proposed")) == 2

    # a human rejected one: it is not proposed again either
    await deps.knowledge.reject_fact(env, proposed[0].ref, ANALYST, "not for this one")
    await _sync(deps, operation, reader)
    assert len(await deps.knowledge.list_facts(env, status="proposed")) == 1
    assert len(await deps.knowledge.list_facts(env, status="all")) == 2


async def test_active_domain_controller_fact_is_respected(deps: Deps, operation: Operation) -> None:
    await deps.knowledge.add_fact(
        operation.environment,
        subject="dc01",
        role="domain_controller",
        statement="the main DC",
        actor=ANALYST,
    )
    _configure(deps, "corp")
    res = await _sync(deps, operation, FakeDirectories(corp=_listing(_computer("dc01", dc=True))))
    assert res.dc_facts_proposed == 0
    assert await deps.knowledge.list_facts(operation.environment, status="proposed") == []


# ------------------------------------------------------------------ the refute rule and coverage


async def test_refute_rule_sees_the_synced_inventory(deps: Deps, operation: Operation) -> None:
    _configure(deps, "corp")
    # ws-01 reports endpoint telemetry in the fixture's data; ws-02 and srv-09 do not
    reader = FakeDirectories(
        corp=_listing(_computer("WS-01"), _computer("ws-02"), _computer("srv-09"))
    )
    await _sync(deps, operation, reader)
    mission_id, ref = await _hypothesis(deps, operation, data_sources=[ENDPOINT])
    with pytest.raises(HuntError, match=r"2 of 3 inventoried hosts.*srv-09, ws-02"):
        await deps.hunt.conclude_hypothesis(mission_id, ref, "refuted", "nothing", ANALYST)

    rows = await _coverage(deps, operation)
    assert rows[0].inventoried == 3 and rows[0].missing == ["srv-09", "ws-02"]

    # the machines that do not report are disabled in the directory: refuting is allowed
    await _sync(
        deps,
        operation,
        FakeDirectories(
            corp=_listing(
                _computer("ws-01"),
                _computer("ws-02", enabled=False),
                _computer("srv-09", days_ago=400),
            )
        ),
    )
    mission_id, ref = await _hypothesis(deps, operation, data_sources=[ENDPOINT])
    assert "refuted" in await deps.hunt.conclude_hypothesis(
        mission_id, ref, "refuted", "nothing", ANALYST
    )


async def _coverage(deps: Deps, operation: Operation) -> list[Any]:
    async with deps.sessions() as session:
        return await coverage(session, operation)


def test_nodes_stored_before_directory_sync_still_load() -> None:
    old = {"hosts": ["a", "b"], "source": "hosts.txt", "imported_at": "2026-01-01T00:00:00+00:00"}
    inv = HostInventory.model_validate(old)
    assert inv.origins == {} and inv.os == {} and inv.domain_controllers == []


def test_cli_inventory_sync_and_show(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    from sqlalchemy.ext.asyncio import create_async_engine
    from typer.testing import CliRunner

    from ogar.cli.main import app as cli
    from ogar.db.models import Base
    from ogar.db.session import make_session_factory
    from tests.conftest import add_operation

    url = f"sqlite+aiosqlite:///{tmp_path / 'ogar.db'}"
    config = tmp_path / "config.yaml"
    config.write_text(
        f"database: {{url: '{url}'}}\n"
        "inventory:\n  directories:\n"
        "    - {name: corp, url: 'ldap://127.0.0.1:1389', allow_insecure: true,\n"
        "       bind_dn: 'CN=svc,DC=corp', base_dn: 'DC=corp', bind_password: lab-only}\n",
        encoding="utf-8",
    )

    async def seed() -> str:
        engine = create_async_engine(url)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        op = await add_operation(make_session_factory(engine), "op-cli")
        await engine.dispose()
        return op.name

    op_name = asyncio.run(seed())
    state = {"round": 0}

    def reader(cfg: DirectoryInventoryConfig) -> ComputerListing:
        state["round"] += 1
        if state["round"] == 2:
            raise DirectoryError("directory corp unreachable: TimeoutError")
        return _listing(
            _computer("dc01", dc=True),
            _computer("ws-01"),
            _computer("ws-02", enabled=False),
            _computer("ws-03", days_ago=500),
        )

    from ogar.dco import directory_sync

    monkeypatch.setattr(directory_sync, "default_reader", reader)
    run = CliRunner().invoke
    cfg = ["--config", str(config)]

    first = run(cli, ["inventory", "sync", "-o", op_name, *cfg])
    assert first.exit_code == 0, first.output
    assert "corp: 4 computers, 3 enabled, 1 stale, 1 disabled, 1 domain controllers" in first.output
    assert "expected hosts: 2 (2 new, 0 gone); domain controller proposals: 1" in first.output
    assert "left out: ws-02 [corp] disabled" in first.output
    assert "left out: ws-03 [corp] stale" in first.output

    failed = run(cli, ["inventory", "sync", "-o", op_name, *cfg])
    assert failed.exit_code == 0, failed.output
    assert "corp: FAILED - directory corp unreachable: TimeoutError" in failed.output
    assert "expected hosts: 2 (0 new, 0 gone, 2 kept from earlier syncs)" in failed.output

    unknown = run(cli, ["inventory", "sync", "-o", op_name, "--directory", "nope", *cfg])
    assert unknown.exit_code == 1 and "unknown directory: nope" in unknown.output

    shown = run(cli, ["inventory", "show", "-o", op_name, *cfg])
    assert shown.exit_code == 0, shown.output
    assert "inventory: 2 hosts (corp=2)" in shown.output
    assert "domain controllers: dc01" in shown.output
