"""Host inventory from Active Directory / LDAP computer objects (ADR-011).

Reads the computer objects of every configured directory (read-only), keeps the enabled,
non-stale ones as the hosts that SHOULD send endpoint telemetry and stores them through the same
``host_inventory`` node ``import_inventory`` writes, so ``coverage`` and the "cannot conclude
refuted" rule work unchanged. A directory that cannot be read (or whose list was cut at the
cap) never shrinks the inventory: its previously imported hosts stay.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from pydantic import BaseModel, Field

from ogar.audit import log as audit
from ogar.backends.directory import ComputerListing, DirectoryComputer, DirectoryError
from ogar.config import DirectoryInventoryConfig, Settings
from ogar.db.session import SessionFactory
from ogar.dco.inventory import InventoryError
from ogar.domain.models import SYSTEM, Actor, Operation
from ogar.graphs import store
from ogar.graphs.kinds import Graph, HostInventory, normalise_host
from ogar.knowledge.models import AssetInput, AssetKind, Origin, Role, SubjectKind
from ogar.knowledge.service import KnowledgeError, KnowledgeService
from ogar.knowledge.subjects import normalise_subject

#: reads one directory (synchronous; run in a worker thread). Tests inject a fake.
DirectoryReader = Callable[[DirectoryInventoryConfig], ComputerListing]

MAX_ERROR_CHARS = 300


class SyncDeps(Protocol):
    """What the sync needs: ``agents.deps.Deps`` has all of it, the CLI passes a small bundle."""

    settings: Settings
    sessions: SessionFactory
    knowledge: KnowledgeService


@dataclass
class SyncContext:
    settings: Settings
    sessions: SessionFactory
    knowledge: KnowledgeService


class DirectorySyncStatus(BaseModel):
    name: str
    ok: bool
    error: str | None = None
    #: computer objects read
    computers: int = 0
    #: accounts that are not disabled (stale ones included)
    enabled: int = 0
    #: logged on longer ago than ``stale_days`` (a disabled account without a timestamp too)
    stale: int = 0
    disabled: int = 0
    #: domain controllers among the expected hosts
    domain_controllers: int = 0
    truncated: bool = False


class ExcludedComputer(BaseModel):
    host: str
    directory: str
    reasons: list[str]


class InventorySyncResult(BaseModel):
    directories: list[DirectorySyncStatus]
    computers: int = 0
    enabled: int = 0
    stale: int = 0
    disabled: int = 0
    domain_controllers: int = 0
    #: the hosts that should send endpoint telemetry now
    expected_hosts: list[str]
    total_expected: int
    #: expected now, not in the inventory before (every host on the first sync)
    new_hosts: list[str]
    #: in the inventory before, not any more
    disappeared_hosts: list[str]
    first_inventory: bool = False
    #: disabled / stale computers, left out of the expected hosts
    excluded: list[ExcludedComputer] = Field(default_factory=list)
    #: hosts kept from a directory that could not be read in full this time
    retained_hosts: int = 0
    dc_facts_proposed: int = 0
    notes: list[str] = Field(default_factory=list)


@dataclass
class _Host:
    origins: list[str]
    os: str | None = None
    dc: bool = False
    fqdn: str | None = None


def default_reader(cfg: DirectoryInventoryConfig) -> ComputerListing:
    from ogar.backends.directory import read_computers

    return read_computers(cfg)


def is_stale(computer: DirectoryComputer, now: datetime, stale_days: int) -> bool:
    """Older than ``stale_days`` by lastLogonTimestamp; without a timestamp stale only when the
    account is also disabled (a never-used enabled account may be a machine about to be set up)."""
    if computer.last_logon is None:
        return not computer.enabled
    return now - computer.last_logon > timedelta(days=stale_days)


def _clip(text: str) -> str:
    return text[:MAX_ERROR_CHARS]


async def _read_all(
    configs: list[DirectoryInventoryConfig], reader: DirectoryReader
) -> list[ComputerListing | str]:
    """One listing per directory, or the error text of the one that failed."""

    async def one(cfg: DirectoryInventoryConfig) -> ComputerListing | str:
        try:
            return await asyncio.to_thread(reader, cfg)
        except DirectoryError as exc:
            return _clip(str(exc) or "directory error")
        except Exception as exc:  # an injected or unexpected reader: report, never crash the sync
            return _clip(f"{type(exc).__name__}")

    return list(await asyncio.gather(*(one(c) for c in configs)))


async def sync_inventory_from_directory(
    deps: SyncDeps,
    operation: Operation,
    actor: Actor,
    directory_names: list[str] | None = None,
    *,
    reader: DirectoryReader | None = None,
    now: datetime | None = None,
) -> InventorySyncResult:
    """Read the configured directories (all, or the named ones) and update the operation's host
    inventory, the environment's assets and proposals for domain controllers."""
    operation.require_writable()
    reader = reader or default_reader
    now = now or datetime.now(UTC)
    configured = deps.settings.inventory.directories
    if not configured:
        raise InventoryError("no directories are configured (inventory.directories)")
    by_name = {d.name.lower(): d for d in configured}
    if directory_names:
        unknown = sorted({n for n in directory_names if n.lower() not in by_name})
        if unknown:
            raise InventoryError(
                f"unknown directory: {', '.join(unknown)}; configured: "
                f"{', '.join(d.name for d in configured)}"
            )
        wanted = {n.lower() for n in directory_names}
        chosen = [d for d in configured if d.name.lower() in wanted]
    else:
        chosen = list(configured)

    listings = await _read_all(chosen, reader)

    scope = str(operation.id)
    async with deps.sessions() as session:
        node = await store.find_node(
            session, graph=Graph.ENV, scope=scope, kind="host_inventory", dedup_key="inventory"
        )
    previous = None if node is None else HostInventory.model_validate(node.props)
    old_hosts = set() if previous is None else {normalise_host(h) for h in previous.hosts}

    statuses: list[DirectorySyncStatus] = []
    excluded: list[ExcludedComputer] = []
    notes: list[str] = []
    fresh: dict[str, _Host] = {}
    #: directories whose listing is complete and therefore authoritative for their hosts
    authoritative: set[str] = set()
    for cfg, listing in zip(chosen, listings, strict=True):
        if isinstance(listing, str):
            statuses.append(DirectorySyncStatus(name=cfg.name, ok=False, error=listing))
            notes.append(
                f"directory {cfg.name} could not be read ({listing}); "
                "its hosts from earlier syncs were kept"
            )
            continue
        status = DirectorySyncStatus(
            name=cfg.name, ok=True, computers=len(listing.computers), truncated=listing.truncated
        )
        if listing.truncated:
            notes.append(
                f"directory {cfg.name}: the list was cut at the cap; hosts not seen this time "
                "were kept from earlier syncs"
            )
        else:
            authoritative.add(cfg.name)
        for computer in listing.computers:
            host = normalise_host(computer.name)
            stale = is_stale(computer, now, cfg.stale_days)
            reasons = (["disabled"] if not computer.enabled else []) + (["stale"] if stale else [])
            status.enabled += computer.enabled
            status.disabled += not computer.enabled
            status.stale += stale
            if reasons:
                excluded.append(ExcludedComputer(host=host, directory=cfg.name, reasons=reasons))
                continue
            status.domain_controllers += computer.is_domain_controller
            slot = fresh.setdefault(host, _Host(origins=[]))
            if cfg.name not in slot.origins:
                slot.origins.append(cfg.name)
            slot.os = slot.os or computer.os
            slot.dc = slot.dc or computer.is_domain_controller
            slot.fqdn = slot.fqdn or computer.fqdn
        statuses.append(status)

    # hosts kept from earlier syncs: file imports (no origin) and every origin whose directory
    # was not read completely just now
    expected: dict[str, _Host] = {h: _Host(list(v.origins), v.os, v.dc) for h, v in fresh.items()}
    retained: set[str] = set()
    if previous is not None:
        old_dcs = {normalise_host(h) for h in previous.domain_controllers}
        for host in sorted(old_hosts):
            kept = [d for d in previous.origins.get(host, []) if d not in authoritative]
            was_directory_host = host in previous.origins
            if was_directory_host and not kept:
                continue  # an authoritative directory no longer lists it as expected
            if host not in expected:
                expected[host] = _Host([])
                retained.add(host)
            slot = expected[host]
            for d in kept:
                if d not in slot.origins:
                    slot.origins.append(d)
            slot.os = slot.os or previous.os.get(host)
            slot.dc = slot.dc or host in old_dcs

    hosts = sorted(expected)
    manual = [h for h in hosts if not expected[h].origins]
    names = sorted({d for h in expected.values() for d in h.origins})
    source = "directory:" + ",".join(names) if names else "directory"
    if manual:
        source += " + file"
    inventory = HostInventory(
        hosts=hosts,
        source=source,
        imported_at=now.isoformat(),
        origins={h: sorted(expected[h].origins) for h in hosts if expected[h].origins},
        os={h: o for h in hosts if (o := expected[h].os)},
        domain_controllers=[h for h in hosts if expected[h].dc],
    )

    result = InventorySyncResult(
        directories=statuses,
        computers=sum(s.computers for s in statuses),
        enabled=sum(s.enabled for s in statuses),
        stale=sum(s.stale for s in statuses),
        disabled=sum(s.disabled for s in statuses),
        domain_controllers=len(inventory.domain_controllers),
        expected_hosts=hosts,
        total_expected=len(hosts),
        new_hosts=sorted(set(hosts) - old_hosts),
        disappeared_hosts=sorted(old_hosts - set(hosts)),
        first_inventory=previous is None,
        excluded=sorted(excluded, key=lambda e: (e.directory, e.host)),
        retained_hosts=len(retained),
        notes=notes,
    )

    failed = sum(not s.ok for s in statuses)
    async with deps.sessions() as session, session.begin():
        await store.upsert_nodes(
            session,
            graph=Graph.ENV,
            scope=scope,
            kind="host_inventory",
            items=[inventory],
            classification=operation.classification,
            actor=actor,
        )
        audit.record(
            session,
            actor=actor,
            action="inventory.sync",
            outcome="partial" if failed else "ok",
            object_ref="directory",
            operation_id=operation.id,
            detail={
                "directories": len(statuses),
                "failed": failed,
                "computers": result.computers,
                "expected": result.total_expected,
                "new": len(result.new_hosts),
                "disappeared": len(result.disappeared_hosts),
                "excluded": len(result.excluded),
            },
        )

    await _upsert_assets(deps.knowledge, operation, actor, fresh)
    result.dc_facts_proposed = await _propose_domain_controllers(deps.knowledge, operation, fresh)
    return result


async def _upsert_assets(
    knowledge: KnowledgeService, operation: Operation, actor: Actor, fresh: dict[str, _Host]
) -> None:
    if not fresh:
        return
    assets = [
        AssetInput(
            kind=AssetKind.HOST,
            key=host,
            names=[host] + ([slot.fqdn] if slot.fqdn else []),
            os=slot.os,
            seen_in=[{"dataset": f"directory:{slot.origins[0]}"}],
            roles=[Role.DOMAIN_CONTROLLER.value] if slot.dc else [],
        )
        for host, slot in sorted(fresh.items())
    ]
    await knowledge.upsert_assets(
        operation.environment,
        assets,
        actor=actor,
        origin=Origin.IMPORT,
        source="directory:" + ",".join(sorted({d for s in fresh.values() for d in s.origins})),
    )


async def _propose_domain_controllers(
    knowledge: KnowledgeService, operation: Operation, fresh: dict[str, _Host]
) -> int:
    """A ``proposed`` fact (role domain_controller, proposer = system) per domain controller that
    has no fact for that role yet - active, proposed, rejected or revoked: a human's earlier
    decision is not asked again. Proposals are never context until a human accepts them."""
    dcs = {h: s for h, s in fresh.items() if s.dc}
    if not dcs:
        return 0
    env = operation.environment
    have = {
        f.subject
        for f in await knowledge.list_facts(env, status="all")
        if f.subject_kind == SubjectKind.HOST and f.role == Role.DOMAIN_CONTROLLER
    }
    proposed = 0
    for host, slot in sorted(dcs.items()):
        if normalise_subject(SubjectKind.HOST, host) in have:
            continue
        directory = slot.origins[0]
        try:
            await knowledge.propose_fact(
                env,
                subject=host,
                role=Role.DOMAIN_CONTROLLER.value,
                statement=f"Domain controller of directory {directory} (computer object in AD).",
                actor=SYSTEM,
                kind=SubjectKind.HOST.value,
                source_ref=f"inventory.sync:{directory}",
            )
        except KnowledgeError:
            continue  # another proposal for this host is already waiting
        proposed += 1
    return proposed
