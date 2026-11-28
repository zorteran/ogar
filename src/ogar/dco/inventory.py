"""Host inventory: the hosts that *should* send endpoint telemetry (ADR-011).

Input file: plain text (one host per line, ``#`` comments) or CSV with a ``host`` (or ``name``)
column. Names are normalised (``WS-07.corp.local`` -> ``ws-07``) so they compare with the
``host.name`` values discovery stores in ``DataSource.reporting_hosts``.
"""

from __future__ import annotations

import csv
import io
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.audit import log as audit
from ogar.db.models import GraphNodeRow, OperationRow
from ogar.domain.models import Actor, Operation
from ogar.graphs import store
from ogar.graphs.kinds import Graph, HostInventory, normalise_host

_CSV_COLUMNS = ("host", "name")


class InventoryError(ValueError):
    pass


def parse_hosts(text: str) -> list[str]:
    """Normalised, de-duplicated, sorted host names from a txt or CSV inventory."""
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not lines:
        raise InventoryError("the inventory file contains no hosts")
    header = [c.strip().lower() for c in next(csv.reader([lines[0]]))]
    column = next((c for c in _CSV_COLUMNS if c in header), None)
    if column is not None:
        reader = csv.DictReader(io.StringIO("\n".join(lines)), fieldnames=header)
        next(reader)  # header row
        raw = [(row.get(column) or "") for row in reader]
    else:
        raw = [ln.split("#", 1)[0] for ln in lines]
    hosts = {normalise_host(h) for h in raw if h.strip()}
    if not hosts:
        raise InventoryError("the inventory file contains no hosts")
    return sorted(hosts)


@dataclass(frozen=True)
class FoundInventory:
    node: GraphNodeRow
    #: None = the operation's own inventory; else ``{"operation": name, "imported_at": ...}`` of
    #: the operation of the same environment the inventory was taken from
    source: dict[str, str | None] | None


def _imported_at(node: GraphNodeRow) -> datetime:
    raw = node.props.get("imported_at")
    try:
        at = datetime.fromisoformat(str(raw))
    except ValueError:
        return datetime.min.replace(tzinfo=UTC)
    return at if at.tzinfo else at.replace(tzinfo=UTC)


async def find_inventory(session: AsyncSession, operation_scope: str) -> FoundInventory | None:
    """The host inventory in force for the operation whose id is ``operation_scope``.

    The operation's own inventory (import or directory sync) always wins. Without one, the most
    recently imported inventory of another operation of the same environment is used, marked
    through ``source``: the hosts that should report belong to the environment, not to the
    operation that happened to import them."""
    own = await store.find_node(
        session,
        graph=Graph.ENV,
        scope=operation_scope,
        kind="host_inventory",
        dedup_key="inventory",
    )
    if own is not None:
        return FoundInventory(own, None)
    try:
        op_id = uuid.UUID(operation_scope)
    except ValueError:
        return None
    env = (
        await session.execute(select(OperationRow.environment).where(OperationRow.id == op_id))
    ).scalar_one_or_none()
    if env is None:
        return None
    siblings = (
        await session.execute(
            select(OperationRow.id, OperationRow.name).where(
                OperationRow.environment == env, OperationRow.id != op_id
            )
        )
    ).all()
    best: tuple[GraphNodeRow, str] | None = None
    for sibling_id, name in siblings:
        node = await store.find_node(
            session,
            graph=Graph.ENV,
            scope=str(sibling_id),
            kind="host_inventory",
            dedup_key="inventory",
        )
        if node is not None and (best is None or _imported_at(node) > _imported_at(best[0])):
            best = (node, name)
    if best is None:
        return None
    return FoundInventory(
        best[0], {"operation": best[1], "imported_at": best[0].props.get("imported_at")}
    )


async def find_inventory_node(session: AsyncSession, operation_scope: str) -> GraphNodeRow | None:
    """:func:`find_inventory` for callers that only need the node."""
    found = await find_inventory(session, operation_scope)
    return None if found is None else found.node


async def import_inventory_text(
    session: AsyncSession, operation: Operation, text: str, *, source: str, actor: Actor
) -> int:
    """Store the operation's own inventory from txt / CSV text (``ogar inventory import`` and
    the upload endpoint share this). ``source`` is the file name shown as the inventory's origin."""
    operation.require_writable()
    hosts = parse_hosts(text)
    await store.upsert_nodes(
        session,
        graph=Graph.ENV,
        scope=str(operation.id),
        kind="host_inventory",
        items=[
            HostInventory(hosts=hosts, source=source, imported_at=datetime.now(UTC).isoformat())
        ],
        classification=operation.classification,
        actor=actor,
    )
    audit.record(
        session,
        actor=actor,
        action="inventory.import",
        outcome="ok",
        object_ref=source,
        operation_id=operation.id,
        detail={"hosts": len(hosts)},
    )
    return len(hosts)


async def import_inventory(
    session: AsyncSession, operation: Operation, path: Path, *, actor: Actor
) -> int:
    return await import_inventory_text(
        session, operation, path.read_text(encoding="utf-8"), source=path.name, actor=actor
    )


@dataclass
class SourceCoverage:
    dataset: str
    reporting: int
    inventoried: int | None  # None = no inventory imported
    covered: int
    missing: list[str]


async def coverage(session: AsyncSession, operation: Operation) -> list[SourceCoverage]:
    """Per endpoint data source: how much of the inventory reports."""
    scope = str(operation.id)
    node = await find_inventory_node(session, scope)
    inventory = None if node is None else set(HostInventory.model_validate(node.props).hosts)
    out = []
    for src in await store.nodes(session, graph=Graph.ENV, scope=scope, kind="data_source"):
        if src.props.get("family") != "endpoint":
            continue
        reporting = set(src.props.get("reporting_hosts", []))
        count = int(src.props.get("reporting_host_count", len(reporting)))
        out.append(
            SourceCoverage(
                dataset=src.props["dataset"],
                reporting=count,
                inventoried=None if inventory is None else len(inventory),
                covered=0 if inventory is None else len(inventory & reporting),
                missing=[] if inventory is None else sorted(inventory - reporting),
            )
        )
    return out
