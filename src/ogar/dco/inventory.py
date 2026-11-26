"""Host inventory: the hosts that *should* send endpoint telemetry (ADR-011).

Input file: plain text (one host per line, ``#`` comments) or CSV with a ``host`` (or ``name``)
column. Names are normalised (``WS-07.corp.local`` -> ``ws-07``) so they compare with the
``host.name`` values discovery stores in ``DataSource.reporting_hosts``.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from ogar.audit import log as audit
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


async def import_inventory(
    session: AsyncSession, operation: Operation, path: Path, *, actor: Actor
) -> int:
    hosts = parse_hosts(path.read_text(encoding="utf-8"))
    await store.upsert_nodes(
        session,
        graph=Graph.ENV,
        scope=str(operation.id),
        kind="host_inventory",
        items=[
            HostInventory(hosts=hosts, source=path.name, imported_at=datetime.now(UTC).isoformat())
        ],
        classification=operation.classification,
        actor=actor,
    )
    audit.record(
        session,
        actor=actor,
        action="inventory.import",
        outcome="ok",
        object_ref=path.name,
        operation_id=operation.id,
        detail={"hosts": len(hosts)},
    )
    return len(hosts)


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
    node = await store.find_node(
        session, graph=Graph.ENV, scope=scope, kind="host_inventory", dedup_key="inventory"
    )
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
