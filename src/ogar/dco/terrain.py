"""Import of network segments and key terrain from CSV (manual correction happens in the UI/CLI).

CSV columns (header required): type,name,cidrs,hosts,ips,segment,criticality,owner,note
  type = segment | key_terrain ; list-valued cells are separated by ';'
"""

from __future__ import annotations

import csv
import io
import ipaddress
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from ogar.audit import log as audit
from ogar.domain.models import Actor, Operation
from ogar.graphs import store
from ogar.graphs.kinds import Graph, KeyTerrain, NetworkSegment, Props


class TerrainError(ValueError):
    pass


def _list(cell: str | None) -> list[str]:
    return [p.strip() for p in (cell or "").split(";") if p.strip()]


def parse_csv(text: str) -> tuple[list[NetworkSegment], list[KeyTerrain]]:
    segments: list[NetworkSegment] = []
    terrain: list[KeyTerrain] = []
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames or "type" not in reader.fieldnames or "name" not in reader.fieldnames:
        raise TerrainError("CSV needs a header with at least: type,name")
    for line, row in enumerate(reader, start=2):
        kind, name = (row.get("type") or "").strip().lower(), (row.get("name") or "").strip()
        if not name:
            raise TerrainError(f"line {line}: name is empty")
        try:
            if kind == "segment":
                cidrs = _list(row.get("cidrs"))
                for cidr in cidrs:
                    ipaddress.ip_network(cidr, strict=False)
                segments.append(
                    NetworkSegment(name=name, cidrs=cidrs, description=row.get("note") or None)
                )
            elif kind == "key_terrain":
                ips = _list(row.get("ips"))
                for ip in ips:
                    ipaddress.ip_address(ip)
                terrain.append(
                    KeyTerrain(
                        name=name,
                        hosts=_list(row.get("hosts")),
                        ips=ips,
                        segment=(row.get("segment") or "").strip() or None,
                        criticality=(row.get("criticality") or "high").strip().lower(),
                        owner=(row.get("owner") or "").strip() or None,
                        note=(row.get("note") or "").strip() or None,
                    )
                )
            else:
                raise TerrainError(f"type must be segment or key_terrain, got {kind!r}")
        except ValueError as exc:
            raise TerrainError(f"line {line}: {exc}") from exc
    return segments, terrain


async def import_terrain(
    session: AsyncSession, operation: Operation, path: Path, *, actor: Actor
) -> tuple[int, int]:
    operation.require_writable()
    segments, terrain = parse_csv(path.read_text(encoding="utf-8"))
    for kind, items in (("network_segment", segments), ("key_terrain", terrain)):
        props: list[Props] = list(items)
        await store.upsert_nodes(
            session,
            graph=Graph.ENV,
            scope=str(operation.id),
            kind=kind,
            items=props,
            classification=operation.classification,
            actor=actor,
        )
    audit.record(
        session,
        actor=actor,
        action="terrain.import",
        outcome="ok",
        object_ref=path.name,
        operation_id=operation.id,
        detail={"segments": len(segments), "key_terrain": len(terrain)},
    )
    return len(segments), len(terrain)
