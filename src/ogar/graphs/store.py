"""Graph store over ``graph_node`` / ``graph_edge``.

Upserts are keyed by ``(graph, scope, kind, dedup_key)`` where the dedup key is computed by the
props model. Bulk variants exist because discovery and the ATT&CK loader write thousands of
rows; they read the existing keys once instead of round-tripping per row.

Writers are assumed to be serialised per (graph, scope): discovery and the STIX loader are
single jobs. The unique constraints are the backstop if that assumption is ever broken.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.db.models import GraphEdgeRow, GraphNodeRow, HuntAnchorRow
from ogar.domain.models import Actor
from ogar.graphs.kinds import EDGE_KINDS, NODE_KINDS, Graph, Props


class GraphSchemaError(ValueError):
    pass


def _check_kind(graph: Graph, kind: str, props: Props) -> None:
    expected = NODE_KINDS[graph].get(kind)
    if expected is None:
        raise GraphSchemaError(f"kind {kind!r} is not defined for graph {graph.value!r}")
    if not isinstance(props, expected):
        raise GraphSchemaError(f"kind {kind!r} needs props of type {expected.__name__}")


async def upsert_nodes(
    session: AsyncSession,
    *,
    graph: Graph,
    scope: str,
    kind: str,
    items: Sequence[Props],
    classification: str,
    actor: Actor,
    mission_id: uuid.UUID | None = None,
) -> dict[str, uuid.UUID]:
    """Insert or update nodes; returns ``{dedup_key: node_id}`` for every item."""
    for props in items:
        _check_kind(graph, kind, props)
    existing = {
        row.dedup_key: row
        for row in (
            await session.execute(
                select(GraphNodeRow).where(
                    GraphNodeRow.graph == graph.value,
                    GraphNodeRow.scope == scope,
                    GraphNodeRow.kind == kind,
                )
            )
        ).scalars()
    }
    ids: dict[str, uuid.UUID] = {}
    for props in items:
        key = props.dedup_key()
        data = props.model_dump(mode="json")
        row = existing.get(key)
        if row is None:
            row = GraphNodeRow(
                id=uuid.uuid4(),
                graph=graph.value,
                scope=scope,
                kind=kind,
                dedup_key=key,
                mission_id=mission_id,
                props=data,
                classification=classification,
                created_by=str(actor),
            )
            session.add(row)
            existing[key] = row
        elif row.props != data:
            row.props = data
        ids[key] = row.id
    await session.flush()
    return ids


async def upsert_node(
    session: AsyncSession,
    *,
    graph: Graph,
    scope: str,
    kind: str,
    props: Props,
    classification: str,
    actor: Actor,
    mission_id: uuid.UUID | None = None,
) -> uuid.UUID:
    ids = await upsert_nodes(
        session,
        graph=graph,
        scope=scope,
        kind=kind,
        items=[props],
        classification=classification,
        actor=actor,
        mission_id=mission_id,
    )
    return ids[props.dedup_key()]


async def upsert_edges(
    session: AsyncSession,
    edges: Iterable[tuple[uuid.UUID, uuid.UUID, str]],
    *,
    actor: Actor,
) -> int:
    """Insert missing ``(src, dst, kind)`` edges; returns how many were new."""
    wanted = set(edges)
    for _, _, kind in wanted:
        if kind not in EDGE_KINDS:
            raise GraphSchemaError(f"unknown edge kind {kind!r}")
    if not wanted:
        return 0
    kinds = {kind for _, _, kind in wanted}
    have = {
        (src, dst, kind)
        for src, dst, kind in (
            await session.execute(
                select(GraphEdgeRow.src_id, GraphEdgeRow.dst_id, GraphEdgeRow.kind).where(
                    GraphEdgeRow.kind.in_(kinds)
                )
            )
        ).all()
    }
    new = wanted - have
    session.add_all(
        GraphEdgeRow(
            id=uuid.uuid4(), src_id=src, dst_id=dst, kind=kind, props={}, created_by=str(actor)
        )
        for src, dst, kind in new
    )
    await session.flush()
    return len(new)


async def nodes(
    session: AsyncSession, *, graph: Graph, scope: str, kind: str | None = None
) -> list[GraphNodeRow]:
    stmt = select(GraphNodeRow).where(
        GraphNodeRow.graph == graph.value, GraphNodeRow.scope == scope
    )
    if kind is not None:
        stmt = stmt.where(GraphNodeRow.kind == kind)
    return list((await session.execute(stmt.order_by(GraphNodeRow.dedup_key))).scalars())


async def find_node(
    session: AsyncSession, *, graph: Graph, scope: str, kind: str, dedup_key: str
) -> GraphNodeRow | None:
    return (
        await session.execute(
            select(GraphNodeRow).where(
                GraphNodeRow.graph == graph.value,
                GraphNodeRow.scope == scope,
                GraphNodeRow.kind == kind,
                GraphNodeRow.dedup_key == dedup_key,
            )
        )
    ).scalar_one_or_none()


async def get_node(session: AsyncSession, node_id: uuid.UUID) -> GraphNodeRow | None:
    return await session.get(GraphNodeRow, node_id)


async def set_props(session: AsyncSession, node: GraphNodeRow, props: Props) -> None:
    """Replace a node's props (validated model in, JSON out). The dedup key does not change."""
    node.props = props.model_dump(mode="json")
    await session.flush()


async def edges_of(
    session: AsyncSession, node_ids: Iterable[uuid.UUID]
) -> list[tuple[uuid.UUID, uuid.UUID, str]]:
    ids = list(node_ids)
    if not ids:
        return []
    rows = await session.execute(
        select(GraphEdgeRow.src_id, GraphEdgeRow.dst_id, GraphEdgeRow.kind).where(
            GraphEdgeRow.src_id.in_(ids) | GraphEdgeRow.dst_id.in_(ids)
        )
    )
    return [(src, dst, kind) for src, dst, kind in rows.all()]


async def add_anchor(
    session: AsyncSession, hunt_node_id: uuid.UUID, target_node_id: uuid.UUID, kind: str
) -> None:
    key = (hunt_node_id, target_node_id, kind)
    if await session.get(HuntAnchorRow, key) is None:
        session.add(
            HuntAnchorRow(hunt_node_id=hunt_node_id, target_node_id=target_node_id, kind=kind)
        )
        await session.flush()


async def anchors_of(
    session: AsyncSession, hunt_node_ids: Iterable[uuid.UUID]
) -> list[HuntAnchorRow]:
    ids = list(hunt_node_ids)
    if not ids:
        return []
    return list(
        (await session.execute(select(HuntAnchorRow).where(HuntAnchorRow.hunt_node_id.in_(ids))))
        .scalars()
        .all()
    )
