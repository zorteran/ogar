"""Portable operation archive: export on a deployable kit, import (merge) at the home instance.

``tar.gz`` layout::

    manifest.json            format version, operation, per-table row counts and sha256
    tables/<table>.jsonl     one JSON object per row
    evidence/<sha256>        every evidence object the operation refers to

Import verifies every checksum before touching the database, keeps UUIDs, re-maps graph nodes
that already exist under the same dedup key (the global threat graph), and is idempotent:
importing the same archive twice changes nothing. ``digest()`` gives a content fingerprint of an
operation, independent of surrogate ids, to prove an import lost nothing.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import uuid
import zlib
from collections import Counter
from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, Uuid, select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.audit import log as audit
from ogar.db.models import (
    ActionRequestRow,
    AgentStepRow,
    AuditLogRow,
    Base,
    EvidenceObjectRow,
    GraphEdgeRow,
    GraphNodeRow,
    HuntAnchorRow,
    MissionEventRow,
    MissionRow,
    OperationRow,
    PlannerTodoRow,
    QueryLedgerRow,
    as_utc,
)
from ogar.db.session import SessionFactory
from ogar.domain.models import Actor
from ogar.evidence.store import EvidenceStore

FORMAT_VERSION = 1
#: tables with surrogate integer keys: (model, natural key columns used to de-duplicate)
SURROGATE: dict[str, tuple[type[Base], tuple[str, ...]]] = {
    "planner_todo": (PlannerTodoRow, ("mission_id", "text", "created_at")),
    "agent_step": (AgentStepRow, ("run_id", "created_at", "kind", "tool_name", "text")),
    "mission_event": (MissionEventRow, ("mission_id", "ts", "kind", "actor")),
    "audit_log": (AuditLogRow, ("ts", "actor_id", "action", "object_ref")),
}
ORDER = [
    "operation", "evidence_object", "graph_node", "graph_edge", "hunt_anchor", "mission",
    "planner_todo", "agent_step", "mission_event", "query_ledger", "action_request", "audit_log",
]  # fmt: skip
MODELS: dict[str, type[Base]] = {
    "operation": OperationRow,
    "evidence_object": EvidenceObjectRow,
    "graph_node": GraphNodeRow,
    "graph_edge": GraphEdgeRow,
    "hunt_anchor": HuntAnchorRow,
    "mission": MissionRow,
    "query_ledger": QueryLedgerRow,
    "action_request": ActionRequestRow,
    **{name: model for name, (model, _) in SURROGATE.items()},
}


class ArchiveError(Exception):
    pass


def _dump(row: Base) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for column in row.__table__.columns:
        value = getattr(row, column.name)
        if isinstance(value, datetime):
            value = as_utc(value).isoformat()
        elif isinstance(value, uuid.UUID):
            value = str(value)
        out[column.name] = value
    return out


def _load(model: type[Base], data: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for column in model.__table__.columns:
        if column.name not in data:
            continue
        value = data[column.name]
        if value is not None and isinstance(column.type, DateTime):
            value = datetime.fromisoformat(value)
        elif value is not None and isinstance(column.type, Uuid):
            value = uuid.UUID(value)
        out[column.name] = value
    return out


def _evidence_refs(tables: dict[str, list[dict[str, Any]]]) -> set[str]:
    refs = {r["evidence_ref"] for r in tables["query_ledger"] if r.get("evidence_ref")}
    for node in tables["graph_node"]:
        props = node["props"]
        refs.update(v for v in (props.get("artifact_refs") or {}).values() if isinstance(v, str))
        if props.get("evidence_ref"):
            refs.add(props["evidence_ref"])
        for ref in props.get("net_session_refs") or []:
            if ref.get("pcap_evidence_ref"):
                refs.add(ref["pcap_evidence_ref"])
        if node["kind"] == "cti_report":
            refs.add(props["sha256"])
        refs.update(props.get("report_ids") or [])
    for action in tables["action_request"]:
        params = action.get("params") or {}
        refs.update(v for v in (params.get("files") or {}).values() if isinstance(v, str))
        if params.get("rule_sha256"):
            refs.add(params["rule_sha256"])
    return {r for r in refs if isinstance(r, str) and len(r) == 64}


async def collect(
    session: AsyncSession, operation_id: uuid.UUID
) -> dict[str, list[dict[str, Any]]]:
    """Every row that belongs to one operation, as plain dicts."""
    operation = await session.get(OperationRow, operation_id)
    if operation is None:
        raise ArchiveError("operation not found")
    missions = list(
        (
            await session.execute(select(MissionRow).where(MissionRow.operation_id == operation_id))
        ).scalars()
    )
    mission_ids = [m.id for m in missions]
    scopes = [str(operation_id), *[str(m) for m in mission_ids]]
    nodes = list(
        (
            await session.execute(select(GraphNodeRow).where(GraphNodeRow.scope.in_(scopes)))
        ).scalars()
    )
    node_ids = {n.id for n in nodes}
    anchors = (
        list(
            (
                await session.execute(
                    select(HuntAnchorRow).where(HuntAnchorRow.hunt_node_id.in_(node_ids))
                )
            ).scalars()
        )
        if node_ids
        else []
    )
    edges = (
        list(
            (
                await session.execute(
                    select(GraphEdgeRow).where(
                        GraphEdgeRow.src_id.in_(node_ids) | GraphEdgeRow.dst_id.in_(node_ids)
                    )
                )
            ).scalars()
        )
        if node_ids
        else []
    )
    # nodes outside the operation that its edges and anchors point at (global threat graph)
    external = (
        {a.target_node_id for a in anchors} | {e.src_id for e in edges} | {e.dst_id for e in edges}
    ) - node_ids
    if external:
        nodes += list(
            (
                await session.execute(select(GraphNodeRow).where(GraphNodeRow.id.in_(external)))
            ).scalars()
        )

    async def rows(model: type[Base], *where: Any) -> list[dict[str, Any]]:
        return [_dump(r) for r in (await session.execute(select(model).where(*where))).scalars()]

    tables: dict[str, list[dict[str, Any]]] = {
        "operation": [_dump(operation)],
        "graph_node": [_dump(n) for n in nodes],
        "graph_edge": [_dump(e) for e in edges],
        "hunt_anchor": [_dump(a) for a in anchors],
        "mission": [_dump(m) for m in missions],
        "planner_todo": await rows(PlannerTodoRow, PlannerTodoRow.mission_id.in_(mission_ids))
        if mission_ids
        else [],
        "agent_step": await rows(AgentStepRow, AgentStepRow.operation_id == operation_id),
        "mission_event": await rows(MissionEventRow, MissionEventRow.operation_id == operation_id),
        "query_ledger": await rows(QueryLedgerRow, QueryLedgerRow.operation_id == operation_id),
        "action_request": await rows(
            ActionRequestRow, ActionRequestRow.operation_id == operation_id
        ),
        "audit_log": await rows(AuditLogRow, AuditLogRow.operation_id == operation_id),
    }
    refs = _evidence_refs(tables)
    tables["evidence_object"] = (
        await rows(EvidenceObjectRow, EvidenceObjectRow.sha256.in_(refs)) if refs else []
    )
    return tables


def _jsonl(rows: list[dict[str, Any]]) -> bytes:
    return "".join(
        json.dumps(r, sort_keys=True, ensure_ascii=False, default=str) + "\n" for r in rows
    ).encode()


async def export_operation(
    sessions: SessionFactory, store: EvidenceStore, operation_id: uuid.UUID, *, actor: Actor
) -> bytes:
    async with sessions() as session:
        tables = await collect(session, operation_id)
    manifest: dict[str, Any] = {
        "format": FORMAT_VERSION,
        "operation_id": str(operation_id),
        "operation_name": tables["operation"][0]["name"],
        "classification": tables["operation"][0]["classification"],
        "tables": {},
        "evidence": [],
    }
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:

        def add(name: str, data: bytes) -> None:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))

        for name in ORDER:
            data = _jsonl(tables[name])
            manifest["tables"][name] = {
                "rows": len(tables[name]),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            add(f"tables/{name}.jsonl", data)
        for row in tables["evidence_object"]:
            add(f"evidence/{row['sha256']}", store.get(row["sha256"]))
            manifest["evidence"].append(row["sha256"])
        add("manifest.json", json.dumps(manifest, indent=2, sort_keys=True).encode())
    async with sessions() as session, session.begin():
        audit.record(
            session,
            actor=actor,
            action="operation.export",
            outcome="ok",
            object_ref=f"operation:{operation_id}",
            operation_id=operation_id,
            detail={name: info["rows"] for name, info in manifest["tables"].items()},
        )
    return buffer.getvalue()


def read_archive(
    data: bytes,
) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]], dict[str, bytes]]:
    """Parse and verify an archive. Raises :class:`ArchiveError` on any mismatch."""
    members: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for member in tar.getmembers():
                if (
                    not member.isfile()
                    or member.name.startswith(("/", ".."))
                    or ".." in member.name
                ):
                    raise ArchiveError(f"unsafe archive member {member.name!r}")
                handle = tar.extractfile(member)
                assert handle is not None
                members[member.name] = handle.read()
    except (tarfile.TarError, zlib.error, EOFError, OSError) as exc:
        raise ArchiveError(f"not a valid archive: {exc}") from exc
    if "manifest.json" not in members:
        raise ArchiveError("manifest.json missing")
    manifest = json.loads(members["manifest.json"])
    if manifest.get("format") != FORMAT_VERSION:
        raise ArchiveError(f"unsupported archive format {manifest.get('format')!r}")
    tables: dict[str, list[dict[str, Any]]] = {}
    for name, info in manifest["tables"].items():
        blob = members.get(f"tables/{name}.jsonl")
        if blob is None or hashlib.sha256(blob).hexdigest() != info["sha256"]:
            raise ArchiveError(f"table {name}: checksum mismatch or missing")
        tables[name] = [json.loads(line) for line in blob.decode().splitlines() if line]
    evidence: dict[str, bytes] = {}
    for sha in manifest["evidence"]:
        blob = members.get(f"evidence/{sha}")
        if blob is None or hashlib.sha256(blob).hexdigest() != sha:
            raise ArchiveError(f"evidence {sha}: checksum mismatch or missing")
        evidence[sha] = blob
    return manifest, tables, evidence


async def import_operation(
    sessions: SessionFactory, store: EvidenceStore, data: bytes, *, actor: Actor
) -> dict[str, int]:
    """Merge an archive into this instance. Returns how many rows were inserted per table."""
    manifest, tables, evidence = read_archive(data)
    inserted = dict.fromkeys(ORDER, 0)
    uris = {sha: store.put(blob)[1] for sha, blob in evidence.items()}
    async with sessions() as session, session.begin():
        # 1. rows keyed by UUID / sha256: insert when missing
        for name in ("operation", "evidence_object", "mission"):
            model = MODELS[name]
            pk = "sha256" if name == "evidence_object" else "id"
            for raw in tables[name]:
                values = _load(model, raw)
                if name == "evidence_object":
                    values["storage_uri"] = uris[values["sha256"]]
                if await session.get(model, values[pk]) is None:
                    session.add(model(**values))
                    inserted[name] += 1
            await session.flush()

        # 2. graph nodes: keep ids, but reuse an existing node with the same dedup key
        remap: dict[uuid.UUID, uuid.UUID] = {}
        for raw in tables["graph_node"]:
            values = _load(GraphNodeRow, raw)
            existing = (
                await session.execute(
                    select(GraphNodeRow).where(
                        GraphNodeRow.graph == values["graph"],
                        GraphNodeRow.scope == values["scope"],
                        GraphNodeRow.kind == values["kind"],
                        GraphNodeRow.dedup_key == values["dedup_key"],
                    )
                )
            ).scalar_one_or_none()
            if existing is None:
                session.add(GraphNodeRow(**values))
                inserted["graph_node"] += 1
            elif existing.id != values["id"]:
                remap[values["id"]] = existing.id
        await session.flush()

        def mapped(value: uuid.UUID) -> uuid.UUID:
            return remap.get(value, value)

        for raw in tables["graph_edge"]:
            values = _load(GraphEdgeRow, raw)
            values["src_id"], values["dst_id"] = mapped(values["src_id"]), mapped(values["dst_id"])
            exists = (
                await session.execute(
                    select(GraphEdgeRow.id).where(
                        GraphEdgeRow.src_id == values["src_id"],
                        GraphEdgeRow.dst_id == values["dst_id"],
                        GraphEdgeRow.kind == values["kind"],
                    )
                )
            ).first()
            if exists is None:
                if await session.get(GraphEdgeRow, values["id"]) is not None:
                    values["id"] = uuid.uuid4()
                session.add(GraphEdgeRow(**values))
                inserted["graph_edge"] += 1
        for raw in tables["hunt_anchor"]:
            values = _load(HuntAnchorRow, raw)
            values["target_node_id"] = mapped(values["target_node_id"])
            key = (values["hunt_node_id"], values["target_node_id"], values["kind"])
            if await session.get(HuntAnchorRow, key) is None:
                session.add(HuntAnchorRow(**values))
                inserted["hunt_anchor"] += 1
        for name in ("query_ledger", "action_request"):
            model = MODELS[name]
            for raw in tables[name]:
                values = _load(model, raw)
                if await session.get(model, values["id"]) is None:
                    session.add(model(**values))
                    inserted[name] += 1
        await session.flush()

        # 3. tables with surrogate keys: new ids, de-duplicated by natural key
        todo_map: dict[int, int] = {}
        for name, (model, natural) in SURROGATE.items():
            scope_col = "mission_id" if name == "planner_todo" else "operation_id"
            scope_values = (
                [uuid.UUID(m["id"]) for m in tables["mission"]]
                if name == "planner_todo"
                else [uuid.UUID(manifest["operation_id"])]
            )
            # a multiset: two rows may share a natural key (same microsecond, same text)
            present: Counter[tuple[str, ...]] = Counter()
            if scope_values:
                for row in (
                    await session.execute(
                        select(model).where(getattr(model, scope_col).in_(scope_values))
                    )
                ).scalars():
                    present[_natural(_dump(row), natural)] += 1
            for raw in tables[name]:
                natural_key = _natural(raw, natural)
                if present[natural_key] > 0:
                    present[natural_key] -= 1
                    continue
                values = _load(model, raw)
                old_id = values.pop("id")
                row = model(**values)
                session.add(row)
                inserted[name] += 1
                if name == "planner_todo":
                    await session.flush()
                    todo_map[old_id] = row.id  # type: ignore[attr-defined]
        if todo_map:
            await session.flush()
            for row in (
                await session.execute(
                    select(PlannerTodoRow).where(PlannerTodoRow.id.in_(todo_map.values()))
                )
            ).scalars():
                ids = [todo_map.get(i, i) for i in (row.depends_on or {}).get("ids", [])]
                row.depends_on = {"ids": ids}
        audit.record(
            session,
            actor=actor,
            action="operation.import",
            outcome="ok",
            object_ref=f"operation:{manifest['operation_id']}",
            operation_id=uuid.UUID(manifest["operation_id"]),
            detail={"inserted": inserted, "remapped_nodes": len(remap)},
        )
    return inserted


def _natural(row: dict[str, Any], columns: tuple[str, ...]) -> tuple[str, ...]:
    out = []
    for column in columns:
        value = row.get(column)
        if isinstance(value, str) and column in ("ts", "created_at"):
            value = datetime.fromisoformat(value).astimezone(tz=None).isoformat()
        out.append(str(value))
    return tuple(out)


async def digest(sessions: SessionFactory, operation_id: uuid.UUID) -> dict[str, str]:
    """Content fingerprint per table, independent of surrogate ids, node-id remapping and the
    bookkeeping an export/import itself adds. Equal digests on two instances = nothing lost."""
    async with sessions() as session:
        tables = await collect(session, operation_id)
    node_key = {n["id"]: f"{n['graph']}/{n['kind']}/{n['dedup_key']}" for n in tables["graph_node"]}
    out: dict[str, str] = {}
    for name in ORDER:
        canon = []
        for row in tables[name]:
            row = dict(row)
            if name in SURROGATE:
                row.pop("id", None)
                row.pop("depends_on", None)
            if name == "audit_log" and row["action"] in ("operation.export", "operation.import"):
                continue
            if name == "evidence_object":
                row.pop("storage_uri", None)
                row.pop("created_at", None)
            if name == "graph_node":
                row = {
                    k: row[k]
                    for k in ("graph", "kind", "dedup_key", "props", "classification", "created_by")
                }
            if name == "graph_edge":
                row = {
                    "src": node_key.get(row["src_id"]),
                    "dst": node_key.get(row["dst_id"]),
                    "kind": row["kind"],
                }
            if name == "hunt_anchor":
                row = {
                    "src": node_key.get(row["hunt_node_id"]),
                    "dst": node_key.get(row["target_node_id"]),
                    "kind": row["kind"],
                }
            for key, value in list(row.items()):
                if isinstance(value, str) and key in (
                    "ts",
                    "created_at",
                    "updated_at",
                    "closed_at",
                    "requested_at",
                    "decided_at",
                    "time_from",
                    "time_to",
                ):
                    row[key] = (
                        datetime.fromisoformat(value)
                        .astimezone(tz=None)
                        .replace(microsecond=0)
                        .isoformat()
                    )
            canon.append(json.dumps(row, sort_keys=True, ensure_ascii=False, default=str))
        out[name] = hashlib.sha256("\n".join(sorted(canon)).encode()).hexdigest()
    return out
