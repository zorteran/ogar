"""HTTP API + static UI. Binds to 127.0.0.1 by default; RBAC arrives in stage 7.

Reads are plain GETs over the mission state. The only writes are analyst inputs (new mission,
note, hint, lead triage) - all attributed and audited through the hunt service.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi import Path as ApiPath
from fastapi.responses import FileResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import select, text

from ogar.actuator.service import ActionError
from ogar.agents import mainagent, roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.agents.reporter import build_report, mission_tokens
from ogar.config import get_settings
from ogar.coverage import engine as coverage_engine
from ogar.db.models import (
    AgentStepRow,
    GraphNodeRow,
    MissionEventRow,
    MissionRow,
    QueryLedgerRow,
)
from ogar.dco import phases
from ogar.detection import review as detection_review
from ogar.domain.models import Actor, Operation
from ogar.export.docx import markdown_to_docx
from ogar.graphs import store
from ogar.graphs.kinds import Graph
from ogar.hunt.service import HuntError, short
from ogar.knowledge.models import AssetKind, AssetView, FactView
from ogar.knowledge.service import KnowledgeError
from ogar.services import auth, operations
from ogar.services.runtime import runtime

log = logging.getLogger("ogar.api")
WEB_DIR = Path(__file__).resolve().parent.parent / "web"


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    async with runtime(get_settings()) as deps:
        app.state.deps = deps
        app.state.tasks = set()
        yield
        for task in app.state.tasks:
            task.cancel()


app = FastAPI(title="OGAR", lifespan=lifespan, docs_url=None, redoc_url=None)


def _deps(request: Request) -> Deps:
    deps: Deps = request.app.state.deps
    return deps


async def _authorize(request: Request, needed: str = "viewer") -> Actor:
    """Who is calling, and may they? With ``api.auth: none`` (trusted localhost) everyone is an
    admin named by the X-Ogar-User header; otherwise a bearer token with a sufficient role."""
    deps = _deps(request)
    if deps.settings.api.auth == "none":
        return Actor(type="human", id=request.headers.get("x-ogar-user", "ui")[:64] or "ui")
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="bearer token required")
    async with deps.sessions() as session, session.begin():
        try:
            actor, role = await auth.authenticate(session, header[7:].strip())
        except auth.AuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
    if not auth.allows(role, needed):
        raise HTTPException(
            status_code=403, detail=f"role {role!r} may not do this ({needed} needed)"
        )
    return actor


async def _operation(deps: Deps, ref: str | uuid.UUID) -> Operation:
    async with deps.sessions() as session:
        try:
            return await operations.get_operation(session, ref)
        except operations.OperationNotFoundError as exc:
            raise HTTPException(status_code=404, detail="operation not found") from exc


async def _mission(deps: Deps, mission_id: uuid.UUID) -> MissionRow:
    try:
        return await deps.hunt.get_mission(mission_id)
    except HuntError as exc:
        raise HTTPException(status_code=404, detail="mission not found") from exc


def _row(row: Any) -> dict[str, Any]:
    return {c.name: getattr(row, c.name) for c in row.__table__.columns}


def _node(row: GraphNodeRow) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "ref": short(row.id),
        "kind": row.kind,
        "props": row.props,
        "created_by": row.created_by,
        "created_at": row.created_at,
        "classification": row.classification,
    }


# ------------------------------------------------------------------ health / operations


@app.get("/healthz")
async def healthz(request: Request) -> dict[str, str]:
    async with _deps(request).sessions() as session:
        await session.execute(text("SELECT 1"))
    return {"status": "ok"}


@app.get("/api/operations")
async def list_operations(request: Request) -> list[Operation]:
    await _authorize(request)
    async with _deps(request).sessions() as session:
        return await operations.list_operations(session)


@app.get("/api/environments")
async def environments(request: Request) -> list[dict[str, Any]]:
    """Configured environments and their sources: names, backend kinds and the primary flag.
    Never URLs, keys or any other connection detail."""
    await _authorize(request)
    deps = _deps(request)
    with_network = set(deps.net.source_names()) if deps.net is not None else set()
    out: list[dict[str, Any]] = []
    for env in deps.query.environments.values():
        sources = []
        for name in env.sources:
            kind = (await deps.query.backend_capabilities(name)).backend
            sources.append(
                {
                    "name": name,
                    "kind": kind,
                    "primary": name == env.primary,
                    "network": name in with_network,
                }
            )
        out.append({"name": env.name, "primary": env.primary, "sources": sources})
    return out


@app.get("/api/operations/{operation_id}/environment")
async def environment(request: Request, operation_id: uuid.UUID) -> dict[str, Any]:
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    async with deps.sessions() as session:
        nodes = await store.nodes(session, graph=Graph.ENV, scope=str(op.id))
        shown = [n for n in nodes if n.kind != "ecs_field"]
        edges = await store.edges_of(session, [n.id for n in shown])
    return {
        "nodes": [_node(n) for n in shown],
        "edges": [{"src": str(s), "dst": str(d), "kind": k} for s, d, k in edges],
        "field_count": sum(1 for n in nodes if n.kind == "ecs_field"),
    }


@app.get("/api/operations/{operation_id}/ledger")
async def operation_ledger(
    request: Request, operation_id: uuid.UUID, limit: int = 200
) -> list[dict[str, Any]]:
    await _authorize(request)
    deps = _deps(request)
    await _operation(deps, operation_id)
    async with deps.sessions() as session:
        rows = (
            await session.execute(
                select(QueryLedgerRow)
                .where(QueryLedgerRow.operation_id == operation_id)
                .order_by(QueryLedgerRow.created_at.desc())
                .limit(min(limit, 1000))
            )
        ).scalars()
        return [_row(r) for r in rows]


# ------------------------------------------------------------------ missions


class NewMission(BaseModel):
    input_text: str = Field(min_length=5, max_length=20_000)
    title: str | None = Field(default=None, max_length=300)
    input_kind: str = "text"
    start: bool = True


@app.get("/api/operations/{operation_id}/missions")
async def list_missions(request: Request, operation_id: uuid.UUID) -> list[dict[str, Any]]:
    await _authorize(request)
    deps = _deps(request)
    await _operation(deps, operation_id)
    async with deps.sessions() as session:
        rows = (
            await session.execute(
                select(MissionRow)
                .where(MissionRow.operation_id == operation_id)
                .order_by(MissionRow.created_at.desc())
            )
        ).scalars()
        return [{k: v for k, v in _row(r).items() if k != "report_md"} for r in rows]


async def _drive(deps: Deps, op: Operation, mission_id: uuid.UUID) -> None:
    try:
        await roles.run_intake(deps, op, mission_id)
        await run_mission(deps, op, mission_id)
        await build_report(deps, op, mission_id)
    except Exception:
        log.exception("mission %s failed", mission_id)
        with suppress(Exception):
            await deps.hunt.set_status(mission_id, "failed")


@app.post("/api/operations/{operation_id}/missions", status_code=201)
async def create_mission(
    request: Request, operation_id: uuid.UUID, body: NewMission
) -> dict[str, Any]:
    actor = await _authorize(request, "analyst")
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    mission = await deps.hunt.create_mission(
        op,
        title=body.title or body.input_text[:80],
        input_text=body.input_text,
        input_kind=body.input_kind,
        actor=actor,
    )
    if body.start:
        task = asyncio.create_task(_drive(deps, op, mission.id))
        request.app.state.tasks.add(task)
        task.add_done_callback(request.app.state.tasks.discard)
    return {"id": str(mission.id), "status": mission.status}


@app.get("/api/missions/{mission_id}")
async def mission_state(request: Request, mission_id: uuid.UUID) -> dict[str, Any]:
    await _authorize(request)
    deps = _deps(request)
    await _mission(deps, mission_id)
    snapshot = await deps.hunt.snapshot(mission_id)
    prompt_tokens, completion_tokens = await mission_tokens(deps, mission_id)
    async with deps.sessions() as session:
        node_ids = [n.id for nodes in snapshot.nodes.values() for n in nodes]
        anchors = await store.anchors_of(session, node_ids)
        targets = {
            a.target_node_id: await store.get_node(session, a.target_node_id) for a in anchors
        }
    return {
        "mission": {k: v for k, v in _row(snapshot.mission).items() if k != "report_md"},
        "nodes": [_node(n) for nodes in snapshot.nodes.values() for n in nodes],
        "edges": [{"src": str(s), "dst": str(d), "kind": k} for s, d, k in snapshot.edges],
        "anchors": [
            {
                "src": str(a.hunt_node_id),
                "dst": str(a.target_node_id),
                "kind": a.kind,
                "target_kind": t.kind if (t := targets.get(a.target_node_id)) else None,
                "target_label": t.dedup_key if t else None,
            }
            for a in anchors
        ],
        "todos": [_row(t) for t in snapshot.todos],
        "tokens": {"prompt": prompt_tokens, "completion": completion_tokens},
    }


@app.get("/api/missions/{mission_id}/ledger")
async def mission_ledger(request: Request, mission_id: uuid.UUID) -> list[dict[str, Any]]:
    await _authorize(request)
    deps = _deps(request)
    await _mission(deps, mission_id)
    async with deps.sessions() as session:
        rows = (
            await session.execute(
                select(QueryLedgerRow)
                .where(QueryLedgerRow.mission_id == mission_id)
                .order_by(QueryLedgerRow.created_at)
            )
        ).scalars()
        return [_row(r) | {"ref": short(r.id)} for r in rows]


@app.get("/api/missions/{mission_id}/trace")
async def mission_trace(
    request: Request, mission_id: uuid.UUID, after: int = 0
) -> list[dict[str, Any]]:
    await _authorize(request)
    deps = _deps(request)
    await _mission(deps, mission_id)
    async with deps.sessions() as session:
        rows = (
            await session.execute(
                select(AgentStepRow)
                .where(AgentStepRow.mission_id == mission_id, AgentStepRow.id > after)
                .order_by(AgentStepRow.id)
                .limit(500)
            )
        ).scalars()
        return [_row(r) | {"text": r.text[:2000]} for r in rows]


@app.get("/api/missions/{mission_id}/report", response_class=PlainTextResponse)
async def mission_report(request: Request, mission_id: uuid.UUID, rebuild: bool = False) -> str:
    await _authorize(request)
    deps = _deps(request)
    mission = await _mission(deps, mission_id)
    if rebuild or not mission.report_md:
        op = await _operation(deps, mission.operation_id)
        return await build_report(deps, op, mission_id)
    return mission.report_md


async def event_stream(
    deps: Deps,
    mission_id: uuid.UUID,
    after: int,
    disconnected: Callable[[], Awaitable[bool]],
    poll_s: float = 1.0,
) -> AsyncIterator[str]:
    """SSE frames for a mission, read from ``mission_event`` by increasing id."""
    last = after
    idle = 0
    while not await disconnected():
        async with deps.sessions() as session:
            rows = (
                (
                    await session.execute(
                        select(MissionEventRow)
                        .where(MissionEventRow.mission_id == mission_id, MissionEventRow.id > last)
                        .order_by(MissionEventRow.id)
                        .limit(200)
                    )
                )
                .scalars()
                .all()
            )
        for row in rows:
            last = row.id
            data = json.dumps(
                {
                    "id": row.id,
                    "ts": row.ts.isoformat(),
                    "kind": row.kind,
                    "actor": row.actor,
                    "payload": row.payload,
                },
                ensure_ascii=False,
            )
            yield f"id: {row.id}\nevent: mission\ndata: {data}\n\n"
        idle = 0 if rows else idle + 1
        if idle % 15 == 14:
            yield ": keep-alive\n\n"
        await asyncio.sleep(poll_s)


@app.get("/api/missions/{mission_id}/events")
async def mission_events(
    request: Request, mission_id: uuid.UUID, after: int = 0
) -> StreamingResponse:
    """Server-sent events: the mission feed, resumable with ``?after=<last id>``."""
    await _authorize(request)
    deps = _deps(request)
    await _mission(deps, mission_id)
    return StreamingResponse(
        event_stream(deps, mission_id, after, request.is_disconnected),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


class NoteBody(BaseModel):
    text: str = Field(min_length=1, max_length=5000)
    hint: bool = False


@app.post("/api/missions/{mission_id}/notes", status_code=201)
async def add_note(request: Request, mission_id: uuid.UUID, body: NoteBody) -> dict[str, str]:
    actor = await _authorize(request, "analyst")
    deps = _deps(request)
    await _mission(deps, mission_id)
    node_id = await deps.hunt.add_note(mission_id, text=body.text, actor=actor, hint=body.hint)
    return {"id": str(node_id)}


class LeadBody(BaseModel):
    status: Literal["open", "accepted", "rejected"] | None = None
    assignee: str | None = Field(default=None, max_length=128)


@app.post("/api/missions/{mission_id}/leads/{lead_ref}")
async def update_lead(
    request: Request, mission_id: uuid.UUID, lead_ref: str, body: LeadBody
) -> dict[str, str]:
    actor = await _authorize(request, "analyst")
    deps = _deps(request)
    await _mission(deps, mission_id)
    try:
        await deps.hunt.update_lead(
            mission_id, lead_ref, status=body.status, assignee=body.assignee, actor=actor
        )
    except HuntError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"status": "ok"}


@app.get("/api/evidence/{sha256}")
async def evidence_preview(request: Request, sha256: str, rows: int = 50) -> dict[str, Any]:
    """Bounded preview of a stored query result (for humans in the UI, not for prompts)."""
    await _authorize(request)
    deps = _deps(request)
    try:
        columns, data = deps.query.load_rows(sha256)
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=404, detail="evidence not found") from exc
    return {
        "sha256": sha256,
        "columns": columns,
        "rows": data[: min(rows, 500)],
        "total": len(data),
    }


class ChatBody(BaseModel):
    message: str = Field(min_length=1, max_length=4000)


@app.post("/api/missions/{mission_id}/chat")
async def mission_chat(request: Request, mission_id: uuid.UUID, body: ChatBody) -> dict[str, Any]:
    actor = await _authorize(request, "analyst")
    deps = _deps(request)
    mission = await _mission(deps, mission_id)
    op = await _operation(deps, mission.operation_id)
    reply, actions = await mainagent.chat(deps, op, mission_id, body.message, analyst=actor)
    return {"reply": reply, "actions": actions}


@app.get("/api/operations/{operation_id}/actions")
async def list_actions(request: Request, operation_id: uuid.UUID) -> list[dict[str, Any]]:
    await _authorize(request)
    deps = _deps(request)
    await _operation(deps, operation_id)
    assert deps.actuator is not None
    return [_row(r) for r in await deps.actuator.list(operation_id)]


class DecisionBody(BaseModel):
    approve: bool


@app.post("/api/operations/{operation_id}/actions/{action_id}/decision")
async def decide_action(
    request: Request, operation_id: uuid.UUID, action_id: uuid.UUID, body: DecisionBody
) -> dict[str, Any]:
    """The approval gate: only a lead (or admin) can let a write action run."""
    actor = await _authorize(request, "lead")
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    assert deps.actuator is not None
    try:
        row = await deps.actuator.decide(op, action_id, approve=body.approve, actor=actor)
    except ActionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return _row(row)


@app.get("/api/operations/{operation_id}/status")
async def operation_status(request: Request, operation_id: uuid.UUID) -> dict[str, Any]:
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    async with deps.sessions() as session:
        items = await phases.checklist(session, op)
    return {
        "phase": op.phase.value,
        "phases": [{"key": p.value, "title": phases.TITLES[p]} for p in phases.ORDER],
        "checklist": [i.model_dump(mode="json") for i in items],
    }


@app.get("/api/operations/{operation_id}/coverage")
async def operation_coverage(
    request: Request, operation_id: uuid.UUID, all_techniques: bool = False
) -> list[dict[str, Any]]:
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    async with deps.sessions() as session:
        rows = await coverage_engine.compute(session, op, only_focus=not all_techniques)
    return [r.model_dump() for r in rows[:300]]


@app.get("/api/operations/{operation_id}/detections")
async def operation_detections(request: Request, operation_id: uuid.UUID) -> dict[str, Any]:
    """Detection Review dashboard data."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    return (await detection_review.review(deps, op)).model_dump()


@app.get("/api/missions/{mission_id}/report.docx")
async def mission_report_docx(request: Request, mission_id: uuid.UUID) -> Response:
    await _authorize(request)
    deps = _deps(request)
    mission = await _mission(deps, mission_id)
    if not mission.report_md:
        raise HTTPException(status_code=404, detail="report not generated yet")
    data = markdown_to_docx(mission.report_md, classification=mission.classification)
    return Response(
        content=data,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": f'attachment; filename="mission-{mission_id}.docx"'},
    )


# ------------------------------------------------------------------ environment knowledge

_ENV_NAME = r"^[A-Za-z0-9_.\-]{1,64}$"


class FactBody(BaseModel):
    subject: str = Field(min_length=1, max_length=255)
    role: str
    statement: str = Field(min_length=1, max_length=500)
    expected_behaviour: str | None = Field(default=None, max_length=300)
    kind: Literal["host", "ip", "cidr", "account"] | None = None
    valid_until: datetime | None = None


@app.get("/api/environments/{env}/assets")
async def list_assets(
    request: Request,
    env: str = ApiPath(pattern=_ENV_NAME),
    kind: AssetKind | None = None,
    contains: str | None = None,
    limit: int = Query(default=500, ge=1, le=5000),
) -> list[AssetView]:
    await _authorize(request)
    return await _deps(request).knowledge.list_assets(
        env, kind=kind.value if kind else None, contains=contains, limit=limit
    )


@app.get("/api/environments/{env}/facts")
async def list_facts(
    request: Request, env: str = ApiPath(pattern=_ENV_NAME), include_revoked: bool = False
) -> list[FactView]:
    await _authorize(request)
    return await _deps(request).knowledge.list_facts(env, include_revoked=include_revoked)


@app.post("/api/environments/{env}/facts", status_code=201)
async def add_fact(
    request: Request, body: FactBody, env: str = ApiPath(pattern=_ENV_NAME)
) -> FactView:
    actor = await _authorize(request, "analyst")
    try:
        return await _deps(request).knowledge.add_fact(
            env,
            subject=body.subject,
            role=body.role,
            statement=body.statement,
            actor=actor,
            kind=body.kind,
            expected=body.expected_behaviour,
            valid_until=body.valid_until,
        )
    except KnowledgeError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/environments/{env}/facts/{fact_id}/revoke")
async def revoke_fact(
    request: Request, fact_id: str, env: str = ApiPath(pattern=_ENV_NAME)
) -> FactView:
    actor = await _authorize(request, "analyst")
    try:
        return await _deps(request).knowledge.revoke_fact(env, fact_id, actor)
    except KnowledgeError as exc:
        text = str(exc)
        code = 409 if "already revoked" in text else 404 if "no fact" in text else 422
        raise HTTPException(status_code=code, detail=text) from exc


@app.middleware("http")
async def security_headers(request: Request, call_next: Any) -> Any:
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
    )
    return response


# ------------------------------------------------------------------ static UI

if WEB_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(WEB_DIR / "index.html")
