"""HTTP API + static UI. Binds to 127.0.0.1 by default; RBAC arrives in stage 7.

Reads are plain GETs over the mission state. The only writes are analyst inputs (new mission,
note, hint, lead triage) - all attributed and audited through the hunt service.
"""

from __future__ import annotations

import asyncio
import io
import json
import logging
import signal
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager, suppress
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from importlib import metadata
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi import Path as ApiPath
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    PlainTextResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from ogar.actuator import detections as actions_module
from ogar.actuator.preview import build_preview
from ogar.actuator.service import ActionError
from ogar.agents import mainagent, roles
from ogar.agents.deps import Deps
from ogar.agents.engine import run_mission
from ogar.agents.reporter import build_report, current_report, mission_usage
from ogar.api import jobs
from ogar.api import metrics as metrics_module
from ogar.attack import stix_loader
from ogar.audit import log as audit
from ogar.backends.base import BackendError, QueryLanguage, QueryRequest
from ogar.backends.directory import LdapDirectory
from ogar.backends.warnings import rows_may_be_missing
from ogar.config import get_settings
from ogar.coverage import engine as coverage_engine
from ogar.cti.hits import environment_props as ioc_environment_props
from ogar.cti.hits import legacy_attribution
from ogar.db.models import (
    ActionRequestRow,
    AgentStepRow,
    AuditLogRow,
    GraphNodeRow,
    HuntScheduleRow,
    MissionEventRow,
    MissionRow,
    QueryLedgerRow,
    SourceRow,
    as_utc,
)
from ogar.dco import incidents as dco_incidents
from ogar.dco import phases
from ogar.dco import reports as dco_reports
from ogar.dco.inventory import InventoryError, find_inventory, import_inventory_text
from ogar.dco.inventory import coverage as inventory_coverage
from ogar.detection import review as detection_review
from ogar.detection.publish import PublishError, request_publication
from ogar.detection.view import candidate_detail
from ogar.domain.models import Actor, Operation, OperationArchivedError, Scope, TimeRange
from ogar.emulation import atomics as emulation_atomics
from ogar.emulation.context import findings_emulation_context
from ogar.emulation.context import mission_window as emulation_window
from ogar.emulation.service import EmulationError, request_emulation
from ogar.emulation.service import verify as verify_emulation
from ogar.export.docx import markdown_to_docx
from ogar.graphs import store
from ogar.graphs.kinds import (
    DISPOSITIONS,
    GLOBAL_SCOPE,
    Graph,
    ThreatFocus,
    finding_match_key,
)
from ogar.hunt import alert_queue, recurring
from ogar.hunt.alert_incidents import order_incidents
from ogar.hunt.lease import MissionBusyError
from ogar.hunt.recovery import queued_to_restart, recover_interrupted
from ogar.hunt.service import HuntError, mission_window, short
from ogar.hunt.window import resolve_window
from ogar.knowledge.assessment import assess
from ogar.knowledge.models import MAX_EXPLAINS, AssetKind, AssetView, FactDraft, FactView
from ogar.knowledge.reviews import ReviewError, ReviewResult, ReviewView
from ogar.knowledge.service import KnowledgeError
from ogar.services import accounts, auth, operations, secretbox, sources
from ogar.services.query import SourceError
from ogar.services.runtime import reload_sources, runtime

log = logging.getLogger("ogar.api")
WEB_DIR = Path(__file__).resolve().parent.parent / "web"
#: where ``ogar eval`` writes its results and baseline (relative to the working directory)
EVALS_DIR = Path("var/evals")
EVALS_BASELINE = Path("evals/baseline.json")
ARTIFACT_MAX_BYTES = 512_000


def _dump_tasks() -> None:
    """Log where every asyncio task is waiting. Diagnosis of a mission that stopped moving:
    `kill -USR1 <pid of ogar serve>` and read the server log."""
    tasks = asyncio.all_tasks()
    log.warning("task dump: %d task(s)", len(tasks))
    for task in tasks:
        buffer = io.StringIO()
        task.print_stack(limit=12, file=buffer)
        log.warning("task %s\n%s", task.get_name(), buffer.getvalue())


def _install_task_dump() -> None:
    signum = getattr(signal, "SIGUSR1", None)
    if signum is None:  # not on Windows
        return
    with suppress(NotImplementedError, RuntimeError, ValueError):
        asyncio.get_running_loop().add_signal_handler(signum, _dump_tasks)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    async with runtime(get_settings()) as deps:
        app.state.deps = deps
        app.state.tasks = set()
        app.state.jobs = jobs.JobRegistry()
        _install_task_dump()
        # a mission the previous process was driving has nobody now: say so, not "running"
        try:
            await recover_interrupted(deps, include_queued=True)
        except Exception:
            log.exception("recovery of interrupted missions failed")
        try:
            await _restart_queued(app, deps)
        except Exception:
            log.exception("restarting queued missions failed")
        if deps.settings.api.auth == "none":
            log.warning(
                "api.auth is 'none': everybody is the administrator 'ui', the audit log names "
                "'ui' for every action and the four-eyes rule (api.require_second_approver) "
                "cannot be enforced. Do not use this mode for a shared instance."
            )
        yield
        for task in app.state.tasks:
            task.cancel()


app = FastAPI(title="OGAR", lifespan=lifespan, docs_url=None, redoc_url=None)


def _deps(request: Request) -> Deps:
    deps: Deps = request.app.state.deps
    return deps


class CodedHTTPException(HTTPException):
    """An error whose body carries a machine-readable ``code`` next to the text:
    ``{"detail": "...", "code": "action_not_allowed"}``."""

    def __init__(self, status_code: int, detail: str, code: str) -> None:
        super().__init__(status_code=status_code, detail=detail)
        self.code = code


@app.exception_handler(CodedHTTPException)
async def _coded_http_exception(request: Request, exc: CodedHTTPException) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code, content={"detail": exc.detail, "code": exc.code}
    )


@app.exception_handler(OperationArchivedError)
async def _operation_archived(request: Request, exc: OperationArchivedError) -> JSONResponse:
    """Every write path of an archived operation ends here: 409 ``operation_archived``."""
    return JSONResponse(status_code=409, content={"detail": str(exc), "code": exc.code})


@app.exception_handler(operations.OperationBusyError)
async def _operation_busy(request: Request, exc: operations.OperationBusyError) -> JSONResponse:
    return JSONResponse(
        status_code=409,
        content={"detail": str(exc), "code": exc.code, "blockers": exc.blockers},
    )


@app.exception_handler(operations.OperationNotEmptyError)
async def _operation_not_empty(
    request: Request, exc: operations.OperationNotEmptyError
) -> JSONResponse:
    return JSONResponse(
        status_code=409, content={"detail": str(exc), "code": exc.code, "counts": exc.counts}
    )


async def _identity(request: Request) -> tuple[Actor, str]:
    """Who is calling and with which role. With ``api.auth: none`` (trusted localhost) everyone
    is an admin named by the X-Ogar-User header; otherwise a bearer token decides."""
    deps = _deps(request)
    if deps.settings.api.auth == "none":
        actor = Actor(type="human", id=request.headers.get("x-ogar-user", "ui")[:64] or "ui")
        return actor, "admin"
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="bearer token required")
    async with deps.sessions() as session, session.begin():
        try:
            return await auth.authenticate(session, header[7:].strip())
        except auth.AuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc


async def _authorize(request: Request, needed: str = "viewer") -> Actor:
    """Who is calling, and may they? See :func:`_identity`."""
    actor, role = await _identity(request)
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


async def _attach_reviews(deps: Deps, op: Operation, nodes: list[dict[str, Any]]) -> None:
    """Give each finding node a ``review`` (the latest review of its identity in the operation's
    environment, or null). Added here, never stored in the node's props."""
    findings = [n for n in nodes if n["kind"] == "finding"]
    if not findings:
        return
    reviews = await deps.reviews.reviews_for(
        op.environment, [finding_match_key(n["props"]) for n in findings]
    )
    for node in findings:
        review = reviews.get(finding_match_key(node["props"]))
        node["review"] = review.model_dump(mode="json") if review else None


async def _operation_findings(deps: Deps, op: Operation) -> list[GraphNodeRow]:
    async with deps.sessions() as session:
        return list(
            (
                await session.execute(
                    select(GraphNodeRow).where(
                        GraphNodeRow.graph == Graph.HUNT.value,
                        GraphNodeRow.kind == "finding",
                        GraphNodeRow.mission_id.in_(
                            select(MissionRow.id).where(MissionRow.operation_id == op.id)
                        ),
                    )
                )
            ).scalars()
        )


async def _attach_assessments(
    deps: Deps,
    op: Operation,
    nodes: list[dict[str, Any]],
    findings: list[GraphNodeRow] | None = None,
) -> None:
    """ADR-023, computed now and never stored: each hypothesis node gets ``assessment``
    (``malicious`` | ``explained`` | ``unassessed``, null unless it is supported) and
    ``explained_by`` (refs of the active facts that explain its findings); each finding node
    gets ``explained_by`` (the active facts that explain it). ``findings`` are the rows to judge
    hypotheses by when ``nodes`` does not hold them (a list of hypotheses only)."""
    hypotheses = [n for n in nodes if n["kind"] == "hypothesis"]
    shown = [n for n in nodes if n["kind"] == "finding"]
    if not hypotheses and not shown:
        return
    pool = [(n["id"], n["props"]) for n in shown]
    if hypotheses and findings is not None:
        pool = [(str(r.id), r.props) for r in findings]
    result = await assess(
        deps.knowledge,
        deps.reviews,
        op.environment,
        hypotheses=[(n["id"], n["props"]) for n in hypotheses],
        findings=pool,
    )
    for node in hypotheses:
        node.update(result.hypotheses[node["id"]].model_dump(mode="json"))
    for node in shown:
        node["explained_by"] = result.findings.get(node["id"], [])


async def _attach_emulation_context(
    deps: Deps, op: Operation, nodes: list[dict[str, Any]], mission_id: uuid.UUID | None = None
) -> None:
    """Each finding node gets ``emulation_context``: OGAR's own executed emulation runs of the
    environment on the finding's hosts, inside the mission's window, for the finding's
    technique. Context, never a verdict; computed now, never stored."""
    findings = [n for n in nodes if n["kind"] == "finding"]
    if not findings:
        return

    def mission_of(node: dict[str, Any]) -> uuid.UUID | None:
        return uuid.UUID(node["mission_id"]) if node.get("mission_id") else mission_id

    wanted = {m for n in findings if (m := mission_of(n)) is not None}
    async with deps.sessions() as session:
        missions = {
            m.id: m
            for m in (
                await session.execute(select(MissionRow).where(MissionRow.id.in_(wanted)))
            ).scalars()
        }
    items = []
    for node in findings:
        mission = missions.get(mission_of(node) or uuid.UUID(int=0))
        if mission is not None:
            items.append((node["id"], node["props"], emulation_window(op, mission)))
    found = await findings_emulation_context(deps, op.environment, items)
    for node in findings:
        node["emulation_context"] = [c.model_dump() for c in found.get(node["id"], [])]


# ------------------------------------------------------------------ health / operations


@app.get("/healthz")
async def healthz(request: Request) -> dict[str, str]:
    async with _deps(request).sessions() as session:
        await session.execute(text("SELECT 1"))
    return {"status": "ok"}


@app.get("/metrics", response_class=PlainTextResponse)
async def metrics(request: Request) -> PlainTextResponse:
    """Prometheus exposition (pull only). Same access rule as reading the API: with token auth
    the scraper needs a viewer token."""
    await _authorize(request)
    by_status: dict[str, int] = {}
    for job in _registry(request).all():
        by_status[job.status] = by_status.get(job.status, 0) + 1
    async with _deps(request).sessions() as session:
        body = await metrics_module.render(session, by_status)
    return PlainTextResponse(body, media_type=metrics_module.CONTENT_TYPE)


@app.get("/api/operations")
async def list_operations(
    request: Request, archived: Literal["false", "true", "all"] = "false"
) -> list[Operation]:
    """Operations in creation order. ``?archived=false`` (default) = active ones only,
    ``true`` = archived only, ``all`` = both."""
    await _authorize(request)
    which: operations.ArchiveFilter = (
        "active" if archived == "false" else "archived" if archived == "true" else "all"
    )
    async with _deps(request).sessions() as session:
        return await operations.list_operations(session, which)


@app.get("/api/operations/overview")
async def operations_overview(request: Request) -> list[dict[str, Any]]:
    """One row per operation (active and archived) with what the operations list shows:
    ``{"id", "missions", "missions_running", "findings", "gaps", "pending_actions",
    "last_activity"}`` - computed in a few grouped queries instead of one summary per
    operation."""
    await _authorize(request)
    async with _deps(request).sessions() as session:
        return await operations.overview(session)


class ArchiveBody(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


@app.post("/api/operations/{operation_id}/archive")
async def archive_operation_api(
    request: Request, operation_id: uuid.UUID, body: ArchiveBody
) -> Operation:
    """Put an operation away (lead): read-only, reversible. 409 ``operation_busy`` (with
    ``blockers``: running missions, running jobs, undecided action requests) while work is
    going on, 409 ``already_archived``."""
    actor = await _authorize(request, "lead")
    deps = _deps(request)
    running = [
        {"id": str(j.id), "kind": j.kind}
        for j in _registry(request).for_operation(operation_id)
        if j.status == "running"
    ]
    try:
        async with deps.sessions() as session, session.begin():
            return await operations.archive_operation(
                session, operation_id, reason=body.reason, actor=actor, jobs=running
            )
    except operations.OperationNotFoundError as exc:
        raise HTTPException(status_code=404, detail="operation not found") from exc
    except operations.OperationStateError as exc:
        raise CodedHTTPException(409, str(exc), exc.code) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/operations/{operation_id}/unarchive")
async def unarchive_operation_api(request: Request, operation_id: uuid.UUID) -> Operation:
    actor = await _authorize(request, "lead")
    try:
        async with _deps(request).sessions() as session, session.begin():
            return await operations.unarchive_operation(session, operation_id, actor=actor)
    except operations.OperationNotFoundError as exc:
        raise HTTPException(status_code=404, detail="operation not found") from exc
    except operations.OperationStateError as exc:
        raise CodedHTTPException(409, str(exc), exc.code) from exc


class DeleteBody(BaseModel):
    confirm: str = ""


@app.delete("/api/operations/{operation_id}")
async def delete_operation_api(
    request: Request,
    operation_id: uuid.UUID,
    confirm: str = Query(default="", max_length=200),
    body: DeleteBody | None = None,
) -> dict[str, Any]:
    """Delete an EMPTY operation (admin). ``confirm`` (query or JSON body) must equal the
    operation's name (422 ``confirmation_mismatch``); a non-empty one is 409
    ``operation_not_empty`` with ``counts`` - archive it instead. Audit rows stay."""
    actor = await _authorize(request, "admin")
    try:
        async with _deps(request).sessions() as session, session.begin():
            return await operations.delete_operation(
                session,
                operation_id,
                confirm=confirm or (body.confirm if body else ""),
                actor=actor,
            )
    except operations.OperationNotFoundError as exc:
        raise HTTPException(status_code=404, detail="operation not found") from exc
    except operations.ConfirmationError as exc:
        raise CodedHTTPException(422, str(exc), "confirmation_mismatch") from exc


@app.get("/api/environments")
async def environments(request: Request) -> list[dict[str, Any]]:
    """Configured environments and their sources: names, backend kinds and the primary flag.
    Never URLs, keys or any other connection detail."""
    await _authorize(request)
    deps = _deps(request)
    with_network = set(deps.net.source_names()) if deps.net is not None else set()
    out: list[dict[str, Any]] = []
    for env in deps.query.environments.values():
        members = []
        for name in env.sources:
            kind = deps.query.backend_name(name)
            members.append(
                {
                    "name": name,
                    "kind": kind,
                    "primary": name == env.primary,
                    "network": name in with_network,
                    # remote clusters with an Arkime of their own (aliases only, ADR-015)
                    "network_clusters": (
                        deps.net.sensor_clusters(name) if deps.net is not None else []
                    ),
                }
            )
        out.append({"name": env.name, "primary": env.primary, "sources": members})
    return out


# ------------------------------------------------------------------ sources (ADR-020)


class SourceProbeBody(sources.SourceInput):
    #: an existing stored source whose secret is used when the form leaves the key empty
    name: str | None = Field(default=None, max_length=32)


async def _reload(request: Request) -> list[str]:
    deps = _deps(request)
    return await reload_sources(deps)


@app.get("/api/sources")
async def list_sources(request: Request) -> dict[str, Any]:
    """Every source: the ones from the configuration file (read-only) and the ones defined
    here. Never a key - only whether one is stored."""
    await _authorize(request)
    deps = _deps(request)
    async with deps.sessions() as session:
        views = await sources.list_views(session, deps.settings)
    return {"sources": views, "action_kinds": deps.actuator.kinds if deps.actuator else []}


@app.post("/api/sources/probe")
async def probe_source(request: Request, body: SourceProbeBody) -> sources.ProbeResult:
    """Check a connection BEFORE saving it: what the cluster is, which remote clusters it has
    and what the key can read. Read-only (same transport allowlist as every query)."""
    await _authorize(request, "admin")
    deps = _deps(request)
    row = SourceRow(
        name=body.name or "probe", environment=body.environment, kind=body.kind, url=body.url,
        verify_tls=body.verify_tls, ca_pem=body.ca_pem, kibana_url=body.kibana_url,
        kibana_space=body.kibana_space, remote_query=body.remote_query, arkime=None,
    )  # fmt: skip
    try:
        stored = None
        if body.name:
            async with deps.sessions() as session:
                saved = (
                    await session.execute(select(SourceRow).where(SourceRow.name == body.name))
                ).scalar_one_or_none()
                if saved is not None:
                    stored = saved.secret_enc
                    if row.ca_pem is None and body.verify_tls:
                        row.ca_pem = saved.ca_pem  # an edit that leaves the CA alone keeps it
        row.secret_enc = sources._secret(deps.settings, stored, body)
        row.name = f"{row.name}.probe"  # its CA file must not replace the saved source's
        cfg = sources.to_config(deps.settings, row)
    except (secretbox.SecretError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return await sources.probe(cfg)


@app.get("/api/sources/{name}/probe")
async def probe_existing_source(
    request: Request, name: str = ApiPath(pattern=r"^[a-z][a-z0-9_-]{0,31}$")
) -> sources.ProbeResult:
    """What an existing source offers right now - the list a new operation is chosen from."""
    await _authorize(request, "lead")
    deps = _deps(request)
    try:
        cfg = deps.settings.source(name)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="source not found") from exc
    return await sources.probe(cfg)


async def _save_source(request: Request, name: str, body: sources.SourceInput, new: bool) -> Any:
    actor = await _authorize(request, "admin")
    deps = _deps(request)
    try:
        async with deps.sessions() as session, session.begin():
            save = sources.create_source if new else sources.update_source
            view = await save(session, deps.settings, name=name, body=body, actor=actor)
    except sources.SourceInputError as exc:
        raise HTTPException(status_code=409 if new else 404, detail=str(exc)) from exc
    except secretbox.SecretError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    notes = await _reload(request)
    return {"source": view, "notes": notes}


@app.post("/api/sources/{name}", status_code=201)
async def create_source(
    request: Request,
    body: sources.SourceInput,
    name: str = ApiPath(pattern=r"^[a-z][a-z0-9_-]{0,31}$"),
) -> Any:
    return await _save_source(request, name, body, new=True)


@app.put("/api/sources/{name}")
async def update_source(
    request: Request,
    body: sources.SourceInput,
    name: str = ApiPath(pattern=r"^[a-z][a-z0-9_-]{0,31}$"),
) -> Any:
    """Change a stored source: address, key (rotation), CA, Kibana, Arkime, environment. An
    empty key keeps the stored one. Connections are rebuilt at once, without a restart."""
    return await _save_source(request, name, body, new=False)


# ------------------------------------------------------------------ operations from the UI


class WindowBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    #: rolling: always the last N days
    days: int | None = Field(default=None, ge=1, le=3650)
    time_from: datetime | None = None
    time_to: datetime | None = None

    @model_validator(mode="after")
    def _one(self) -> WindowBody:
        fixed = self.time_from is not None and self.time_to is not None
        if (self.days is not None) == fixed or (self.time_from is None) != (self.time_to is None):
            raise ValueError("give either days (rolling window) or both time_from and time_to")
        if fixed and self.time_to <= self.time_from:  # type: ignore[operator]
            raise ValueError("time_to must be after time_from")
        return self


class ScopeBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    #: source name -> index patterns; the environment's primary source must be among them
    sources: dict[str, list[str]] = Field(min_length=1)
    window: WindowBody
    allowed_actions: list[str] = Field(default_factory=list, max_length=20)


class NewOperation(ScopeBody):
    name: str = Field(min_length=1, max_length=200)
    environment: str | None = Field(default=None, max_length=64)
    team: str | None = Field(default=None, max_length=200)


class ScopeChange(ScopeBody):
    reason: str = Field(min_length=3, max_length=500)


def _build_scope(deps: Deps, environment: str, body: ScopeBody, limits: Any = None) -> Scope:
    try:
        env = deps.settings.environment_def(environment)
    except (KeyError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=f"unknown environment {environment!r}") from exc
    unknown = sorted(set(body.sources) - set(env.sources))
    if unknown:
        raise HTTPException(
            status_code=422,
            detail=f"source(s) {', '.join(unknown)} are not in environment {environment!r}",
        )
    if env.primary not in body.sources:
        raise HTTPException(
            status_code=422,
            detail=f"the scope must include the primary source {env.primary!r} of the environment",
        )
    known_kinds = set(deps.actuator.kinds) if deps.actuator else set()
    bad = sorted(set(body.allowed_actions) - known_kinds)
    if bad:
        raise HTTPException(status_code=422, detail=f"unknown action kind(s): {', '.join(bad)}")
    now = datetime.now(UTC)
    w = body.window
    fixed_from = as_utc(w.time_from) if w.time_from else now - timedelta(days=w.days or 1)
    fixed_to = as_utc(w.time_to) if w.time_to else now
    try:
        return Scope(
            index_patterns=body.sources[env.primary],
            sources={k: v for k, v in body.sources.items() if k != env.primary},
            time_from=fixed_from,
            time_to=fixed_to,
            window_days=w.days,
            allowed_actions=sorted(set(body.allowed_actions)),
            **({"limits": limits} if limits is not None else {}),
        )
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc.errors()[0]["msg"])) from exc


@app.post("/api/operations", status_code=201)
async def create_operation_api(request: Request, body: NewOperation) -> Operation:
    """Create an operation from the UI. The scope is the same object the guard enforces - built
    here from what was chosen, not typed as patterns in a file."""
    actor = await _authorize(request, "lead")
    deps = _deps(request)
    environment = body.environment or deps.settings.environment
    scope = _build_scope(deps, environment, body)
    try:
        async with deps.sessions() as session, session.begin():
            return await operations.create_operation(
                session,
                name=body.name.strip(),
                scope=scope,
                classification=deps.settings.classification.default,
                classifications=deps.settings.classification,
                actor=actor,
                team=body.team,
                environment=environment,
            )
    except IntegrityError as exc:
        raise HTTPException(status_code=409, detail="an operation with this name exists") from exc


@app.put("/api/operations/{operation_id}/scope")
async def change_scope(request: Request, operation_id: uuid.UUID, body: ScopeChange) -> Operation:
    """Change what an operation may touch. Lead only, with a reason; the audit row records
    what was added and removed. Limits set at creation are kept."""
    actor = await _authorize(request, "lead")
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    op.require_writable()  # before the body is looked at: the answer does not depend on it
    scope = _build_scope(deps, op.environment, body, limits=op.scope.limits)
    async with deps.sessions() as session, session.begin():
        return await operations.update_scope(
            session, operation_id, scope=scope, reason=body.reason, actor=actor
        )


@app.get("/api/operations/{operation_id}/scope-history")
async def scope_history(request: Request, operation_id: uuid.UUID) -> list[dict[str, Any]]:
    await _authorize(request)
    deps = _deps(request)
    async with deps.sessions() as session:
        rows = (
            await session.execute(
                select(AuditLogRow)
                .where(
                    AuditLogRow.operation_id == operation_id,
                    AuditLogRow.action.in_(("operation.create", "operation.scope_change")),
                )
                .order_by(AuditLogRow.id.desc())
                .limit(50)
            )
        ).scalars()
        return [
            {
                "ts": r.ts,
                "actor": f"{r.actor_type}:{r.actor_id}",
                "action": r.action,
                "detail": {k: v for k, v in (r.detail or {}).items() if k != "before"},
            }
            for r in rows
        ]


@app.get("/api/operations/{operation_id}/environment")
async def environment(request: Request, operation_id: uuid.UUID) -> dict[str, Any]:
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    async with deps.sessions() as session:
        nodes = await store.nodes(session, graph=Graph.ENV, scope=str(op.id))
        shown = [n for n in nodes if n.kind not in ("ecs_field", "alert_group")]
        edges = await store.edges_of(session, [n.id for n in shown])
        found = await find_inventory(session, str(op.id))
    views = [_node(n) for n in shown]
    if found is not None and found.source is not None:
        # no inventory of its own: the one of the environment, marked as inherited
        views.append(_node(found.node) | {"inventory_source": found.source})
    return {
        "inventory_source": None if found is None else found.source,
        "nodes": views,
        "edges": [{"src": str(s), "dst": str(d), "kind": k} for s, d, k in edges],
        "field_count": sum(1 for n in nodes if n.kind == "ecs_field"),
    }


def _safe_link(url: str | None) -> str | None:
    """A deep link is shown to humans: http(s) only and never with credentials in it."""
    if not url:
        return None
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or parts.username or parts.password:
        return None
    return url


def _ledger_row(deps: Deps, op: Operation, row: QueryLedgerRow) -> dict[str, Any]:
    """A ledger row for the UI: short ref, the source it really went to, Kibana deep link."""
    primary = deps.query.primary_of(op)
    link: str | None = None
    if row.status == "ok" and row.language == "esql" and row.time_from and row.time_to:
        with suppress(Exception):  # a source that is no longer configured has no link
            link = deps.query.deep_link_for(
                QueryRequest(
                    language=QueryLanguage.ESQL,
                    text=row.query_text,
                    time_range=TimeRange(start=as_utc(row.time_from), end=as_utc(row.time_to)),
                ),
                row.source or primary,
            )
    return _row(row) | {
        "ref": short(row.id),
        "source": row.source or primary,
        "deep_link": _safe_link(link),
        "rows_may_be_missing": rows_may_be_missing(row.warnings),
    }


LEDGER_REJECTED = (
    "rejected_denylist",
    "rejected_scope",
    "rejected_validation",
    "rejected_budget",
)


@app.get("/api/operations/{operation_id}/ledger")
async def operation_ledger(
    request: Request,
    operation_id: uuid.UUID,
    limit: int = Query(default=200, ge=1, le=1000),
    status: str | None = Query(default=None, max_length=32),
    source: str | None = Query(default=None, max_length=32),
    mission_id: uuid.UUID | None = None,
    incomplete: bool = False,
    q: str | None = Query(default=None, max_length=200),
    before: datetime | None = None,
) -> list[dict[str, Any]]:
    """Newest first. ``status`` is an exact status or the group ``rejected``; ``incomplete``
    keeps only queries some remote cluster did not fully answer; ``before`` pages back."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    stmt = select(QueryLedgerRow).where(QueryLedgerRow.operation_id == operation_id)
    if status == "rejected":
        stmt = stmt.where(QueryLedgerRow.status.in_(LEDGER_REJECTED))
    elif status:
        stmt = stmt.where(QueryLedgerRow.status == status)
    if source:
        match = QueryLedgerRow.source == source
        if source == deps.query.primary_of(op):  # rows from before sources existed
            match = match | QueryLedgerRow.source.is_(None)
        stmt = stmt.where(match)
    if mission_id is not None:
        stmt = stmt.where(QueryLedgerRow.mission_id == mission_id)
    if q:
        stmt = stmt.where(QueryLedgerRow.query_text.icontains(q, autoescape=True))
    if before is not None:
        stmt = stmt.where(QueryLedgerRow.created_at < before)
    stmt = stmt.order_by(QueryLedgerRow.created_at.desc())
    out: list[dict[str, Any]] = []
    async with deps.sessions() as session:
        # ``incomplete_clusters`` is JSON: filter in Python so every database dialect agrees
        for row in (await session.execute(stmt.limit(5000 if incomplete else limit))).scalars():
            if incomplete and not row.incomplete_clusters:
                continue
            out.append(_ledger_row(deps, op, row))
            if len(out) >= limit:
                break
    return out


@app.get("/api/ledger/{ledger_id}")
async def ledger_entry(request: Request, ledger_id: uuid.UUID) -> dict[str, Any]:
    """One ledger row by id: the target of every observation's link."""
    await _authorize(request)
    deps = _deps(request)
    async with deps.sessions() as session:
        row = await session.get(QueryLedgerRow, ledger_id)
    if row is None:
        raise HTTPException(status_code=404, detail="ledger row not found")
    return _ledger_row(deps, await _operation(deps, row.operation_id), row)


# ------------------------------------------------------------------ missions


class NewMission(BaseModel):
    input_text: str = Field(min_length=5, max_length=20_000)
    title: str | None = Field(default=None, max_length=300)
    input_kind: str = "text"
    start: bool = True
    #: optional narrower time window for this mission (inside the operation's window; a request
    #: outside it is refused with 422, never clamped). ``last_hours`` excludes the range.
    window_from: datetime | None = None
    window_to: datetime | None = None
    last_hours: int | None = Field(default=None, ge=1, le=24 * 365)
    #: the mission this one follows up (a closed mission's suggested follow-up)
    parent_mission_id: uuid.UUID | None = None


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
        return [
            _with_queue_position(deps, {k: v for k, v in _row(r).items() if k != "report_md"})
            for r in rows
        ]


async def _drive(deps: Deps, op: Operation, mission_id: uuid.UUID) -> None:
    try:
        # at most engine.max_concurrent_missions at once; the rest wait as ``queued``
        async with deps.mission_gate.slot(deps.hunt, mission_id):
            await roles.run_intake(deps, op, mission_id)
            await run_mission(deps, op, mission_id)
            await build_report(deps, op, mission_id)
    except MissionBusyError as exc:
        # someone else is driving it: not a failure of the mission, leave its status alone
        log.warning("%s", exc)
    except Exception:
        log.exception("mission %s failed", mission_id)
        with suppress(Exception):
            await deps.hunt.set_status(mission_id, "failed")


def _start_drive(app_: FastAPI, deps: Deps, op: Operation, mission_id: uuid.UUID) -> None:
    task = asyncio.create_task(_drive(deps, op, mission_id))
    app_.state.tasks.add(task)
    task.add_done_callback(app_.state.tasks.discard)


async def _restart_queued(app_: FastAPI, deps: Deps) -> None:
    """After a restart: missions that waited in the gate are started again, oldest first (the
    tasks are created in order and the gate is first-in-first-out)."""
    for operation_id, mission_id in await queued_to_restart(deps):
        try:
            async with deps.sessions() as session:
                op = await operations.get_operation(session, operation_id)
            if op.archived:
                await deps.hunt.set_status(mission_id, "open")  # nothing will drive it
                continue
        except Exception:
            log.exception("queued mission %s: its operation could not be loaded", mission_id)
            continue
        log.warning("mission %s was queued when the process ended: starting it again", mission_id)
        _start_drive(app_, deps, op, mission_id)


def _with_queue_position(deps: Deps, view: dict[str, Any]) -> dict[str, Any]:
    """A mission view plus ``queue_position`` (1 = next; null unless the mission is queued)."""
    position = None
    if view.get("status") == "queued":
        position = deps.mission_gate.queue_position(view["id"])
    return view | {"queue_position": position}


@app.post("/api/operations/{operation_id}/missions", status_code=201)
async def create_mission(
    request: Request, operation_id: uuid.UUID, body: NewMission
) -> dict[str, Any]:
    actor = await _authorize(request, "analyst")
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    try:
        window = resolve_window(
            op.scope,
            last_hours=body.last_hours,
            window_from=body.window_from,
            window_to=body.window_to,
        )
    except HuntError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if body.parent_mission_id is not None:
        parent = await _mission(deps, body.parent_mission_id)
        if parent.operation_id != op.id:
            raise HTTPException(
                status_code=422, detail="parent_mission_id belongs to another operation"
            )
    try:
        mission = await deps.hunt.create_mission(
            op,
            title=body.title or body.input_text[:80],
            input_text=body.input_text,
            input_kind=body.input_kind,
            actor=actor,
            window=window,
            parent_mission_id=body.parent_mission_id,
        )
    except HuntError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if body.start:
        _start_drive(request.app, deps, op, mission.id)
    return {
        "id": str(mission.id),
        "status": mission.status,
        "window_from": mission.window_from,
        "window_to": mission.window_to,
        "parent_mission_id": mission.parent_mission_id,
    }


def _effective_window(op: Operation, mission: MissionRow) -> dict[str, Any]:
    """The window every query of the mission is cut to: its own, else the operation's."""
    own = mission_window(mission)
    window = own or TimeRange(start=op.scope.time_from, end=op.scope.time_to)
    return {"from": window.start, "to": window.end, "narrowed": own is not None}


@app.get("/api/missions/{mission_id}")
async def mission_state(request: Request, mission_id: uuid.UUID) -> dict[str, Any]:
    await _authorize(request)
    deps = _deps(request)
    await _mission(deps, mission_id)
    snapshot = await deps.hunt.snapshot(mission_id)
    prompt_tokens, completion_tokens, cached_tokens = await mission_usage(deps, mission_id)
    async with deps.sessions() as session:
        node_ids = [n.id for nodes in snapshot.nodes.values() for n in nodes]
        anchors = await store.anchors_of(session, node_ids)
        targets = {
            a.target_node_id: await store.get_node(session, a.target_node_id) for a in anchors
        }
    nodes = [_node(n) for ns in snapshot.nodes.values() for n in ns]
    mission_op = await _operation(deps, snapshot.mission.operation_id)
    await _attach_reviews(deps, mission_op, nodes)
    await _attach_assessments(deps, mission_op, nodes)
    await _attach_emulation_context(deps, mission_op, nodes, mission_id)
    await dco_incidents.attach_incidents(deps, mission_op, nodes)
    return {
        "mission": _with_queue_position(
            deps, {k: v for k, v in _row(snapshot.mission).items() if k != "report_md"}
        )
        | {
            "effective_window": _effective_window(mission_op, snapshot.mission),
            # what the evidence check found in the closing summary (numbers, causal claims)
            "summary_claims": await deps.hunt.mission_claims(mission_id),
        },
        "nodes": nodes,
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
        "tokens": {
            "prompt": prompt_tokens,
            "completion": completion_tokens,
            "cached": cached_tokens,
        },
    }


@app.get("/api/missions/{mission_id}/ledger")
async def mission_ledger(request: Request, mission_id: uuid.UUID) -> list[dict[str, Any]]:
    await _authorize(request)
    deps = _deps(request)
    mission = await _mission(deps, mission_id)
    op = await _operation(deps, mission.operation_id)
    async with deps.sessions() as session:
        rows = (
            await session.execute(
                select(QueryLedgerRow)
                .where(QueryLedgerRow.mission_id == mission_id)
                .order_by(QueryLedgerRow.created_at)
            )
        ).scalars()
        return [_ledger_row(deps, op, r) for r in rows]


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
    op = await _operation(deps, mission.operation_id)
    if rebuild or not mission.report_md:
        return await build_report(deps, op, mission_id)
    # ADR-023: assessment, reviews and known context are read-time values; only the
    # executive summary (LLM text) comes from the stored report
    return await current_report(deps, op, mission_id) or mission.report_md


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
    op.require_writable()
    reply, actions = await mainagent.chat(deps, op, mission_id, body.message, analyst=actor)
    # actions: strings, plus {"kind": "follow_up", "title", "input_text"} on a finished mission
    return {"reply": reply, "actions": actions, "mission_status": mission.status}


@app.get("/api/operations/{operation_id}/actions")
async def list_actions(request: Request, operation_id: uuid.UUID) -> list[dict[str, Any]]:
    await _authorize(request)
    deps = _deps(request)
    await _operation(deps, operation_id)
    assert deps.actuator is not None
    return [_action_view(deps, r) for r in await deps.actuator.list(operation_id)]


def _action_view(deps: Deps, row: ActionRequestRow) -> dict[str, Any]:
    """The action row plus ``preview``: what the approver is approving, computed now from the
    stored artefacts and params (never taken from the requester's summary). ``preview`` is
    null for kinds without one."""
    return _row(row) | {"preview": build_preview(row, deps.query.load_blob)}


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
        raise CodedHTTPException(409, str(exc), exc.code) from exc
    return _action_view(deps, row)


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
    request: Request,
    operation_id: uuid.UUID,
    all_techniques: bool = False,
    limit: int = Query(default=300, ge=1, le=2000),
) -> list[dict[str, Any]]:
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    async with deps.sessions() as session:
        rows = await coverage_engine.compute(
            session, op, only_focus=not all_techniques, reviews=deps.reviews
        )
    return [r.model_dump() for r in rows[:limit]]


@app.get("/api/operations/{operation_id}/detections")
async def operation_detections(request: Request, operation_id: uuid.UUID) -> dict[str, Any]:
    """Detection Review dashboard data."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    try:
        return (await detection_review.review(deps, op)).model_dump()
    except (BackendError, SourceError) as exc:
        # the SIEM cannot be asked (no credentials, unreachable): say so instead of a bare 500
        raise HTTPException(status_code=502, detail=f"SIEM unavailable: {exc}") from exc


@app.get("/api/missions/{mission_id}/report.docx")
async def mission_report_docx(request: Request, mission_id: uuid.UUID) -> Response:
    await _authorize(request)
    deps = _deps(request)
    mission = await _mission(deps, mission_id)
    op = await _operation(deps, mission.operation_id)
    report = await current_report(deps, op, mission_id)
    if not report:
        raise HTTPException(status_code=404, detail="report not generated yet")
    data = markdown_to_docx(report, classification=mission.classification)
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
    kind: Literal["host", "ip", "cidr", "account", "process", "domain"] | None = None
    valid_until: datetime | None = None
    #: ATT&CK ids the fact explains (ADR-023); checked against the local bundle
    explains_techniques: list[str] = Field(default_factory=list, max_length=MAX_EXPLAINS)


class RejectBody(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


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
    request: Request,
    env: str = ApiPath(pattern=_ENV_NAME),
    include_revoked: bool = False,
    status: Literal["active", "proposed", "rejected", "all"] = "active",
) -> list[FactView]:
    """Facts of an environment; ``status`` defaults to active (the ones agents see)."""
    await _authorize(request)
    return await _deps(request).knowledge.list_facts(
        env, include_revoked=include_revoked, status=status
    )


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
            explains_techniques=body.explains_techniques,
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
        raise _fact_error(exc) from exc


def _fact_error(exc: KnowledgeError) -> HTTPException:
    text = str(exc)
    code = (
        409
        if "already revoked" in text or "not proposed" in text or "not active" in text
        else 403
        if "only a human" in text
        else 404
        if "no fact" in text
        else 422
    )
    return HTTPException(status_code=code, detail=text)


@app.post("/api/environments/{env}/facts/{fact_id}/accept")
async def accept_fact(
    request: Request, fact_id: str, env: str = ApiPath(pattern=_ENV_NAME)
) -> FactView:
    """A human turns a proposed fact into an active one (author = the caller)."""
    actor = await _authorize(request, "analyst")
    try:
        return await _deps(request).knowledge.accept_fact(env, fact_id, actor)
    except KnowledgeError as exc:
        raise _fact_error(exc) from exc


@app.post("/api/environments/{env}/facts/{fact_id}/reject")
async def reject_fact(
    request: Request, fact_id: str, body: RejectBody, env: str = ApiPath(pattern=_ENV_NAME)
) -> FactView:
    actor = await _authorize(request, "analyst")
    try:
        return await _deps(request).knowledge.reject_fact(env, fact_id, actor, body.reason)
    except KnowledgeError as exc:
        raise _fact_error(exc) from exc


# ------------------------------------------------------------------ finding reviews (ADR-016)


class ReviewBody(BaseModel):
    verdict: Literal["confirmed", "false_positive", "benign"]
    reason: str = Field(min_length=1, max_length=500)
    #: facts to propose with the review: indexes into the drafts offered for this finding and
    #: reason (``GET .../fact-drafts``), or explicit drafts. Nothing is proposed by default.
    facts: list[int | FactDraft] = Field(default_factory=list, max_length=20)


def _review_error(exc: ReviewError) -> HTTPException:
    text = str(exc)
    code = 404 if text.startswith("no finding") else 409 if "ambiguous" in text else 422
    return HTTPException(status_code=403 if "only a human" in text else code, detail=text)


@app.post("/api/operations/{operation_id}/findings/{finding}/review", status_code=201)
async def review_finding(
    request: Request, operation_id: uuid.UUID, finding: str, body: ReviewBody
) -> ReviewResult:
    """Record the analyst's verdict on a finding (and the fact proposals they chose). The
    review annotates the finding's identity in this environment; it hides nothing."""
    actor = await _authorize(request, "analyst")
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    try:
        drafts: list[FactDraft] = []
        if body.facts:
            offered = await deps.reviews.drafts_for(op, finding, body.reason)
            for item in body.facts:
                if isinstance(item, int):
                    if not 0 <= item < len(offered):
                        raise ReviewError(f"no fact draft {item}; {len(offered)} offered")
                    drafts.append(offered[item])
                else:
                    drafts.append(item)
        return await deps.reviews.review_finding(
            op,
            finding,
            verdict=body.verdict,
            reason=body.reason,
            actor=actor,
            propose_facts=drafts,
        )
    except ReviewError as exc:
        raise _review_error(exc) from exc


@app.get("/api/operations/{operation_id}/findings/{finding}/fact-drafts")
async def finding_fact_drafts(
    request: Request, operation_id: uuid.UUID, finding: str, reason: str = Query(max_length=500)
) -> list[FactDraft]:
    """Fact drafts offered for a finding: one per entity that parses as a subject, with the
    reason as the statement. Read-only; the caller picks which to propose."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    try:
        return await deps.reviews.drafts_for(op, finding, reason)
    except ReviewError as exc:
        raise _review_error(exc) from exc


@app.get("/api/environments/{env}/reviews")
async def list_reviews(
    request: Request,
    env: str = ApiPath(pattern=_ENV_NAME),
    limit: int = Query(default=500, ge=1, le=5000),
) -> list[ReviewView]:
    await _authorize(request)
    return await _deps(request).reviews.list_reviews(env, limit=limit)


# ------------------------------------------------------------------ read models for the UI
# Everything below is a GET over state that already exists; nothing here reaches a backend
# except through the services the CLI uses for the same views.


class LoginBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


def _login_state(
    request: Request,
) -> tuple[accounts.Throttle, LdapDirectory | None, dict[str, LdapDirectory]]:
    state = request.app.state
    if getattr(state, "login_throttle", None) is None:
        api = _deps(request).settings.api
        state.login_throttle = accounts.Throttle()
        state.directory = LdapDirectory(api.ldap) if api.ldap is not None else None
        state.realms = {realm: LdapDirectory(cfg) for realm, cfg in api.ldap_realms.items()}
    return state.login_throttle, state.directory, state.realms


@app.post("/api/login")
async def login(request: Request, body: LoginBody) -> dict[str, Any]:
    """Sign in with a local account or, when configured, the directory. Returns a session token
    to send as a bearer token. The reply never says which of name and password was wrong."""
    deps = _deps(request)
    throttle, directory, realms = _login_state(request)
    refused: auth.AuthError | None = None
    async with deps.sessions() as session:
        try:
            result = await accounts.login(
                session,
                username=body.username,
                password=body.password,
                api=deps.settings.api,
                throttle=throttle,
                directory=directory,
                realms=realms,
            )
        except auth.AuthError as exc:
            refused = exc
        await session.commit()  # the audit row of a refused sign-in is kept as well
    if isinstance(refused, accounts.LoginThrottledError):
        raise HTTPException(status_code=429, detail=str(refused))
    if isinstance(refused, accounts.DirectoryUnavailableError):
        raise HTTPException(status_code=503, detail=str(refused))
    if refused is not None:
        raise HTTPException(status_code=401, detail=str(refused))
    return {
        "token": result.token,
        "user": result.user,
        "role": result.role,
        "origin": result.origin,
        "expires_at": result.expires_at,
    }


@app.post("/api/logout", status_code=204)
async def logout(request: Request) -> Response:
    """End the session whose token is presented (API tokens are not affected)."""
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        async with _deps(request).sessions() as session, session.begin():
            await accounts.logout(session, header[7:].strip())
    return Response(status_code=204)


@app.get("/api/session")
async def session_info(request: Request) -> dict[str, Any]:
    """Who the UI is talking as, and the instance settings it needs to render correctly."""
    actor, role = await _identity(request)
    settings = _deps(request).settings
    return {
        "actor": f"{actor.type}:{actor.id}",
        "role": role,
        "auth": settings.api.auth,
        # what kind of instance this is: "none" = no sign-in, everyone is the administrator
        # "ui" (the audit log cannot tell people apart); the UI says so on every screen
        "auth_mode": settings.api.auth,
        "user": actor.id,
        "four_eyes": settings.api.four_eyes,
        "max_concurrent_missions": settings.engine.max_concurrent_missions,
        "directory": settings.api.ldap is not None or bool(settings.api.ldap_realms),
        "classification_marks": settings.ui.classification_marks,
        "language": settings.language,
        "classification": {
            "levels": list(settings.classification.levels),
            "default": settings.classification.default,
        },
        "version": metadata.version("ogar"),
    }


HUNT_KINDS = (
    "hypothesis",
    "intent",
    "observation",
    "finding",
    "lead",
    "gap",
    "note",
    "detection_candidate",
    "emulation_result",
    "detection_feedback",
)


@app.get("/api/operations/{operation_id}/summary")
async def operation_summary(request: Request, operation_id: uuid.UUID) -> dict[str, Any]:
    """Counts for the dashboard and the mission list, computed from the hunt graph, the ledger
    and the approval queue. Gaps are counted by what is missing; they are a result."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    per_mission: dict[str, dict[str, Any]] = {}
    totals: dict[str, dict[str, int]] = {
        "hypotheses": {},
        "findings": {},
        "gaps": {},
        "leads": {},
        "detections": {},
        "assessments": {},
    }

    def bump(bucket: dict[str, int], key: str) -> None:
        bucket[key] = bucket.get(key, 0) + 1

    async with deps.sessions() as session:
        nodes = (
            await session.execute(
                select(
                    GraphNodeRow.mission_id,
                    GraphNodeRow.kind,
                    GraphNodeRow.props,
                    GraphNodeRow.id,
                ).where(
                    GraphNodeRow.graph == Graph.HUNT.value,
                    GraphNodeRow.mission_id.in_(
                        select(MissionRow.id).where(MissionRow.operation_id == op.id)
                    ),
                    GraphNodeRow.kind.in_(
                        ("hypothesis", "finding", "gap", "lead", "detection_candidate")
                    ),
                )
            )
        ).all()
        ledger = (
            await session.execute(
                select(QueryLedgerRow.status, func.count())
                .where(QueryLedgerRow.operation_id == operation_id)
                .group_by(QueryLedgerRow.status)
            )
        ).all()
        incomplete = 0
        for (clusters,) in await session.execute(
            select(QueryLedgerRow.incomplete_clusters).where(
                QueryLedgerRow.operation_id == operation_id,
                QueryLedgerRow.incomplete_clusters.is_not(None),
            )
        ):
            incomplete += 1 if clusters else 0
        actions = (
            await session.execute(
                select(ActionRequestRow.status, func.count())
                .where(ActionRequestRow.operation_id == operation_id)
                .group_by(ActionRequestRow.status)
            )
        ).all()
        missions = (
            await session.execute(
                select(MissionRow.status, func.count())
                .where(MissionRow.operation_id == operation_id)
                .group_by(MissionRow.status)
            )
        ).all()
        tokens = (
            await session.execute(
                select(
                    func.coalesce(func.sum(AgentStepRow.prompt_tokens), 0),
                    func.coalesce(func.sum(AgentStepRow.completion_tokens), 0),
                    func.coalesce(func.sum(AgentStepRow.cached_tokens), 0),
                ).where(AgentStepRow.operation_id == operation_id)
            )
        ).one()
    for mission_id, kind, props, _ in nodes:
        key = {
            "hypothesis": ("hypotheses", props.get("status", "open")),
            "finding": ("findings", props.get("severity", "info")),
            "gap": ("gaps", props.get("missing", "data_source")),
            "lead": ("leads", props.get("status", "open")),
            "detection_candidate": ("detections", props.get("stage", "build")),
        }[kind]
        bump(totals[key[0]], key[1])
        if mission_id is not None:
            mine = per_mission.setdefault(
                str(mission_id),
                {
                    "hypotheses": {},
                    "findings": {},
                    "gaps": {},
                    "leads": {},
                    "detections": {},
                    "assessments": {},
                },
            )
            bump(mine[key[0]], key[1])
    # ADR-023: supported hypotheses by assessment, computed now from facts and reviews
    judged = await assess(
        deps.knowledge,
        deps.reviews,
        op.environment,
        hypotheses=[(str(i), p) for _, k, p, i in nodes if k == "hypothesis"],
        findings=[(str(i), p) for _, k, p, i in nodes if k == "finding"],
    )
    for mission_id, kind, _, node_id in nodes:
        verdict = judged.hypotheses[str(node_id)].assessment if kind == "hypothesis" else None
        if verdict is not None:
            bump(totals["assessments"], verdict)
            if mission_id is not None:
                bump(per_mission[str(mission_id)]["assessments"], verdict)
    # one incident identity across missions; next to (never instead of) the finding counts
    incident_groups = await dco_incidents.load_environment_incidents(deps, op, context=False)
    return {
        "classification": op.classification,
        "missions": {status: count for status, count in missions},
        **totals,
        "incidents": dco_incidents.summary_counts(incident_groups.for_operation(op.id)),
        "ledger": {status: count for status, count in ledger},
        "ledger_incomplete": incomplete,
        "actions": {status: count for status, count in actions},
        "tokens": {
            "prompt": int(tokens[0]),
            "completion": int(tokens[1]),
            "cached": int(tokens[2]),
        },
        "per_mission": per_mission,
    }


@app.get("/api/operations/{operation_id}/hunt-nodes")
async def operation_hunt_nodes(
    request: Request,
    operation_id: uuid.UUID,
    kind: str = Query(max_length=48),
    limit: int = Query(default=500, ge=1, le=2000),
) -> list[dict[str, Any]]:
    """Hunt-graph nodes of one kind across every mission of the operation (findings, gaps,
    leads, detection candidates...), newest first, each with its mission."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    if kind not in HUNT_KINDS:
        raise HTTPException(status_code=422, detail=f"kind must be one of {', '.join(HUNT_KINDS)}")
    async with deps.sessions() as session:
        rows = (
            await session.execute(
                select(GraphNodeRow)
                .where(
                    GraphNodeRow.graph == Graph.HUNT.value,
                    GraphNodeRow.mission_id.in_(
                        select(MissionRow.id).where(MissionRow.operation_id == op.id)
                    ),
                    GraphNodeRow.kind == kind,
                )
                .order_by(GraphNodeRow.created_at.desc())
                .limit(limit)
            )
        ).scalars()
        found = [
            _node(r) | {"mission_id": str(r.mission_id) if r.mission_id else None} for r in rows
        ]
    await _attach_reviews(deps, op, found)
    await _attach_assessments(
        deps, op, found, await _operation_findings(deps, op) if kind == "hypothesis" else None
    )
    return found


# ------------------------------------------------------------------ jobs (sweep, baseline, rules)


def _registry(request: Request) -> jobs.JobRegistry:
    state = request.app.state
    if not hasattr(state, "jobs"):
        state.jobs = jobs.JobRegistry()
    registry: jobs.JobRegistry = state.jobs
    return registry


@app.post("/api/operations/{operation_id}/jobs", status_code=201)
async def start_job(
    request: Request, operation_id: uuid.UUID, body: jobs.JobRequest
) -> dict[str, Any]:
    """Start an IOC sweep, a baseline computation or detection engineering as a background
    job (the work the CLI does). Poll ``GET /api/jobs/{id}`` or the operation's job list."""
    actor = await _authorize(
        request, "lead" if isinstance(body, jobs.InventorySyncJob) else "analyst"
    )
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    if isinstance(body, jobs.DetectionJob):
        mission = await _mission(deps, body.mission_id)
        if mission.operation_id != op.id:
            raise HTTPException(status_code=404, detail="mission not found")
    try:
        job = await jobs.start_job(
            deps,
            op,
            actor,
            body,
            registry=_registry(request),
            tasks=request.app.state.tasks,
        )
    except jobs.JobLimitError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return job.public()


ALERT_VERDICTS = ("true_positive", "explained", "false_positive", "needs_review")


def _incident_bucket(incident: Any, records: list[Any], auto_kinds: Sequence[str]) -> str:
    """Where an alert incident sits in the UI's segments: ``to_triage`` (a ``new`` group of a
    kind the queue triages waits for the model), ``sieved`` (``new`` groups wait, but the first
    sieve left them alone, or they are of a kind left to a human) or ``triaged`` (nothing
    waits)."""
    waiting = [r for r in records if r.props.state == "new"]
    if not waiting:
        return "triaged"
    if incident.disposition == "to_triage" and any(r.props.kind in auto_kinds for r in waiting):
        return "to_triage"
    return "sieved"


@app.get("/api/operations/{operation_id}/alerts/counts")
async def alert_group_counts(request: Request, operation_id: uuid.UUID) -> dict[str, Any]:
    """How many alert groups there are in each state, with each verdict and in each first-sieve
    disposition (all four verdicts and all five dispositions are always present, zero included;
    ``none`` = no verdict yet), and the alert INCIDENTS (ADR-026): how many there are and how many
    wait for the model (``to_triage``), were left alone by the sieve (``sieved``) or are done
    (``triaged``). ``waiting`` counts groups in state ``new`` by what the sieve decided."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    groups = await alert_queue.list_groups(deps.sessions, op)
    by_state = {s: 0 for s in ("new", "triaging", "triaged", "failed")}
    by_verdict = {v: 0 for v in (*ALERT_VERDICTS, "none")}
    by_disposition: dict[str, int] = {d: 0 for d in DISPOSITIONS}
    waiting = {"to_triage": 0, "sieved": 0}
    for g in groups:
        by_state[g.props.state] += 1
        by_verdict[g.props.verdict or "none"] += 1
        disposition = alert_queue.group_disposition(g)
        by_disposition[disposition] += 1
        if g.props.state == "new":
            waiting["to_triage" if disposition == "to_triage" else "sieved"] += 1
    incidents = {"total": 0, "to_triage": 0, "sieved": 0, "triaged": 0}
    for incident, records in alert_queue.alert_incidents(groups, deps.settings.alerts):
        incidents["total"] += 1
        incidents[_incident_bucket(incident, records, deps.settings.alerts.auto_kinds)] += 1
    return {
        "total": len(groups),
        "by_state": by_state,
        "by_verdict": by_verdict,
        "by_disposition": by_disposition,
        "waiting": waiting,
        "incidents": incidents,
        "budget": {
            "max_per_run": deps.settings.alerts.max_per_run,
            "max_per_day": deps.settings.alerts.max_per_day,
            "day_used": await alert_queue._day_used(deps, op, datetime.now(UTC)),
        },
    }


@app.get("/api/operations/{operation_id}/alerts")
async def list_alert_groups(
    request: Request,
    operation_id: uuid.UUID,
    state: str | None = Query(default=None, max_length=16),
    verdict: str | None = Query(default=None, max_length=16),
    disposition: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=200, ge=1, le=1000),
) -> list[dict[str, Any]]:
    """Alert groups (one signature on one host) of the standing triage queue.

    Order (ADR-026): groups still waiting whose first-sieve disposition is ``to_triage`` first,
    by score; then the waiting groups the sieve left alone (``emulation``, ``known_incident``,
    ``expected``, ``recurring``); then the rest (in progress, triaged). ``limit`` applies after
    ordering. Each group carries its first sieve (``pretriage``: ``disposition``, ``score``,
    ``reasons``, ``computed_at``), ``hours_active``, its mission's id and status when it has one,
    ``inherited_from`` (verdict copied from another operation of the environment, else null),
    ``incident`` (``id``, ``size``, ``signatures``, ``first_seen``, ``last_seen``,
    ``disposition``, ``score`` of its alert incident), ``assessment`` (``malicious`` |
    ``explained`` | ``unassessed``: the second axis of the verdict, null when not applicable),
    ``review`` (the analyst's review of the mission's incident, or null) and ``related``
    (kept for compatibility: groups on the same host within 5 minutes)."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    state, verdict, disposition = state or None, verdict or None, disposition or None  # blank = any
    if state not in (None, "new", "triaging", "triaged", "failed"):
        raise HTTPException(status_code=422, detail="state: new, triaging, triaged or failed")
    if verdict not in (None, *ALERT_VERDICTS):
        raise HTTPException(status_code=422, detail=f"verdict: {', '.join(ALERT_VERDICTS)}")
    if disposition not in (None, *DISPOSITIONS):
        raise HTTPException(status_code=422, detail=f"disposition: {', '.join(DISPOSITIONS)}")
    everything = await alert_queue.list_groups(deps.sessions, op)
    found = alert_queue.filter_groups(
        everything, state=state, verdict=verdict, disposition=disposition, limit=limit
    )
    views = await alert_queue.group_views(
        deps.sessions, found, universe=everything, cfg=deps.settings.alerts
    )
    await alert_queue.attach_outcomes(deps, op, views)
    return views


@app.get("/api/operations/{operation_id}/alerts/incidents")
async def list_alert_incidents(
    request: Request,
    operation_id: uuid.UUID,
    limit: int = Query(default=200, ge=1, le=1000),
) -> list[dict[str, Any]]:
    """Alert incidents (ADR-026): groups of one host whose first alerts come close together,
    the unit the queue triages with one mission. Each has ``id``, ``entity``, ``size``,
    ``signatures`` (at most 8, best first), ``first_seen``, ``last_seen``, ``disposition``,
    ``score``, ``bucket`` (``to_triage`` | ``sieved`` | ``triaged``) and ``members`` (the group
    rows of ``GET .../alerts``). Order: incidents to triage by score, then sieved ones, then
    triaged ones (each by score, newest last alert first on a tie)."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    everything = await alert_queue.list_groups(deps.sessions, op)
    pairs = alert_queue.alert_incidents(everything, deps.settings.alerts)
    records_of = {inc.id: recs for inc, recs in pairs}
    ordered = order_incidents([inc for inc, _ in pairs])
    buckets = {
        inc.id: _incident_bucket(inc, records_of[inc.id], deps.settings.alerts.auto_kinds)
        for inc in ordered
    }
    ordered.sort(key=lambda inc: ("to_triage", "sieved", "triaged").index(buckets[inc.id]))
    ordered = ordered[:limit]
    wanted = {r.id for inc in ordered for r in records_of[inc.id]}
    views = await alert_queue.group_views(
        deps.sessions,
        [g for g in everything if g.id in wanted],
        universe=everything,
        cfg=deps.settings.alerts,
    )
    await alert_queue.attach_outcomes(deps, op, views)
    by_id = {v["id"]: v for v in views}
    return [
        {
            **alert_queue.incident_summary(inc),
            "bucket": buckets[inc.id],
            "members": [by_id[str(r.id)] for r in alert_queue.members_in_order(records_of[inc.id])],
        }
        for inc in ordered
    ]


@app.get("/api/operations/{operation_id}/jobs")
async def list_jobs(request: Request, operation_id: uuid.UUID) -> list[dict[str, Any]]:
    await _authorize(request)
    await _operation(_deps(request), operation_id)
    return [j.public() for j in _registry(request).for_operation(operation_id)]


@app.get("/api/jobs/{job_id}")
async def get_job(request: Request, job_id: uuid.UUID) -> dict[str, Any]:
    await _authorize(request)
    job = _registry(request).get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="job not found")
    return job.public()


class PublishBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mission_id: uuid.UUID
    kibana_space: str | None = Field(default=None, max_length=128)


@app.post("/api/operations/{operation_id}/detections/{candidate}/publish", status_code=201)
async def publish_detection(
    request: Request, operation_id: uuid.UUID, candidate: str, body: PublishBody
) -> list[dict[str, Any]]:
    """Queue the repository change (and optionally a disabled Kibana rule) of a detection
    candidate. Only creates pending action requests; a lead approves them separately."""
    actor = await _authorize(request, "analyst")
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    mission = await _mission(deps, body.mission_id)
    if mission.operation_id != op.id:
        raise HTTPException(status_code=404, detail="mission not found")
    try:
        rows = await request_publication(
            deps, op, body.mission_id, candidate, actor=actor, kibana_space=body.kibana_space
        )
    except PublishError as exc:
        text = str(exc)
        raise CodedHTTPException(
            404 if exc.code == "candidate_not_found" else 422, text, exc.code
        ) from exc
    except ActionError as exc:
        raise CodedHTTPException(409, str(exc), exc.code) from exc
    return [
        {"id": str(r.id), "kind": r.kind, "status": r.status, "summary": r.summary} for r in rows
    ]


async def _operation_candidate(deps: Deps, op: Operation, ref: str) -> GraphNodeRow:
    """A detection candidate of any mission of the operation, by (a prefix of) its id."""
    needle = ref.lower().replace("-", "")
    async with deps.sessions() as session:
        rows = list(
            (
                await session.execute(
                    select(GraphNodeRow).where(
                        GraphNodeRow.graph == Graph.HUNT.value,
                        GraphNodeRow.kind == "detection_candidate",
                        GraphNodeRow.mission_id.in_(
                            select(MissionRow.id).where(MissionRow.operation_id == op.id)
                        ),
                    )
                )
            ).scalars()
        )
    matches = [r for r in rows if len(needle) >= 4 and r.id.hex.startswith(needle)]
    if len(matches) != 1:
        raise CodedHTTPException(
            404, f"detection candidate {ref!r} not found", "candidate_not_found"
        )
    return matches[0]


@app.get("/api/operations/{operation_id}/detections/publish-options")
async def detection_publish_options(request: Request, operation_id: uuid.UUID) -> dict[str, Any]:
    """What publishing can do in this operation, known before the click (so the UI can explain
    instead of failing at submit). Changes nothing about what publishing requires.

    ``repo_commit_allowed`` is about the repository action publishing would use: with a GitLab
    configured that is ``gitlab.merge_request`` (``repo_action`` names it). ``missing_actions``
    are the actions a plain publish (without Kibana) needs and the operation does not allow."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    settings = deps.settings
    allowed = set(op.scope.allowed_actions)
    repo_action = (
        actions_module.GITLAB_MR if settings.detection.gitlab.url else actions_module.REPO_COMMIT
    )
    try:
        kibana_url = settings.source(deps.query.primary_of(op)).siem.elastic.kibana_url
    except KeyError:
        kibana_url = None
    return {
        "repo_commit_allowed": repo_action in allowed,
        "repo_action": repo_action,
        "kibana_rule_create_allowed": actions_module.KIBANA_RULE in allowed,
        "kibana_spaces": list(settings.detection.kibana_spaces_allowlist),
        "kibana_writer_configured": bool(
            settings.detection.kibana_write_api_key is not None and kibana_url
        ),
        "missing_actions": [] if repo_action in allowed else [repo_action],
    }


@app.get("/api/operations/{operation_id}/detections/{candidate}")
async def detection_detail(
    request: Request, operation_id: uuid.UUID, candidate: str
) -> dict[str, Any]:
    """One detection candidate with what the Detections screen needs to show it: the rule
    (TOML, and the Kibana rule JSON when there is one), the backtest summary, the validation
    checks and notes, and the triage guide (Markdown). ``files`` lists every stored artefact
    (path, size, sha256); each is retrievable at ``GET /api/artifacts/{sha256}``."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    node = await _operation_candidate(deps, op, candidate)
    return candidate_detail(deps, node)


class StageBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stage: Literal["requirements", "build", "tuning", "runbook", "production"]


@app.put("/api/operations/{operation_id}/detections/{candidate}/stage")
async def set_detection_stage(
    request: Request, operation_id: uuid.UUID, candidate: str, body: StageBody
) -> dict[str, Any]:
    """Move a detection candidate through its lifecycle (what ``ogar detection stage`` does).
    Audited as ``detection.stage_set``."""
    actor = await _authorize(request, "analyst")
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    op.require_writable()
    node = await _operation_candidate(deps, op, candidate)
    props = await detection_review.set_stage(
        deps, node, body.stage, actor=actor, operation_id=op.id
    )
    return {
        "id": str(node.id),
        "ref": short(node.id),
        "stage": props.stage,
        "stage_history": props.stage_history,
    }


@app.get("/api/operations/{operation_id}/emulation/options")
async def emulation_options(request: Request, operation_id: uuid.UUID) -> dict[str, Any]:
    """Which lab hosts emulation may run on and whether this operation may request it. Targets
    (addresses, containers) are not exposed, only names and platforms."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    emulation = deps.settings.emulation
    return {
        "hosts": [{"name": h.name, "platform": h.platform} for h in emulation.hosts],
        "allowed": "emulation.run" in op.scope.allowed_actions,
        "elevation_allowed": emulation.allow_elevation,
    }


EMULATION_TESTS_MAX = 200


@app.get("/api/operations/{operation_id}/emulation/tests")
async def emulation_tests(
    request: Request,
    operation_id: uuid.UUID,
    technique: str | None = Query(default=None, max_length=32),
    q: str | None = Query(default=None, max_length=100),
    limit: int = Query(default=50, ge=1, le=EMULATION_TESTS_MAX),
) -> list[dict[str, Any]]:
    """Emulation tests (built-in lab set and the offline Atomic Red Team tree). A ``technique``
    (``T1110`` also lists its sub-techniques) or a text filter ``q`` (name, technique, guid) is
    required; the list is capped at ``limit``."""
    await _authorize(request)
    deps = _deps(request)
    await _operation(deps, operation_id)
    tech = (technique or "").strip().upper()
    needle = (q or "").strip().lower()
    if not tech and not needle:
        raise CodedHTTPException(422, "give a technique or a text filter q", "filter_required")
    tests = await asyncio.to_thread(
        emulation_atomics.load_tests_cached, deps.settings.emulation.atomics_path
    )
    out = []
    for test in tests:
        if tech and not (
            test.technique_id.upper() == tech or test.technique_id.upper().startswith(tech + ".")
        ):
            continue
        if needle and needle not in f"{test.name} {test.technique_id} {test.guid}".lower():
            continue
        out.append(
            {
                "guid": test.guid,
                "technique_id": test.technique_id,
                "name": test.name,
                "platforms": test.platforms,
                "executor": test.executor,
                "elevation_required": test.elevation_required,
                "has_prerequisites": test.has_prerequisites,
                "fetches_remote": test.fetches_remote,
                "arguments": [
                    {
                        "name": name,
                        "default": default,
                        "description": test.argument_descriptions.get(name, ""),
                    }
                    for name, default in test.arguments.items()
                ],
            }
        )
        if len(out) >= limit:
            break
    return out


class EmulationRequestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    test: str = Field(min_length=1, max_length=80, description="guid, guid prefix or technique id")
    host: str = Field(min_length=1, max_length=128, description="name from emulation.hosts")
    arguments: dict[str, str] = Field(default_factory=dict, max_length=30)


@app.post("/api/operations/{operation_id}/detections/{candidate}/emulation", status_code=201)
async def request_detection_emulation(
    request: Request, operation_id: uuid.UUID, candidate: str, body: EmulationRequestBody
) -> dict[str, Any]:
    """Queue an emulation test for a detection candidate, exactly like ``ogar emulation
    request``: allowlist and scope checked now, a pending action request created, nothing run
    until a lead approves it."""
    actor = await _authorize(request, "analyst")
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    node = await _operation_candidate(deps, op, candidate)
    assert node.mission_id is not None
    try:
        row = await request_emulation(
            deps,
            op,
            node.mission_id,
            node.id.hex,
            test_ref=body.test,
            host_name=body.host,
            arguments=body.arguments,
            actor=actor,
        )
    except EmulationError as exc:
        raise CodedHTTPException(422, str(exc), exc.code) from exc
    except ActionError as exc:
        raise CodedHTTPException(409, str(exc), exc.code) from exc
    return {
        "id": str(row.id),
        "action_id": str(row.id),
        "kind": row.kind,
        "status": row.status,
        "summary": row.summary,
    }


@app.post("/api/operations/{operation_id}/actions/{action_id}/verify")
async def verify_action_emulation(
    request: Request, operation_id: uuid.UUID, action_id: uuid.UUID
) -> dict[str, Any]:
    """After an approved emulation ran: did the detection fire? Runs ``emulation.service.verify``
    (deterministic, through the query guard) and returns its ``EmulationResult``."""
    actor = await _authorize(request, "analyst")
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    assert deps.actuator is not None
    row = next((a for a in await deps.actuator.list(op.id) if a.id == action_id), None)
    if row is None or row.kind != "emulation.run":
        raise CodedHTTPException(404, "emulation action not found", "action_not_found")
    if not row.params.get("mission") or not row.params.get("candidate"):
        raise CodedHTTPException(
            422, "this emulation is not tied to a detection candidate: nothing to verify",
            "no_candidate",
        )  # fmt: skip
    try:
        result = await verify_emulation(deps, op, row, actor=actor)
    except PublishError as exc:
        raise CodedHTTPException(404, str(exc), exc.code) from exc
    return result.model_dump()


@app.get("/api/operations/{operation_id}/findings")
async def operation_findings(
    request: Request,
    operation_id: uuid.UUID,
    review: Literal["any", "none", "confirmed", "false_positive", "benign"] = "any",
    limit: int = Query(default=100, ge=1, le=1000),
) -> list[dict[str, Any]]:
    """Findings of every mission of the operation, newest first, each with its latest analyst
    review (or null). ``review`` filters: ``none`` = not reviewed yet, or one verdict."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    async with deps.sessions() as session:
        rows = (
            await session.execute(
                select(GraphNodeRow)
                .where(
                    GraphNodeRow.graph == Graph.HUNT.value,
                    GraphNodeRow.kind == "finding",
                    GraphNodeRow.mission_id.in_(
                        select(MissionRow.id).where(MissionRow.operation_id == op.id)
                    ),
                )
                .order_by(GraphNodeRow.created_at.desc())
            )
        ).scalars()
        found = [
            _node(r) | {"mission_id": str(r.mission_id) if r.mission_id else None} for r in rows
        ]
    await _attach_reviews(deps, op, found)
    await _attach_assessments(deps, op, found)
    await _attach_emulation_context(deps, op, found)
    await dco_incidents.attach_incidents(deps, op, found)
    if review == "none":
        found = [n for n in found if n["review"] is None]
    elif review != "any":
        found = [n for n in found if n["review"] and n["review"]["verdict"] == review]
    return found[:limit]


@app.get("/api/operations/{operation_id}/incidents")
async def operation_incidents(request: Request, operation_id: uuid.UUID) -> dict[str, Any]:
    """The operation's findings grouped by incident (technique family + host + artifact, time
    overlap), computed now and never stored. Findings of other operations of the same
    environment that belong to a group are listed in it, named by operation (read-only)."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    env = await dco_incidents.load_environment_incidents(deps, op)
    groups = env.for_operation(op.id)
    mine = str(op.id)
    return {
        "operation": op.name,
        "environment": op.environment,
        "summary": dco_incidents.summary_counts(groups),
        "groups": [g.model_dump() for g in groups],
        "ungrouped": [
            {
                "id": m.id,
                "ref": m.id.replace("-", "")[:8],
                "title": str(m.props.get("title", "")),
                "severity": str(m.props.get("severity", "info")),
                "mission_id": m.mission_id,
                "created_at": m.created_at.isoformat(),
                "emulation_traces": list(m.traces),
            }
            for m in env.ungrouped
            if m.operation_id == mine
        ],
        "other_operations": sorted({o for g in groups for o in g.operations if o != op.name}),
    }


@app.get("/api/operations/{operation_id}/inventory")
async def operation_inventory(request: Request, operation_id: uuid.UUID) -> dict[str, Any]:
    """Endpoint coverage per data source: who reports, who should, who is missing.

    The inventory is the operation's own, else the most recent one of another operation of the
    same environment; then ``inventory_source`` is ``{"operation": name, "imported_at": ...}``
    (null for an own inventory or none at all)."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    async with deps.sessions() as session:
        rows = await inventory_coverage(session, op)
        found = await find_inventory(session, str(op.id))
    node = None if found is None else found.node
    return {
        "classification": node.classification if node is not None else op.classification,
        "inventory_source": None if found is None else found.source,
        "inventory": None
        if node is None
        else {
            "hosts": len(node.props.get("hosts", [])),
            "source": node.props.get("source"),
            "imported_at": node.props.get("imported_at"),
        },
        "sources": [asdict(r) for r in rows],
    }


MAX_INVENTORY_BYTES = 1_000_000


@app.post("/api/operations/{operation_id}/inventory", status_code=201)
async def upload_inventory(
    request: Request,
    operation_id: uuid.UUID,
    name: str = Query(default="upload", min_length=1, max_length=128),
) -> dict[str, Any]:
    """Import the host inventory from the request body (``text/plain`` or ``text/csv``: one
    host per line, or CSV with a ``host`` / ``name`` column; at most 1 MB, UTF-8). Replaces the
    operation's own inventory (``ogar inventory import``); ``name`` is shown as its source.
    Lead role. 413 over the cap, 422 when the text holds no hosts."""
    actor = await _authorize(request, "lead")
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_INVENTORY_BYTES:
        raise HTTPException(status_code=413, detail="inventory larger than 1 MB")
    raw = bytearray()
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_INVENTORY_BYTES:
            raise HTTPException(status_code=413, detail="inventory larger than 1 MB")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=422, detail="the inventory must be UTF-8 text") from exc
    try:
        async with deps.sessions() as session, session.begin():
            hosts = await import_inventory_text(session, op, text, source=name, actor=actor)
    except InventoryError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"hosts": hosts, "source": name, "operation_id": str(op.id)}


class FocusBody(BaseModel):
    """The whole threat focus: what is sent replaces what was stored."""

    model_config = ConfigDict(extra="forbid")

    actor_ids: list[str] = Field(default_factory=list, max_length=200)
    technique_ids: list[str] = Field(default_factory=list, max_length=500)
    report_ids: list[str] = Field(default_factory=list, max_length=200)


async def _focus_view(deps: Deps, op: Operation) -> dict[str, Any]:
    async with deps.sessions() as session:
        focus = await coverage_engine.get_focus(session, op.id)
        names: dict[str, str] = {}
        for aid in focus.actor_ids:
            node = await store.find_node(
                session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="actor", dedup_key=aid
            )
            names[aid] = str(node.props.get("name", "")) if node is not None else ""
    return focus.model_dump() | {"actors": [{"id": a, "name": n} for a, n in names.items()]}


@app.get("/api/operations/{operation_id}/focus")
async def get_focus(request: Request, operation_id: uuid.UUID) -> dict[str, Any]:
    """The operation's threat focus: ``{"actor_ids": [...], "technique_ids": [...],
    "report_ids": [...], "actors": [{"id", "name"}]}`` (all empty when none was set)."""
    await _authorize(request)
    deps = _deps(request)
    return await _focus_view(deps, await _operation(deps, operation_id))


@app.put("/api/operations/{operation_id}/focus")
async def put_focus(request: Request, operation_id: uuid.UUID, body: FocusBody) -> dict[str, Any]:
    """Replace the threat focus (what ``ogar cti focus`` sets). Technique ids are checked
    against the local ATT&CK bundle, actor ids against the threat graph's actors and report
    ids against its CTI reports; any unknown id is a 422 naming it and nothing is stored."""
    actor = await _authorize(request, "analyst")
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    op.require_writable()
    actors = sorted({a.strip().upper() for a in body.actor_ids if a.strip()})
    techniques = sorted({t.strip().upper() for t in body.technique_ids if t.strip()})
    reports = sorted({r.strip().lower() for r in body.report_ids if r.strip()})
    problems: list[str] = []
    async with deps.sessions() as session, session.begin():
        for tid in techniques:
            status = await stix_loader.validate_technique_id(session, tid)
            if status is not stix_loader.TechniqueStatus.VALID:
                problems.append(f"{tid}: {status.value}")
        for aid in actors:
            if (
                await store.find_node(
                    session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="actor", dedup_key=aid
                )
                is None
            ):
                problems.append(f"{aid}: unknown actor id")
        for rid in reports:
            if (
                await store.find_node(
                    session,
                    graph=Graph.THREAT,
                    scope=GLOBAL_SCOPE,
                    kind="cti_report",
                    dedup_key=rid,
                )
                is None
            ):
                problems.append(f"{rid}: unknown CTI report id")
        if problems:
            raise HTTPException(status_code=422, detail="; ".join(problems[:20]))
        await store.upsert_node(
            session,
            graph=Graph.ENV,
            scope=str(op.id),
            kind="threat_focus",
            props=ThreatFocus(actor_ids=actors, technique_ids=techniques, report_ids=reports),
            classification=op.classification,
            actor=actor,
        )
        audit.record(
            session,
            actor=actor,
            action="focus.set",
            outcome="ok",
            object_ref=f"operation:{op.id}",
            operation_id=op.id,
            detail={"actors": len(actors), "techniques": len(techniques), "reports": len(reports)},
        )
    return await _focus_view(deps, op)


@app.get("/api/attack/actors")
async def attack_actors(
    request: Request,
    q: str = Query(default="", max_length=64),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict[str, str]]:
    """ATT&CK groups of the local bundle for a picker: ``[{"id": "G0016", "name": "APT29"}]``,
    by name, matching ``q`` (case-insensitive) in the id, name or aliases; revoked and
    deprecated groups left out; at most ``limit`` (default 50, max 200)."""
    await _authorize(request)
    deps = _deps(request)
    needle = q.strip().lower()
    async with deps.sessions() as session:
        nodes = await store.nodes(session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="actor")
    found = []
    for n in nodes:
        props = n.props
        if props.get("revoked") or props.get("deprecated"):
            continue
        haystack = [str(props.get("external_id", n.dedup_key)), str(props.get("name", ""))]
        haystack += [str(a) for a in props.get("aliases", [])]
        if needle and not any(needle in h.lower() for h in haystack):
            continue
        found.append(
            {"id": str(props.get("external_id", n.dedup_key)), "name": str(props.get("name", ""))}
        )
    found.sort(key=lambda a: (a["name"].lower(), a["id"]))
    return found[:limit]


@app.get("/api/operations/{operation_id}/events")
async def operation_events(
    request: Request,
    operation_id: uuid.UUID,
    after: int = 0,
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    """Recent mission events of the whole operation, newest first (``after`` = only newer)."""
    await _authorize(request)
    deps = _deps(request)
    await _operation(deps, operation_id)
    async with deps.sessions() as session:
        rows = (
            await session.execute(
                select(MissionEventRow)
                .where(MissionEventRow.operation_id == operation_id, MissionEventRow.id > after)
                .order_by(MissionEventRow.id.desc())
                .limit(limit)
            )
        ).scalars()
        return [_row(r) for r in rows]


@app.get("/api/operations/{operation_id}/coverage/layers")
async def operation_coverage_layers(request: Request, operation_id: uuid.UUID) -> dict[str, Any]:
    """ATT&CK Navigator layers (telemetry, rules, hunts, gaps) for download."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    async with deps.sessions() as session:
        rows = await coverage_engine.compute(session, op, only_focus=False, reviews=deps.reviews)
    return coverage_engine.navigator_layers(rows, op.name)


@app.get("/api/operations/{operation_id}/intel")
async def operation_intel(request: Request, operation_id: uuid.UUID) -> dict[str, Any]:
    """Threat focus of the operation, CTI reports and indicators with their lifecycle.

    Indicators and reports are instance-wide, but an indicator's ``sightings``,
    ``sightings_by_instance`` and ``last_sighting`` are those of THIS operation's environment
    (0 / {} / null when it was never swept there); ``last_swept_at`` is when it was last swept
    in this environment (null = never)."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    async with deps.sessions() as session:
        focus = await store.find_node(
            session, graph=Graph.ENV, scope=str(op.id), kind="threat_focus", dedup_key="focus"
        )
        reports = await store.nodes(
            session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="cti_report"
        )
        iocs = await store.nodes(session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="ioc")
        attribution = await legacy_attribution(session)
    return {
        "focus": _node(focus) if focus is not None else None,
        "reports": [_node(n) for n in reports],
        "iocs": [
            _node(n) | {"props": ioc_environment_props(n.props, op.environment, attribution)}
            for n in iocs[:2000]
        ],
        "ioc_total": len(iocs),
    }


@app.get("/api/operations/{operation_id}/schedules")
async def operation_schedules(request: Request, operation_id: uuid.UUID) -> list[dict[str, Any]]:
    """Recurring hunts of the operation."""
    await _authorize(request)
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    async with deps.sessions() as session:
        rows = (
            await session.execute(
                select(HuntScheduleRow)
                .where(HuntScheduleRow.operation_id == operation_id)
                .order_by(HuntScheduleRow.created_at)
            )
        ).scalars()
        return [_row(r) | {"classification": op.classification} for r in rows]


@app.get("/api/missions/{mission_id}/diff")
async def mission_diff(
    request: Request, mission_id: uuid.UUID, against: uuid.UUID | None = None
) -> dict[str, Any]:
    """What changed against an earlier run of the same hunt (default: the parent mission).
    Deterministic; both missions must belong to the same operation."""
    await _authorize(request)
    deps = _deps(request)
    mission = await _mission(deps, mission_id)
    previous_id = against or mission.parent_mission_id
    if previous_id is None:
        raise HTTPException(status_code=404, detail="mission has no earlier run to compare with")
    previous = await _mission(deps, previous_id)
    if previous.operation_id != mission.operation_id:
        raise HTTPException(status_code=404, detail="mission not found")
    diff = await recurring.diff_missions(deps, previous_id, mission_id)
    return diff.model_dump() | {
        "changed": diff.changed,
        "previous_title": previous.title,
        "classification": mission.classification,
    }


@app.get("/api/artifacts/{sha256}", response_class=PlainTextResponse)
async def artifact_text(request: Request, sha256: str) -> str:
    """Text of a stored artefact (rule, Sigma, triage guide, backtest). Text only, bounded;
    binary evidence such as PCAP is not served here."""
    await _authorize(request)
    try:
        data = _deps(request).query.load_blob(sha256)
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=404, detail="artifact not found") from exc
    try:
        return data[:ARTIFACT_MAX_BYTES].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=415, detail="artifact is not text") from exc


REPORT_KINDS: dict[str, Callable[[Deps, Operation], Awaitable[str]]] = {
    "sitrep": dco_reports.sitrep,
    "final": dco_reports.final_report,
    "aar": dco_reports.aar,
}


@app.get("/api/operations/{operation_id}/reports/{kind}", response_class=PlainTextResponse)
async def operation_report(request: Request, operation_id: uuid.UUID, kind: str) -> str:
    """Operation report as Markdown, built on demand the way ``ogar report`` builds it (program
    composes the content, the reporter model writes one summary paragraph; audited). Needs an
    analyst because it spends model time."""
    await _authorize(request, "analyst")
    deps = _deps(request)
    op = await _operation(deps, operation_id)
    build = REPORT_KINDS.get(kind)
    if build is None:
        raise HTTPException(status_code=404, detail="unknown report kind")
    return await build(deps, op)


def _read_evals(limit: int, classification: str) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    for path in sorted(EVALS_DIR.glob("golden-*.json"), reverse=True)[:limit]:
        with suppress(OSError, ValueError):
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                runs.append(
                    {
                        "name": path.stem,
                        "model": data.get("model"),
                        "scores": data.get("scores", []),
                        "aggregates": data.get("aggregates", []),
                        "classification": classification,
                    }
                )
    baseline: Any = None
    with suppress(OSError, ValueError):
        baseline = json.loads(EVALS_BASELINE.read_text(encoding="utf-8"))
    return {"runs": runs, "baseline": baseline, "classification": classification}


@app.get("/api/evals")
async def eval_results(
    request: Request, limit: int = Query(default=10, ge=1, le=50)
) -> dict[str, Any]:
    """Golden-hunt eval runs written by ``ogar eval`` (newest first) and the saved baseline."""
    await _authorize(request)
    classification = _deps(request).settings.classification.default
    return await asyncio.to_thread(_read_evals, limit, classification)


@app.middleware("http")
async def security_headers(request: Request, call_next: Any) -> Any:
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        # UI modules must match the installed version: revalidate (ETag) instead of caching
        response.headers.setdefault("Cache-Control", "no-cache")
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
