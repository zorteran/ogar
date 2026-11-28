"""Analyst-started jobs (IOC sweep, baseline, detection engineering) for the web UI.

Same work the CLI does, run as asyncio tasks kept in ``app.state.tasks`` (like a mission's
``_drive``). The registry is in memory: a restart forgets finished jobs, the audit log and the
mission/graph state they wrote do not. Every job goes through the same services as the CLI, so
SIEM access still passes the query guard.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ogar.agents.deps import Deps
from ogar.audit import log as audit
from ogar.backends.base import BackendError
from ogar.cti.sweep import sweep as ioc_sweep
from ogar.dco.baseline import compute_baseline
from ogar.dco.directory_sync import sync_inventory_from_directory
from ogar.dco.inventory import InventoryError
from ogar.detection.engineer import DetectionError, engineer_detection
from ogar.discovery.job import discover_operation
from ogar.domain.models import Actor, Operation, TimeRange
from ogar.hunt import alert_queue, events
from ogar.hunt.alerts import AlertError
from ogar.services.query import SourceError

log = logging.getLogger("ogar.api.jobs")

MAX_RUNNING_PER_OPERATION = 2
KEEP_PER_OPERATION = 50
MAX_ERROR_CHARS = 500

#: errors whose message is meant for the analyst and is stored verbatim
DOMAIN_ERRORS = (SourceError, DetectionError, BackendError, InventoryError, AlertError)

_Source = Annotated[str, Field(min_length=1, max_length=128)]


class JobLimitError(Exception):
    """The operation already runs the maximum number of jobs."""


# ------------------------------------------------------------------ request bodies


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IocSweepJob(_Body):
    kind: Literal["ioc_sweep"]
    sources: list[_Source] | None = Field(default=None, max_length=20)


class BaselineJob(_Body):
    kind: Literal["baseline"]
    label: str = Field(default="reference", min_length=1, max_length=64)
    time_from: datetime | None = None
    time_to: datetime | None = None
    sources: list[_Source] | None = Field(default=None, max_length=20)

    @model_validator(mode="after")
    def _window_is_whole(self) -> BaselineJob:
        if (self.time_from is None) != (self.time_to is None):
            raise ValueError("time_from and time_to go together")
        if self.time_from and self.time_to and self.time_to <= self.time_from:
            raise ValueError("time_to must be after time_from")
        return self


class DetectionJob(_Body):
    kind: Literal["detection"]
    mission_id: uuid.UUID
    finding: str = Field(pattern=r"^[0-9a-fA-F-]{8,36}$")
    rule_kind: Literal["auto", "elastic", "suricata"] = "auto"
    hint: str | None = Field(default=None, max_length=2000)
    source: _Source | None = None


class DiscoveryJob(_Body):
    """Discovery of the operation's sources (what ``ogar discover -o`` does): data sources,
    fields, sensors, rules; then the environment's assets are refreshed."""

    kind: Literal["discovery"]


class InventorySyncJob(_Body):
    """Host inventory from the configured directories (Active Directory / LDAP); lead role."""

    kind: Literal["inventory_sync"]
    directories: list[_Source] | None = Field(default=None, max_length=20)


class AlertSyncJob(_Body):
    """Read the alerts of the operation window into alert groups (read-only)."""

    kind: Literal["alert_sync"]


class AlertTriageJob(_Body):
    """Triage alerts: the queue (sync, then the most urgent alert incidents to triage within
    the budgets, one mission each), or just ``group`` (id or id prefix) / ``incident`` (id or id
    prefix of an alert incident) when given: by hand, whatever the sieve said."""

    kind: Literal["alert_triage"]
    limit: int | None = Field(default=None, ge=1, le=50)
    group: str | None = Field(default=None, pattern=r"^[0-9a-fA-F-]{4,36}$")
    incident: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{4,12}$")


JobRequest = Annotated[
    IocSweepJob
    | BaselineJob
    | DetectionJob
    | DiscoveryJob
    | InventorySyncJob
    | AlertSyncJob
    | AlertTriageJob,
    Field(discriminator="kind"),
]


# ------------------------------------------------------------------ registry


@dataclass
class Job:
    id: uuid.UUID
    kind: str
    operation_id: uuid.UUID
    actor: str
    params: dict[str, Any]
    status: Literal["running", "done", "failed"] = "running"
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    result: dict[str, Any] | None = None
    error: str | None = None

    def public(self) -> dict[str, Any]:
        return {
            "id": str(self.id),
            "kind": self.kind,
            "operation_id": str(self.operation_id),
            "actor": self.actor,
            "status": self.status,
            "created_at": self.created_at,
            "finished_at": self.finished_at,
            "params": self.params,
            "result": self.result,
            "error": self.error,
        }


class JobRegistry:
    def __init__(self) -> None:
        self._jobs: dict[uuid.UUID, Job] = {}

    def get(self, job_id: uuid.UUID) -> Job | None:
        return self._jobs.get(job_id)

    def all(self) -> list[Job]:
        return list(self._jobs.values())

    def for_operation(self, operation_id: uuid.UUID) -> list[Job]:
        """Newest first."""
        found = [j for j in self._jobs.values() if j.operation_id == operation_id]
        return sorted(found, key=lambda j: j.created_at, reverse=True)

    def add(self, job: Job) -> None:
        running = sum(1 for j in self.for_operation(job.operation_id) if j.status == "running")
        if running >= MAX_RUNNING_PER_OPERATION:
            raise JobLimitError(
                f"{running} jobs already running in this operation "
                f"(at most {MAX_RUNNING_PER_OPERATION}); wait for one to finish"
            )
        self._jobs[job.id] = job
        self._prune(job.operation_id)

    def _prune(self, operation_id: uuid.UUID) -> None:
        """Keep the newest ``KEEP_PER_OPERATION`` jobs; only finished ones are ever dropped."""
        for job in self.for_operation(operation_id)[KEEP_PER_OPERATION:]:
            if job.status != "running":
                del self._jobs[job.id]

    def prune(self, operation_id: uuid.UUID) -> None:
        self._prune(operation_id)


# ------------------------------------------------------------------ what each kind does


def _top(rows: list[tuple[str, int]]) -> list[list[Any]]:
    return [[k, n] for k, n in rows[:3]]


def _sections(
    sections: dict[str, list[tuple[str, int]]], skipped: dict[str, str]
) -> dict[str, Any]:
    return {
        "sections": {n: {"keys": len(r), "top": _top(r)} for n, r in sections.items()},
        "skipped": dict(skipped),
    }


async def _run_sweep(deps: Deps, op: Operation, body: IocSweepJob, actor: Actor) -> dict[str, Any]:
    result = await ioc_sweep(deps, op, sources=body.sources)
    return {
        "swept": result.swept,
        "queries": result.queries,
        "skipped_inactive": result.skipped_inactive,
        "sightings": [s.model_dump() for s in result.sightings],
        "notes": result.notes,
        "mission_id": result.mission_id,
    }


async def _run_baseline(
    deps: Deps, op: Operation, body: BaselineJob, actor: Actor
) -> dict[str, Any]:
    window = None
    if body.time_from and body.time_to:
        window = TimeRange(start=_utc(body.time_from), end=_utc(body.time_to))
    result = await compute_baseline(deps, op, label=body.label, window=window, sources=body.sources)
    primary = result.source or deps.query.primary_of(op)
    per_source = {primary: _sections(result.sections, result.skipped)}
    for name, part in result.by_source.items():
        per_source[name] = _sections(part.sections, part.skipped)
    return {
        "label": result.label,
        "window_from": result.window_from,
        "window_to": result.window_to,
        "sources": per_source,
    }


async def _run_detection(
    deps: Deps, op: Operation, body: DetectionJob, actor: Actor
) -> dict[str, Any]:
    node_id, built = await engineer_detection(
        deps,
        op,
        body.mission_id,
        body.finding,
        kind=body.rule_kind,
        hint=body.hint,
        source=body.source,
    )
    b = built.backtest
    return {
        "candidate": str(node_id),
        "ref": node_id.hex[:8],
        "kind": built.kind,
        "slug": built.slug,
        "source": built.source,
        "validation": {
            "checks": built.validation.checks,
            "skipped": built.validation.skipped,
            "notes": built.validation.notes,
        },
        "backtest": {
            "total_hits": b.total_hits,
            "hits_on_finding_entities": b.hits_on_finding_entities,
            "other_hits": b.other_hits,
            "fp_ratio": b.fp_ratio,
            "fires_on_attack": b.fires_on_attack,
            "quiet_on_baseline": b.quiet_on_baseline,
            "note": b.note,
        },
        "files": sorted(built.files),
    }


async def _run_discovery(
    deps: Deps, op: Operation, body: DiscoveryJob, actor: Actor
) -> dict[str, Any]:
    """``sources``: the discovery summary of every source of the scope (counts and warnings,
    no per-dataset listing); ``assets``: what the refresh of the environment's assets did."""
    backends = {name: deps.query.backend_of(name) for name in deps.query.sources_for(op)}
    if not backends:
        raise SourceError("no source of this operation is configured on this instance")
    run = await discover_operation(
        deps.sessions, backends, op, actor=actor, primary=deps.query.primary_of(op)
    )
    return {
        "sources": {name: s.model_dump(mode="json") for name, s in run.summaries.items()},
        "assets": {"created": run.assets_created, "updated": run.assets_updated},
    }


async def _run_inventory_sync(
    deps: Deps, op: Operation, body: InventorySyncJob, actor: Actor
) -> dict[str, Any]:
    result = await sync_inventory_from_directory(deps, op, actor, body.directories)
    return result.model_dump(mode="json")


async def _run_alert_sync(
    deps: Deps, op: Operation, body: AlertSyncJob, actor: Actor
) -> dict[str, Any]:
    return (await alert_queue.sync(deps, op, actor)).model_dump(mode="json")


async def _run_alert_triage(
    deps: Deps, op: Operation, body: AlertTriageJob, actor: Actor
) -> dict[str, Any]:
    if body.group is not None and body.incident is not None:
        raise AlertError("give either a group or an incident, not both")
    if body.incident is not None:  # by hand: the whole incident, one mission
        run = await alert_queue.triage_incident(deps, op, body.incident, actor)
    elif body.group is not None:  # by hand: the mission is the analyst's, not the queue's
        run = await alert_queue.triage_one(deps, op, body.group, actor)
    else:
        run = await alert_queue.triage_next(deps, op, actor, body.limit)
    return run.model_dump(mode="json")


QUEUE_KINDS = ("alert_sync", "alert_triage")


def mark_busy(job: Job, result: dict[str, Any], registry: JobRegistry) -> dict[str, Any]:
    """Make a refused queue run explicit: ``code: queue_busy`` and, when the holder is a job of
    this process, ``held_by`` (its id, kind and start). ``held_by: null`` means another process
    (a CLI run, another API replica) holds the queue."""
    if job.kind not in QUEUE_KINDS or not result.get("busy"):
        return result
    holder = next(
        (
            j
            for j in registry.for_operation(job.operation_id)
            if j.id != job.id and j.kind in QUEUE_KINDS and j.status == "running"
        ),
        None,
    )
    held = (
        {"job_id": str(holder.id), "kind": holder.kind, "started_at": holder.created_at.isoformat()}
        if holder
        else None
    )
    return {**result, "code": "queue_busy", "held_by": held}


def _utc(ts: datetime) -> datetime:
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


RUNNERS: dict[str, Callable[[Deps, Operation, Any, Actor], Awaitable[dict[str, Any]]]] = {
    "ioc_sweep": _run_sweep,
    "baseline": _run_baseline,
    "detection": _run_detection,
    "discovery": _run_discovery,
    "inventory_sync": _run_inventory_sync,
    "alert_sync": _run_alert_sync,
    "alert_triage": _run_alert_triage,
}


def error_message(exc: BaseException) -> str:
    """Domain errors verbatim; anything else class name + message. Never a traceback."""
    text = str(exc) if isinstance(exc, DOMAIN_ERRORS) else f"{type(exc).__name__}: {exc}"
    return text[:MAX_ERROR_CHARS]


# ------------------------------------------------------------------ lifecycle


async def _record(
    deps: Deps,
    job: Job,
    *,
    action: str,
    outcome: str,
    detail: dict[str, Any],
    event: str,
    actor: Actor,
    status: str | None = None,
) -> None:
    async with deps.sessions() as session, session.begin():
        audit.record(
            session,
            actor=actor,
            action=action,
            outcome=outcome,
            object_ref=str(job.id),
            operation_id=job.operation_id,
            detail={"kind": job.kind} | detail,
        )
        events.emit(
            session,
            kind=event,
            actor=actor,
            operation_id=job.operation_id,
            payload={"job_id": str(job.id), "job_kind": job.kind, "status": status or job.status},
        )


def _short_result(result: dict[str, Any]) -> dict[str, Any]:
    """A few scalars of a result for the audit row (never the whole payload)."""
    return {k: v for k, v in result.items() if isinstance(v, str | int | float | bool)}


async def _execute(
    deps: Deps, op: Operation, job: Job, body: JobRequest, registry: JobRegistry, actor: Actor
) -> None:
    result: dict[str, Any] | None = None
    error: str | None = None
    try:
        result = mark_busy(job, await RUNNERS[job.kind](deps, op, body, actor), registry)
    except Exception as exc:
        if not isinstance(exc, DOMAIN_ERRORS):
            log.exception("job %s (%s) failed", job.id, job.kind)
        error = error_message(exc)
    status: Literal["done", "failed"] = "failed" if error is not None else "done"
    # audit first, then the visible state: whoever sees a finished job can rely on its audit row
    try:
        await _record(
            deps,
            job,
            action="job.finish",
            outcome="ok" if status == "done" else "failed",
            detail={"error": error} if error else _short_result(result or {}),
            event="job.finished",
            actor=actor,
            status=status,
        )
    except Exception:
        log.exception("job %s: audit/event write failed", job.id)
    job.result, job.error = result, error
    job.finished_at = datetime.now(UTC)
    job.status = status
    registry.prune(op.id)


async def start_job(
    deps: Deps,
    op: Operation,
    actor: Actor,
    body: JobRequest,
    *,
    registry: JobRegistry,
    tasks: set[asyncio.Task[None]],
) -> Job:
    """Register the job (or refuse with :class:`JobLimitError`), audit the start, run it."""
    op.require_writable()
    job = Job(
        id=uuid.uuid4(),
        kind=body.kind,
        operation_id=op.id,
        actor=str(actor),
        params=body.model_dump(mode="json"),
    )
    registry.add(job)  # synchronous with the limit check: two requests cannot both pass it
    try:
        await _record(
            deps,
            job,
            action="job.start",
            outcome="started",
            detail={"params": job.params},
            event="job.started",
            actor=actor,
        )
    except Exception:
        job.status = "failed"
        job.error = "could not write the audit row"
        job.finished_at = datetime.now(UTC)
        raise
    task = asyncio.create_task(_execute(deps, op, job, body, registry, actor))
    tasks.add(task)
    task.add_done_callback(tasks.discard)
    return job
