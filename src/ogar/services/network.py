"""Guarded access to the network-evidence backend (Arkime).

Same contract as :class:`ogar.services.query.QueryService`: scope and budget are checked
first, field names are validated against what the backend reports, every call leaves a ledger
row and an audit row, and what comes back is stored as evidence (sessions as JSON, PCAP as
bytes) with only a bounded view returned to the caller.
"""

from __future__ import annotations

import difflib
import json
import re
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime, timedelta
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import func, select

from ogar.audit import log as audit
from ogar.backends.base import (
    BackendError,
    NetSession,
    NetworkEvidenceBackend,
    QueryLanguage,
    UniqueValue,
)
from ogar.config import DEFAULT_SOURCE, ResolvedEnvironment
from ogar.db.models import QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.domain.models import Operation, QueryContext, TimeRange
from ogar.evidence import store as evidence
from ogar.guard.scope import ScopeViolation, check_time_range, cluster_in_scope
from ogar.services.query import EXECUTED, QueryStatus, query_hash

SESSIONS_MEDIA_TYPE = "application/vnd.ogar.net-sessions+json"
PCAP_MEDIA_TYPE = "application/vnd.tcpdump.pcap"
PAYLOAD_MEDIA_TYPE = "application/octet-stream"
MAX_SESSIONS = 200
_EXPR_FIELD = re.compile(r"([A-Za-z][A-Za-z0-9_.\-]*)\s*(?:==|!=|<=|>=|<|>)")


class NetSessionRef(BaseModel):
    """Pointer from a hunt node to a network session (and, optionally, its PCAP)."""

    community_id: str | None = None
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    protocol: int | None = None
    first_packet: int | None = None  # epoch millis
    sensor: str | None = None
    arkime_node: str | None = None
    arkime_id: str | None = None
    pcap_evidence_ref: str | None = None
    deep_link: str | None = None


class NetOutcome(BaseModel):
    status: QueryStatus
    ledger_id: uuid.UUID
    reason: str | None = None
    sessions: list[NetSession] = Field(default_factory=list)
    unique: list[UniqueValue] = Field(default_factory=list)
    hunts: list[dict[str, Any]] = Field(default_factory=list)
    payload: bytes | None = None
    evidence_ref: str | None = None
    deep_link: str | None = None

    @property
    def ok(self) -> bool:
        return self.status is QueryStatus.OK


def _epoch_ms(value: Any) -> int | None:
    if isinstance(value, datetime):
        return int(value.timestamp() * 1000)
    return int(value) if isinstance(value, int | float) else None


def session_ref(session: NetSession, deep_link: str | None = None) -> NetSessionRef:
    f = session.fields
    return NetSessionRef(
        community_id=f.get("network.community_id") or f.get("communityId"),
        src_ip=f.get("source.ip"),
        src_port=f.get("source.port"),
        dst_ip=f.get("destination.ip"),
        dst_port=f.get("destination.port"),
        protocol=f.get("ipProtocol"),
        first_packet=_epoch_ms(f.get("firstPacket")),
        sensor=session.node,
        arkime_node=session.node,
        arkime_id=session.id,
        deep_link=deep_link,
    )


class _Rejected(Exception):
    def __init__(self, status: QueryStatus, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


def instance_label(cluster: str | None) -> str:
    """Name of the Arkime instance a call asked: ``arkime`` (the source's own) or
    ``arkime@<alias>`` (the sensor of that remote cluster). Stored in the ledger ``target``."""
    return f"arkime@{cluster}" if cluster else "arkime"


class NetworkService:
    """Guarded access to the network-evidence backends: per source one Arkime for its local
    data and, optionally, one per remote cluster (sensor, ADR-015).

    ``source=None`` is the primary source of the operation's environment; ``cluster=None`` is
    the source's own instance. A (source, cluster) without a backend answers "not configured"
    and is never served by another instance: no sessions in someone else's PCAP prove nothing.
    """

    def __init__(
        self,
        sessions: SessionFactory,
        backends: NetworkEvidenceBackend
        | Mapping[str, NetworkEvidenceBackend]
        | Mapping[tuple[str, str | None], NetworkEvidenceBackend],
        store: evidence.EvidenceStore,
        environments: Mapping[str, ResolvedEnvironment] | None = None,
    ) -> None:
        self._sessions = sessions
        self._backends: dict[tuple[str, str | None], NetworkEvidenceBackend] = {}
        if isinstance(backends, Mapping):
            for key, backend in backends.items():
                self._backends[key if isinstance(key, tuple) else (key, None)] = backend
        else:
            self._backends[(DEFAULT_SOURCE, None)] = backends
        self._environments = dict(environments) if environments is not None else None
        self._store = store

    async def aclose(self) -> None:
        """Close every backend (used when sources are reloaded, ADR-020)."""
        for backend in self._backends.values():
            await backend.aclose()

    @property
    def backend(self) -> NetworkEvidenceBackend:
        """The first source's own network backend (single-source instances have exactly one)."""
        return next(
            (b for (_, cluster), b in self._backends.items() if cluster is None),
            next(iter(self._backends.values())),
        )

    def source_names(self) -> list[str]:
        """Sources that have a network-evidence backend of their own (not only sensors)."""
        return [s for s, cluster in self._backends if cluster is None]

    def sensor_clusters(self, source: str) -> list[str]:
        """Remote clusters of a source that have an Arkime, in scope or not (for display)."""
        return sorted(c for s, c in self._backends if s == source and c is not None)

    def backend_for(
        self, operation: Operation, source: str | None = None, cluster: str | None = None
    ) -> NetworkEvidenceBackend:
        """Network backend of a source (or of one of its remote clusters) of the operation;
        raises ``ValueError`` when there is none."""
        return self._target(operation, source, cluster)[1]

    def sources_with_network(self, operation: Operation) -> list[str]:
        """Sources of the operation scope that have a network-evidence backend of their own,
        primary first."""
        primary = self._primary(operation)
        return [
            s
            for s in operation.scope.source_names(primary)
            if (s, None) in self._backends and self._member(operation, s)
        ]

    def clusters_with_network(self, operation: Operation, source: str | None = None) -> list[str]:
        """Remote clusters of a source that have their own Arkime and are in the operation
        scope (sorted)."""
        primary = self._primary(operation)
        name = source or primary
        if not self._member(operation, name) or name not in operation.scope.source_names(primary):
            return []
        patterns = operation.scope.patterns_for(name, primary)
        return [c for c in self.sensor_clusters(name) if cluster_in_scope(c, patterns)]

    def _primary(self, operation: Operation) -> str:
        if self._environments is not None and operation.environment in self._environments:
            return self._environments[operation.environment].primary
        return next((s for s, _ in self._backends), DEFAULT_SOURCE)

    def _member(self, operation: Operation, source: str) -> bool:
        if self._environments is None:
            return True
        env = self._environments.get(operation.environment)
        return env is not None and source in env.sources

    def _target(
        self, operation: Operation, source: str | None, cluster: str | None = None
    ) -> tuple[str, NetworkEvidenceBackend]:
        if self._environments is not None and operation.environment not in self._environments:
            raise ValueError(
                f"operation belongs to environment {operation.environment!r}, which is not "
                "configured on this instance"
            )
        primary = self._primary(operation)
        name = source or primary
        if not self._member(operation, name):
            raise ValueError(f"source {name!r} is not a member of the operation's environment")
        if name not in operation.scope.source_names(primary):
            raise ValueError(f"source {name!r} is not in the operation scope")
        if cluster is not None and not cluster_in_scope(
            cluster, operation.scope.patterns_for(name, primary)
        ):
            raise ValueError(
                f"cluster {cluster!r} is not in the operation scope for source {name!r}"
            )
        backend = self._backends.get((name, cluster))
        if backend is None:
            where = f"cluster {cluster!r} of source {name!r}" if cluster else f"source {name!r}"
            raise ValueError(
                f"no network-evidence backend (Arkime) is configured for {where}"
                + (" (no other Arkime is used instead)" if cluster else "")
            )
        return name, backend

    async def community_id_expression(
        self,
        operation: Operation | None = None,
        source: str | None = None,
        cluster: str | None = None,
    ) -> str | None:
        """Name of the backend's community-id search field, if it has one (discovered)."""
        backend = self.backend if operation is None else self._target(operation, source, cluster)[1]
        getter = getattr(backend, "community_id_expression", None)
        if getter is not None:
            result: str | None = await getter()
            return result
        fields = await backend.fields()
        return next((f for f in fields if f.lower().replace("_", "") == "communityid"), None)

    # ------------------------------------------------------------------ admission

    async def _admit(
        self,
        ctx: QueryContext,
        backend: NetworkEvidenceBackend,
        window: TimeRange,
        expression: str,
        requested: TimeRange | None = None,
    ) -> None:
        ctx.operation.require_writable()  # an archived operation is read-only: no new lookups
        scope = ctx.operation.scope
        try:
            if ctx.window is not None and requested is not None:
                check_time_range(requested, scope)  # the cut window below would hide a breach
                if requested.intersect(ctx.window) is None:
                    raise ScopeViolation(
                        "requested time range lies outside the mission time window "
                        f"({ctx.window.start.isoformat()} .. {ctx.window.end.isoformat()})"
                    )
            check_time_range(window, scope)
        except ScopeViolation as exc:
            raise _Rejected(QueryStatus.REJECTED_SCOPE, str(exc)) from exc
        if window.width > timedelta(days=scope.limits.max_window_days):
            raise _Rejected(QueryStatus.REJECTED_BUDGET, "time range too wide")
        async with self._sessions() as session:
            for column, value, limit in (
                (QueryLedgerRow.intent_id, ctx.intent_id, scope.limits.max_queries_per_intent),
                (QueryLedgerRow.mission_id, ctx.mission_id, scope.limits.max_queries_per_mission),
            ):
                if value is None:
                    continue
                used = await session.scalar(
                    select(func.count())
                    .select_from(QueryLedgerRow)
                    .where(column == value, QueryLedgerRow.status.in_(EXECUTED))
                )
                if (used or 0) >= limit:
                    raise _Rejected(QueryStatus.REJECTED_BUDGET, "query budget exhausted")
        try:
            known = await backend.fields()
        except BackendError as exc:
            raise _Rejected(QueryStatus.ERROR, str(exc)) from exc
        unknown = sorted({f for f in _EXPR_FIELD.findall(expression) if f not in known})
        if unknown:
            hints = []
            for name in unknown:
                close = difflib.get_close_matches(name, list(known), n=3, cutoff=0.5)
                hints.append(f"{name} (did you mean: {', '.join(close)})" if close else name)
            raise _Rejected(
                QueryStatus.REJECTED_VALIDATION, "unknown Arkime fields: " + "; ".join(hints)
            )

    def _resolve(
        self, ctx: QueryContext, source: str | None, cluster: str | None = None
    ) -> tuple[str, NetworkEvidenceBackend]:
        try:
            return self._target(ctx.operation, source, cluster)
        except ValueError as exc:
            raise _Rejected(QueryStatus.REJECTED_SCOPE, str(exc)) from exc

    def _scoped(self, ctx: QueryContext, expression: str) -> str:
        """Restrict to the sensors named in the operation scope, when it names any."""
        nodes = ctx.operation.scope.sensors
        if not nodes:
            return expression
        clause = " || ".join(f"node == {n}" for n in nodes)
        return f"({expression}) && ({clause})" if expression.strip() else clause

    def scoped(self, ctx: QueryContext, expression: str) -> str:
        """Expression restricted to the operation's sensors (for jobs run by the actuator)."""
        return self._scoped(ctx, expression)

    async def hunt_status(
        self,
        ctx: QueryContext,
        hunt_id: str | None = None,
        *,
        source: str | None = None,
        cluster: str | None = None,
    ) -> NetOutcome:
        """Read the state of Arkime packet-search jobs (one, or all); ledgered like a query."""
        text = f"hunt status: {hunt_id or 'all'}"
        try:
            name, backend = self._resolve(ctx, source, cluster)
        except _Rejected as rej:
            return await self._rejected(ctx, source, text, None, rej, cluster=cluster)
        getter = getattr(backend, "hunts", None)
        if getter is None:
            reason = "this network backend has no packet-search jobs"
            ledger_id, _ = await self._finish(
                ctx,
                text,
                None,
                QueryStatus.ERROR,
                reason,
                source=name,
                backend=backend,
                cluster=cluster,
            )
            return NetOutcome(status=QueryStatus.ERROR, ledger_id=ledger_id, reason=reason)
        try:
            hunts: list[dict[str, Any]] = await getter()
        except BackendError as exc:
            ledger_id, _ = await self._finish(
                ctx,
                text,
                None,
                QueryStatus.ERROR,
                str(exc),
                source=name,
                backend=backend,
                cluster=cluster,
            )
            return NetOutcome(status=QueryStatus.ERROR, ledger_id=ledger_id, reason=str(exc))
        if hunt_id:
            hunts = [h for h in hunts if h.get("id") == hunt_id]
        blob = json.dumps(hunts, sort_keys=True, default=str).encode()
        ledger_id, ref = await self._finish(
            ctx,
            text,
            None,
            QueryStatus.OK,
            None,
            blob=blob,
            hits=len(hunts),
            source=name,
            backend=backend,
            cluster=cluster,
        )
        return NetOutcome(status=QueryStatus.OK, ledger_id=ledger_id, hunts=hunts, evidence_ref=ref)

    async def _rejected(
        self,
        ctx: QueryContext,
        source: str | None,
        text: str,
        window: TimeRange | None,
        rej: _Rejected,
        backend: NetworkEvidenceBackend | None = None,
        *,
        cluster: str | None = None,
    ) -> NetOutcome:
        ledger_id, _ = await self._finish(
            ctx,
            text,
            window,
            rej.status,
            rej.reason,
            source=source or self._primary(ctx.operation),
            backend=backend,
            cluster=cluster,
        )
        return NetOutcome(status=rej.status, ledger_id=ledger_id, reason=rej.reason)

    async def _finish(
        self,
        ctx: QueryContext,
        text: str,
        window: TimeRange | None,
        status: QueryStatus,
        reason: str | None,
        duration_ms: int | None = None,
        *,
        blob: bytes | None = None,
        media_type: str = SESSIONS_MEDIA_TYPE,
        hits: int | None = None,
        source: str | None = None,
        backend: NetworkEvidenceBackend | None = None,
        cluster: str | None = None,
    ) -> tuple[uuid.UUID, str | None]:
        ledger_id = uuid.uuid4()
        classification = ctx.operation.classification
        async with self._sessions() as session, session.begin():
            ref = None
            if blob is not None:
                ref = await evidence.register(
                    session, self._store, blob, media_type=media_type, classification=classification
                )
            session.add(
                QueryLedgerRow(
                    id=ledger_id,
                    operation_id=ctx.operation.id,
                    mission_id=ctx.mission_id,
                    intent_id=ctx.intent_id,
                    actor=str(ctx.actor),
                    backend=backend.name if backend is not None else "none",
                    source=source,
                    # which Arkime instance was asked: `target` is otherwise unused on network rows
                    target=instance_label(cluster),
                    language="arkime",
                    query_text=text,
                    query_hash=query_hash(QueryLanguage.LUCENE, f"arkime\n{text}"),
                    time_from=window.start if window else None,
                    time_to=window.end if window else None,
                    duration_ms=duration_ms,
                    hit_count=hits,
                    status=status.value,
                    reject_reason=reason,
                    evidence_ref=ref,
                    classification=classification,
                )
            )
            audit.record(
                session,
                actor=ctx.actor,
                action="netquery.execute" if status is QueryStatus.OK else "netquery.blocked",
                outcome=status.value,
                object_ref=f"query_ledger:{ledger_id}",
                operation_id=ctx.operation.id,
                detail={"reason": reason} if reason else {},
            )
        return ledger_id, ref

    def _window(self, ctx: QueryContext, time_range: TimeRange | None) -> TimeRange:
        """The range a call covers: the requested one cut to the mission window. A request
        wholly outside the mission window falls back to the mission window here and is then
        refused by :meth:`_admit` (which sees the original request)."""
        scope = ctx.operation.scope
        requested = time_range or TimeRange(start=scope.time_from, end=scope.time_to)
        if ctx.window is None:
            return requested
        return requested.intersect(ctx.window) or ctx.window

    # ------------------------------------------------------------------ operations

    async def sessions(
        self,
        ctx: QueryContext,
        expression: str,
        *,
        time_range: TimeRange | None = None,
        fields: list[str] | None = None,
        limit: int = 50,
        source: str | None = None,
        cluster: str | None = None,
    ) -> NetOutcome:
        window = self._window(ctx, time_range)
        text = f"sessions: {expression or '(all)'}"
        try:
            name, backend = self._resolve(ctx, source, cluster)
        except _Rejected as rej:
            return await self._rejected(ctx, source, text, window, rej, cluster=cluster)
        try:
            await self._admit(ctx, backend, window, expression, time_range)
            known = await backend.fields()
            bad = [f for f in fields or [] if f not in known]
            if bad:
                raise _Rejected(QueryStatus.REJECTED_VALIDATION, f"unknown fields: {bad}")
        except _Rejected as rej:
            return await self._rejected(ctx, name, text, window, rej, backend, cluster=cluster)
        scoped = self._scoped(ctx, expression)
        started = time.monotonic()
        try:
            found = await backend.sessions(scoped, window, fields or [], min(limit, MAX_SESSIONS))
        except BackendError as exc:
            ledger_id, _ = await self._finish(
                ctx,
                text,
                window,
                QueryStatus.ERROR,
                str(exc),
                source=name,
                backend=backend,
                cluster=cluster,
            )
            return NetOutcome(status=QueryStatus.ERROR, ledger_id=ledger_id, reason=str(exc))
        took = int((time.monotonic() - started) * 1000)
        blob = json.dumps([s.model_dump() for s in found], sort_keys=True, default=str).encode()
        ledger_id, ref = await self._finish(
            ctx,
            text,
            window,
            QueryStatus.OK,
            None,
            took,
            blob=blob,
            hits=len(found),
            source=name,
            backend=backend,
            cluster=cluster,
        )
        return NetOutcome(
            status=QueryStatus.OK,
            ledger_id=ledger_id,
            sessions=found,
            evidence_ref=ref,
            deep_link=backend.deep_link(scoped, window),
        )

    async def unique(
        self,
        ctx: QueryContext,
        field: str,
        expression: str,
        *,
        time_range: TimeRange | None = None,
        limit: int = 30,
        source: str | None = None,
        cluster: str | None = None,
    ) -> NetOutcome:
        window = self._window(ctx, time_range)
        text = f"unique {field}: {expression or '(all)'}"
        try:
            name, backend = self._resolve(ctx, source, cluster)
        except _Rejected as rej:
            return await self._rejected(ctx, source, text, window, rej, cluster=cluster)
        try:
            await self._admit(
                ctx,
                backend,
                window,
                f"{expression} && {field} == x" if expression else f"{field} == x",
                time_range,
            )
        except _Rejected as rej:
            return await self._rejected(ctx, name, text, window, rej, backend, cluster=cluster)
        try:
            values = await backend.unique(field, self._scoped(ctx, expression), window, limit)
        except BackendError as exc:
            ledger_id, _ = await self._finish(
                ctx,
                text,
                window,
                QueryStatus.ERROR,
                str(exc),
                source=name,
                backend=backend,
                cluster=cluster,
            )
            return NetOutcome(status=QueryStatus.ERROR, ledger_id=ledger_id, reason=str(exc))
        blob = json.dumps([v.model_dump() for v in values], sort_keys=True).encode()
        ledger_id, ref = await self._finish(
            ctx,
            text,
            window,
            QueryStatus.OK,
            None,
            blob=blob,
            hits=len(values),
            source=name,
            backend=backend,
            cluster=cluster,
        )
        return NetOutcome(
            status=QueryStatus.OK, ledger_id=ledger_id, unique=values, evidence_ref=ref
        )

    async def _by_id(
        self,
        ctx: QueryContext,
        text: str,
        call: Callable[[NetworkEvidenceBackend], Awaitable[Any]],
        media_type: str,
        source: str | None,
        cluster: str | None = None,
    ) -> NetOutcome:
        try:
            name, backend = self._resolve(ctx, source, cluster)
        except _Rejected as rej:
            return await self._rejected(ctx, source, text, None, rej, cluster=cluster)
        try:
            await self._admit(ctx, backend, self._window(ctx, None), "")
        except _Rejected as rej:
            return await self._rejected(ctx, name, text, None, rej, backend, cluster=cluster)
        try:
            result = await call(backend)
        except BackendError as exc:
            ledger_id, _ = await self._finish(
                ctx,
                text,
                None,
                QueryStatus.ERROR,
                str(exc),
                source=name,
                backend=backend,
                cluster=cluster,
            )
            return NetOutcome(status=QueryStatus.ERROR, ledger_id=ledger_id, reason=str(exc))
        if isinstance(result, NetSession):
            scope = ctx.operation.scope
            first = result.fields.get("firstPacket")
            bounds = ctx.effective_window() or TimeRange(start=scope.time_from, end=scope.time_to)
            if isinstance(first, int | float) and not (
                bounds.start.timestamp() * 1000 <= first <= bounds.end.timestamp() * 1000
            ):
                reason = (
                    "session is outside the mission time window"
                    if ctx.window is not None
                    else "session is outside the operation time window"
                )
                ledger_id, _ = await self._finish(
                    ctx,
                    text,
                    None,
                    QueryStatus.REJECTED_SCOPE,
                    reason,
                    source=name,
                    backend=backend,
                    cluster=cluster,
                )
                return NetOutcome(
                    status=QueryStatus.REJECTED_SCOPE, ledger_id=ledger_id, reason=reason
                )
            blob = json.dumps([result.model_dump()], sort_keys=True, default=str).encode()
            ledger_id, ref = await self._finish(
                ctx,
                text,
                None,
                QueryStatus.OK,
                None,
                blob=blob,
                hits=1,
                source=name,
                backend=backend,
                cluster=cluster,
            )
            return NetOutcome(
                status=QueryStatus.OK, ledger_id=ledger_id, sessions=[result], evidence_ref=ref
            )
        ledger_id, ref = await self._finish(
            ctx,
            text,
            None,
            QueryStatus.OK,
            None,
            blob=result,
            media_type=media_type,
            hits=len(result),
            source=name,
            backend=backend,
            cluster=cluster,
        )
        return NetOutcome(
            status=QueryStatus.OK, ledger_id=ledger_id, payload=result, evidence_ref=ref
        )

    async def session_detail(
        self,
        ctx: QueryContext,
        node: str,
        session_id: str,
        *,
        source: str | None = None,
        cluster: str | None = None,
    ) -> NetOutcome:
        return await self._by_id(
            ctx,
            f"detail: {node}/{session_id}",
            lambda b: b.session_detail(node, session_id),
            SESSIONS_MEDIA_TYPE,
            source,
            cluster,
        )

    async def payload_preview(
        self,
        ctx: QueryContext,
        node: str,
        session_id: str,
        max_bytes: int = 2048,
        *,
        source: str | None = None,
        cluster: str | None = None,
    ) -> NetOutcome:
        return await self._by_id(
            ctx,
            f"payload: {node}/{session_id} max={max_bytes}",
            lambda b: b.payload_preview(node, session_id, min(max_bytes, 16_384)),
            PAYLOAD_MEDIA_TYPE,
            source,
            cluster,
        )

    async def export_pcap(
        self,
        ctx: QueryContext,
        node: str,
        session_ids: list[str],
        max_bytes: int = 20_000_000,
        *,
        source: str | None = None,
        cluster: str | None = None,
    ) -> NetOutcome:
        """Export PCAP for sessions into the evidence store (never into an LLM context)."""
        return await self._by_id(
            ctx,
            f"pcap: {node}/{','.join(session_ids)}",
            lambda b: b.export_pcap(node, session_ids, max_bytes),
            PCAP_MEDIA_TYPE,
            source,
            cluster,
        )
