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
from ogar.db.models import QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.domain.models import QueryContext, TimeRange
from ogar.evidence import store as evidence
from ogar.guard.scope import ScopeViolation, check_time_range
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


class NetworkService:
    def __init__(
        self,
        sessions: SessionFactory,
        backend: NetworkEvidenceBackend,
        store: evidence.EvidenceStore,
    ) -> None:
        self._sessions = sessions
        self._backend = backend
        self._store = store

    @property
    def backend(self) -> NetworkEvidenceBackend:
        return self._backend

    async def community_id_expression(self) -> str | None:
        """Name of the backend's community-id search field, if it has one (discovered)."""
        getter = getattr(self._backend, "community_id_expression", None)
        if getter is not None:
            result: str | None = await getter()
            return result
        fields = await self._backend.fields()
        return next((f for f in fields if f.lower().replace("_", "") == "communityid"), None)

    # ------------------------------------------------------------------ admission

    async def _admit(self, ctx: QueryContext, window: TimeRange, expression: str) -> None:
        scope = ctx.operation.scope
        try:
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
            known = await self._backend.fields()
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

    async def hunt_status(self, ctx: QueryContext, hunt_id: str | None = None) -> NetOutcome:
        """Read the state of Arkime packet-search jobs (one, or all); ledgered like a query."""
        text = f"hunt status: {hunt_id or 'all'}"
        getter = getattr(self._backend, "hunts", None)
        if getter is None:
            reason = "this network backend has no packet-search jobs"
            ledger_id, _ = await self._finish(ctx, text, None, QueryStatus.ERROR, reason)
            return NetOutcome(status=QueryStatus.ERROR, ledger_id=ledger_id, reason=reason)
        try:
            hunts: list[dict[str, Any]] = await getter()
        except BackendError as exc:
            ledger_id, _ = await self._finish(ctx, text, None, QueryStatus.ERROR, str(exc))
            return NetOutcome(status=QueryStatus.ERROR, ledger_id=ledger_id, reason=str(exc))
        if hunt_id:
            hunts = [h for h in hunts if h.get("id") == hunt_id]
        blob = json.dumps(hunts, sort_keys=True, default=str).encode()
        ledger_id, ref = await self._finish(
            ctx, text, None, QueryStatus.OK, None, blob=blob, hits=len(hunts)
        )
        return NetOutcome(status=QueryStatus.OK, ledger_id=ledger_id, hunts=hunts, evidence_ref=ref)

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
                    backend=self._backend.name,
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
        scope = ctx.operation.scope
        return time_range or TimeRange(start=scope.time_from, end=scope.time_to)

    # ------------------------------------------------------------------ operations

    async def sessions(
        self,
        ctx: QueryContext,
        expression: str,
        *,
        time_range: TimeRange | None = None,
        fields: list[str] | None = None,
        limit: int = 50,
    ) -> NetOutcome:
        window = self._window(ctx, time_range)
        text = f"sessions: {expression or '(all)'}"
        try:
            await self._admit(ctx, window, expression)
            known = await self._backend.fields()
            bad = [f for f in fields or [] if f not in known]
            if bad:
                raise _Rejected(QueryStatus.REJECTED_VALIDATION, f"unknown fields: {bad}")
        except _Rejected as rej:
            ledger_id, _ = await self._finish(ctx, text, window, rej.status, rej.reason)
            return NetOutcome(status=rej.status, ledger_id=ledger_id, reason=rej.reason)
        scoped = self._scoped(ctx, expression)
        started = time.monotonic()
        try:
            found = await self._backend.sessions(
                scoped, window, fields or [], min(limit, MAX_SESSIONS)
            )
        except BackendError as exc:
            ledger_id, _ = await self._finish(ctx, text, window, QueryStatus.ERROR, str(exc))
            return NetOutcome(status=QueryStatus.ERROR, ledger_id=ledger_id, reason=str(exc))
        took = int((time.monotonic() - started) * 1000)
        blob = json.dumps([s.model_dump() for s in found], sort_keys=True, default=str).encode()
        ledger_id, ref = await self._finish(
            ctx, text, window, QueryStatus.OK, None, took, blob=blob, hits=len(found)
        )
        return NetOutcome(
            status=QueryStatus.OK,
            ledger_id=ledger_id,
            sessions=found,
            evidence_ref=ref,
            deep_link=self._backend.deep_link(scoped, window),
        )

    async def unique(
        self,
        ctx: QueryContext,
        field: str,
        expression: str,
        *,
        time_range: TimeRange | None = None,
        limit: int = 30,
    ) -> NetOutcome:
        window = self._window(ctx, time_range)
        text = f"unique {field}: {expression or '(all)'}"
        try:
            await self._admit(
                ctx, window, f"{expression} && {field} == x" if expression else f"{field} == x"
            )
        except _Rejected as rej:
            ledger_id, _ = await self._finish(ctx, text, window, rej.status, rej.reason)
            return NetOutcome(status=rej.status, ledger_id=ledger_id, reason=rej.reason)
        try:
            values = await self._backend.unique(field, self._scoped(ctx, expression), window, limit)
        except BackendError as exc:
            ledger_id, _ = await self._finish(ctx, text, window, QueryStatus.ERROR, str(exc))
            return NetOutcome(status=QueryStatus.ERROR, ledger_id=ledger_id, reason=str(exc))
        blob = json.dumps([v.model_dump() for v in values], sort_keys=True).encode()
        ledger_id, ref = await self._finish(
            ctx, text, window, QueryStatus.OK, None, blob=blob, hits=len(values)
        )
        return NetOutcome(
            status=QueryStatus.OK, ledger_id=ledger_id, unique=values, evidence_ref=ref
        )

    async def _by_id(self, ctx: QueryContext, text: str, call: Any, media_type: str) -> NetOutcome:
        try:
            await self._admit(ctx, self._window(ctx, None), "")
        except _Rejected as rej:
            ledger_id, _ = await self._finish(ctx, text, None, rej.status, rej.reason)
            return NetOutcome(status=rej.status, ledger_id=ledger_id, reason=rej.reason)
        try:
            result = await call()
        except BackendError as exc:
            ledger_id, _ = await self._finish(ctx, text, None, QueryStatus.ERROR, str(exc))
            return NetOutcome(status=QueryStatus.ERROR, ledger_id=ledger_id, reason=str(exc))
        if isinstance(result, NetSession):
            scope = ctx.operation.scope
            first = result.fields.get("firstPacket")
            if isinstance(first, int | float) and not (
                scope.time_from.timestamp() * 1000 <= first <= scope.time_to.timestamp() * 1000
            ):
                reason = "session is outside the operation time window"
                ledger_id, _ = await self._finish(
                    ctx, text, None, QueryStatus.REJECTED_SCOPE, reason
                )
                return NetOutcome(
                    status=QueryStatus.REJECTED_SCOPE, ledger_id=ledger_id, reason=reason
                )
            blob = json.dumps([result.model_dump()], sort_keys=True, default=str).encode()
            ledger_id, ref = await self._finish(
                ctx, text, None, QueryStatus.OK, None, blob=blob, hits=1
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
        )
        return NetOutcome(
            status=QueryStatus.OK, ledger_id=ledger_id, payload=result, evidence_ref=ref
        )

    async def session_detail(self, ctx: QueryContext, node: str, session_id: str) -> NetOutcome:
        return await self._by_id(
            ctx,
            f"detail: {node}/{session_id}",
            lambda: self._backend.session_detail(node, session_id),
            SESSIONS_MEDIA_TYPE,
        )

    async def payload_preview(
        self, ctx: QueryContext, node: str, session_id: str, max_bytes: int = 2048
    ) -> NetOutcome:
        return await self._by_id(
            ctx,
            f"payload: {node}/{session_id} max={max_bytes}",
            lambda: self._backend.payload_preview(node, session_id, min(max_bytes, 16_384)),
            PAYLOAD_MEDIA_TYPE,
        )

    async def export_pcap(
        self, ctx: QueryContext, node: str, session_ids: list[str], max_bytes: int = 20_000_000
    ) -> NetOutcome:
        """Export PCAP for sessions into the evidence store (never into an LLM context)."""
        return await self._by_id(
            ctx,
            f"pcap: {node}/{','.join(session_ids)}",
            lambda: self._backend.export_pcap(node, session_ids, max_bytes),
            PCAP_MEDIA_TYPE,
        )
