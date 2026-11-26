"""The guard pipeline. ``QueryService.run`` is the only sanctioned path to a SIEM backend.

Order is fixed: policy -> scope -> budget -> field pre-check -> dry-run -> execute ->
evidence -> summary. Every attempt, accepted or not, leaves one ``query_ledger`` row and one
``audit_log`` row.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import time
import uuid
from datetime import timedelta
from enum import StrEnum
from typing import Any

from pydantic import BaseModel
from sqlalchemy import func, select

from ogar.audit import log as audit
from ogar.backends.base import (
    BackendError,
    Capabilities,
    FieldInfo,
    QueryLanguage,
    QueryRequest,
    QueryResult,
    RemoteClusterInfo,
    SiemBackend,
)
from ogar.db.models import QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.domain.models import QueryContext, TimeRange
from ogar.evidence import store as evidence
from ogar.evidence.summary import ResultSummary, summarize
from ogar.guard import esql_inspect, ppl_inspect
from ogar.guard.hints import repair_hint
from ogar.guard.policy import PolicyViolation, check_esql_policy
from ogar.guard.scope import ScopeViolation, check_targets, check_time_range, cluster_in_scope

FIELD_CACHE_TTL_S = 300.0
REMOTE_CACHE_TTL_S = 60.0
RESULT_MEDIA_TYPE = "application/vnd.ogar.query-result+json"


class QueryStatus(StrEnum):
    OK = "ok"
    REJECTED_POLICY = "rejected_denylist"
    REJECTED_SCOPE = "rejected_scope"
    REJECTED_VALIDATION = "rejected_validation"
    REJECTED_BUDGET = "rejected_budget"
    ERROR = "error"


EXECUTED = (QueryStatus.OK.value, QueryStatus.ERROR.value)


_AUDIT_ACTION = {QueryStatus.OK: "query.execute", QueryStatus.ERROR: "query.error"}


class QueryOutcome(BaseModel):
    status: QueryStatus
    ledger_id: uuid.UUID
    reason: str | None = None
    summary: ResultSummary | None = None
    evidence_ref: str | None = None
    deep_link: str | None = None
    duration_ms: int | None = None
    #: presentation-only repair hint for rejected queries; never stored in the ledger
    hint: str | None = None
    #: aliases of remote clusters that did not answer fully (status stays ok: data did come
    #: back, but absence of hits proves nothing for these clusters)
    incomplete: list[str] = []

    @property
    def ok(self) -> bool:
        return self.status is QueryStatus.OK


class _Rejected(Exception):
    def __init__(self, status: QueryStatus, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


def query_hash(language: QueryLanguage, text: str) -> str:
    """Program-computed identity of a query: language + whitespace-normalised text."""
    normalised = " ".join(text.split())
    return hashlib.sha256(f"{language.value}\n{normalised}".encode()).hexdigest()


def serialize_result(result: QueryResult) -> bytes:
    payload = {
        "columns": [c.model_dump() for c in result.columns],
        "rows": result.rows,
        "truncated": result.truncated,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()


class QueryService:
    def __init__(
        self,
        sessions: SessionFactory,
        backend: SiemBackend,
        store: evidence.EvidenceStore,
        environment: str = "default",
    ) -> None:
        self._environment = environment
        self._sessions = sessions
        self._backend = backend
        self._store = store
        self._field_cache: dict[tuple[str, ...], tuple[float, dict[str, FieldInfo]]] = {}
        self._remote_cache: tuple[float, list[RemoteClusterInfo]] | None = None

    async def run(
        self,
        ctx: QueryContext,
        *,
        language: QueryLanguage,
        text: str,
        time_range: TimeRange | None = None,
        target: str | None = None,
        max_rows: int | None = None,
        analytic: bool = False,
    ) -> QueryOutcome:
        """Run one query. ``analytic=True`` raises the row cap for deterministic primitives."""
        scope = ctx.operation.scope
        limits = scope.limits
        window = time_range or TimeRange(start=scope.time_from, end=scope.time_to)
        try:
            request, targets = await self._admit(
                ctx, language, text, window, target, max_rows, analytic
            )
        except _Rejected as rej:
            reason = rej.reason
            if rej.status is QueryStatus.ERROR:
                reason += await self._unreachable_note(self._targets_of(language, text, target))
            return await self._finish(ctx, language, text, window, target, rej.status, reason)

        started = time.monotonic()
        try:
            result = await self._backend.execute(request)
        except BackendError as exc:
            took = int((time.monotonic() - started) * 1000)
            reason = str(exc) + await self._unreachable_note(targets)
            return await self._finish(
                ctx, language, request.text, window, target, QueryStatus.ERROR, reason, took
            )
        took = int((time.monotonic() - started) * 1000)
        incomplete = await self._incomplete_clusters(result, targets)
        return await self._finish(
            ctx,
            language,
            request.text,
            window,
            target,
            QueryStatus.OK,
            None,
            took,
            result=result,
            summary=summarize(result, limits.sample_size),
            deep_link=self._backend.deep_link(request),
            incomplete=incomplete,
        )

    # ------------------------------------------------------------------ cross-cluster state

    async def _remote_state(self) -> list[RemoteClusterInfo]:
        """Remote clusters of the source, cached for REMOTE_CACHE_TTL_S. Never raises: when the
        source cannot say, the answer is "unknown" (empty), not a failed query."""
        now = time.monotonic()
        if self._remote_cache and now - self._remote_cache[0] < REMOTE_CACHE_TTL_S:
            return self._remote_cache[1]
        try:
            remotes = await self._backend.remote_clusters()
        except BackendError:
            return []
        self._remote_cache = (now, remotes)
        return remotes

    @staticmethod
    def _targets_of(language: QueryLanguage, text: str, target: str | None) -> list[str]:
        """Index targets of a query, best effort (used only for error annotation)."""
        try:
            if language is QueryLanguage.ESQL:
                return esql_inspect.inspect(text).targets
            if language is QueryLanguage.PPL:
                return ppl_inspect.inspect(text).targets
        except (esql_inspect.EsqlSyntaxError, PolicyViolation):
            return []
        return [t.strip() for t in (target or "").split(",") if t.strip()]

    async def _incomplete_clusters(self, result: QueryResult, targets: list[str]) -> list[str]:
        """Clusters that did not answer fully: anything the response reports as not successful,
        plus targeted remotes that the source reports as disconnected but the response does not
        mention at all (cross-cluster search drops them silently)."""
        if not any(":" in t for t in targets):
            return []
        reported = {c.alias: c.status for c in result.clusters}
        out = {alias for alias, status in reported.items() if status != "successful"}
        for remote in await self._remote_state():
            if (
                not remote.connected
                and remote.alias not in reported
                and cluster_in_scope(remote.alias, targets)
            ):
                out.add(remote.alias)
        return sorted(out)

    async def _unreachable_note(self, targets: list[str]) -> str:
        """Suffix naming targeted remote clusters that are disconnected, for error reasons."""
        if not any(":" in t for t in targets):
            return ""
        down = sorted(
            r.alias
            for r in await self._remote_state()
            if not r.connected and cluster_in_scope(r.alias, targets)
        )
        return f" [cluster(s) not connected: {', '.join(down)}]" if down else ""

    # ------------------------------------------------------------------ admission

    async def _admit(
        self,
        ctx: QueryContext,
        language: QueryLanguage,
        text: str,
        window: TimeRange,
        target: str | None,
        max_rows: int | None,
        analytic: bool = False,
    ) -> tuple[QueryRequest, list[str]]:
        scope = ctx.operation.scope
        limits = scope.limits
        if ctx.operation.environment != self._environment:
            raise _Rejected(
                QueryStatus.REJECTED_SCOPE,
                f"operation belongs to environment {ctx.operation.environment!r}, this instance "
                f"is connected to {self._environment!r}",
            )
        caps = await self._backend.capabilities()
        if language not in caps.languages:
            raise _Rejected(
                QueryStatus.REJECTED_VALIDATION,
                f"backend {caps.backend} does not support {language.value}",
            )

        referenced: set[str] = set()
        if language is QueryLanguage.ESQL:
            if target is not None:
                raise _Rejected(
                    QueryStatus.REJECTED_VALIDATION, "ES|QL names its indices in FROM, not target"
                )
            try:
                info = esql_inspect.inspect(text)
                check_esql_policy(info)
            except esql_inspect.EsqlSyntaxError as exc:
                raise _Rejected(QueryStatus.REJECTED_VALIDATION, f"syntax: {exc}") from exc
            except PolicyViolation as exc:
                raise _Rejected(QueryStatus.REJECTED_POLICY, str(exc)) from exc
            targets = info.targets
            referenced = info.referenced_fields
        elif language is QueryLanguage.PPL:
            try:
                targets = ppl_inspect.inspect(text).targets
            except esql_inspect.EsqlSyntaxError as exc:
                raise _Rejected(QueryStatus.REJECTED_VALIDATION, f"syntax: {exc}") from exc
            except PolicyViolation as exc:
                raise _Rejected(QueryStatus.REJECTED_POLICY, str(exc)) from exc
        else:
            targets = [t.strip() for t in (target or "").split(",") if t.strip()]

        try:
            check_targets(targets, scope)
            check_time_range(window, scope)
        except ScopeViolation as exc:
            raise _Rejected(QueryStatus.REJECTED_SCOPE, str(exc)) from exc

        if window.width > timedelta(days=limits.max_window_days):
            raise _Rejected(
                QueryStatus.REJECTED_BUDGET,
                f"time range wider than {limits.max_window_days} days; narrow it",
            )
        await self._check_budget(ctx)

        cap = limits.max_rows_analytics if analytic else limits.max_rows
        request = QueryRequest(
            language=language,
            text=text,
            time_range=window,
            target=",".join(targets)
            if language not in (QueryLanguage.ESQL, QueryLanguage.PPL)
            else None,
            max_rows=min(max_rows or cap, cap),
            timeout_s=limits.timeout_s,
        )

        unknown: list[str] = []
        known: dict[str, FieldInfo] = {}
        if referenced:
            known = await self._fields([t for t in targets if not t.startswith("-")])
            unknown = sorted(f for f in referenced if f not in known)
        hint = self._suggest(unknown, known) if unknown else ""
        if caps.dry_run:
            try:
                verdict = await self._backend.validate(request)
            except BackendError as exc:
                raise _Rejected(QueryStatus.ERROR, f"dry-run failed: {exc}") from exc
            if not verdict.ok:
                raise _Rejected(
                    QueryStatus.REJECTED_VALIDATION, f"{verdict.error or 'invalid query'}{hint}"
                )
        elif unknown:
            raise _Rejected(QueryStatus.REJECTED_VALIDATION, f"unknown fields{hint}")
        return request, targets

    async def _fields(self, targets: list[str]) -> dict[str, FieldInfo]:
        key = tuple(sorted(targets))
        cached = self._field_cache.get(key)
        if cached and time.monotonic() - cached[0] < FIELD_CACHE_TTL_S:
            return cached[1]
        try:
            fields = await self._backend.field_caps(list(key))
        except BackendError as exc:
            raise _Rejected(QueryStatus.ERROR, f"field_caps failed: {exc}") from exc
        self._field_cache[key] = (time.monotonic(), fields)
        return fields

    @staticmethod
    def _suggest(unknown: list[str], known: dict[str, FieldInfo]) -> str:
        parts = []
        for name in unknown:
            close = difflib.get_close_matches(name, list(known), n=3, cutoff=0.6)
            parts.append(f"{name} (did you mean: {', '.join(close)})" if close else name)
        return " | fields not present in scope: " + "; ".join(parts)

    async def _check_budget(self, ctx: QueryContext) -> None:
        limits = ctx.operation.scope.limits
        checks = (
            (QueryLedgerRow.intent_id, ctx.intent_id, limits.max_queries_per_intent, "intent"),
            (QueryLedgerRow.mission_id, ctx.mission_id, limits.max_queries_per_mission, "mission"),
        )
        async with self._sessions() as session:
            for column, value, limit, label in checks:
                if value is None:
                    continue
                used = await session.scalar(
                    select(func.count())
                    .select_from(QueryLedgerRow)
                    .where(column == value, QueryLedgerRow.status.in_(EXECUTED))
                )
                if (used or 0) >= limit:
                    raise _Rejected(
                        QueryStatus.REJECTED_BUDGET,
                        f"query budget for this {label} is exhausted ({limit})",
                    )

    # ------------------------------------------------------------------ bookkeeping

    async def _finish(
        self,
        ctx: QueryContext,
        language: QueryLanguage,
        text: str,
        window: TimeRange,
        target: str | None,
        status: QueryStatus,
        reason: str | None,
        duration_ms: int | None = None,
        *,
        result: QueryResult | None = None,
        summary: ResultSummary | None = None,
        deep_link: str | None = None,
        incomplete: list[str] | None = None,
    ) -> QueryOutcome:
        caps = await self._backend.capabilities()
        ledger_id = uuid.uuid4()
        classification = ctx.operation.classification
        async with self._sessions() as session, session.begin():
            evidence_ref = None
            if result is not None:
                evidence_ref = await evidence.register(
                    session,
                    self._store,
                    serialize_result(result),
                    media_type=RESULT_MEDIA_TYPE,
                    classification=classification,
                )
            session.add(
                QueryLedgerRow(
                    id=ledger_id,
                    operation_id=ctx.operation.id,
                    mission_id=ctx.mission_id,
                    intent_id=ctx.intent_id,
                    actor=str(ctx.actor),
                    backend=caps.backend,
                    language=language.value,
                    query_text=text,
                    query_hash=query_hash(language, text),
                    time_from=window.start,
                    time_to=window.end,
                    target=target,
                    duration_ms=duration_ms,
                    hit_count=len(result.rows) if result is not None else None,
                    status=status.value,
                    reject_reason=reason,
                    evidence_ref=evidence_ref,
                    **({"incomplete_clusters": incomplete} if incomplete else {}),
                    classification=classification,
                )
            )
            audit.record(
                session,
                actor=ctx.actor,
                action=_AUDIT_ACTION.get(status, "query.blocked"),
                outcome=status.value,
                object_ref=f"query_ledger:{ledger_id}",
                operation_id=ctx.operation.id,
                detail=({"reason": reason} if reason else {})
                | ({"incomplete_clusters": incomplete} if incomplete else {}),
            )
        return QueryOutcome(
            status=status,
            ledger_id=ledger_id,
            reason=reason,
            summary=summary,
            evidence_ref=evidence_ref,
            deep_link=deep_link,
            duration_ms=duration_ms,
            incomplete=incomplete or [],
            hint=repair_hint(language.value, status.value, reason) if reason else None,
        )

    def load_rows(self, evidence_ref: str) -> tuple[list[str], list[list[Any]]]:
        """Raw rows of a stored result, for deterministic analytics only (never for prompts)."""
        payload = json.loads(self._store.get(evidence_ref))
        return [c["name"] for c in payload["columns"]], payload["rows"]

    async def known_fields(self, targets: list[str]) -> dict[str, FieldInfo]:
        return await self._fields(targets)

    async def backend_capabilities(self) -> Capabilities:
        return await self._backend.capabilities()

    def deep_link_for(self, request: QueryRequest) -> str | None:
        return self._backend.deep_link(request)

    @property
    def store(self) -> evidence.EvidenceStore:
        return self._store

    def load_blob(self, evidence_ref: str) -> bytes:
        """Raw evidence bytes (PCAP replay, artefact export). Never for prompts."""
        return self._store.get(evidence_ref)
