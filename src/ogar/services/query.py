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
from collections.abc import Mapping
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
from ogar.backends.warnings import WarningCode, rows_may_be_missing
from ogar.backends.warnings import classify as classify_warning
from ogar.config import DEFAULT_SOURCE, ResolvedEnvironment
from ogar.db.models import QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.domain.models import Operation, QueryContext, TimeRange
from ogar.evidence import store as evidence
from ogar.evidence.summary import ResultSummary, summarize
from ogar.guard import dsl_inspect, esql_inspect, ppl_inspect
from ogar.guard.hints import repair_hint
from ogar.guard.multi_value import fields_in_expression
from ogar.guard.policy import (
    PolicyViolation,
    SuspectQuery,
    check_esql_pitfalls,
    check_esql_policy,
)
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
    #: warnings the SIEM attached to the answer (bounded, deduplicated)
    warnings: list[str] = []
    #: the SIEM said it skipped rows while evaluating the query: "no rows" proves nothing
    rows_may_be_missing: bool = False

    @property
    def ok(self) -> bool:
        return self.status is QueryStatus.OK


class SourceError(ValueError):
    """The operation's environment or the requested source cannot be used on this instance."""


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
    """Guard in front of the SIEM backends of one instance: one backend per configured source.

    A query goes to exactly one source; results of two connections are never merged
    (ADR-013). ``source=None`` means the primary source of the operation's environment.
    """

    def __init__(
        self,
        sessions: SessionFactory,
        backends: SiemBackend | Mapping[str, SiemBackend],
        store: evidence.EvidenceStore,
        environment: str = "default",
        *,
        environments: Mapping[str, ResolvedEnvironment] | None = None,
    ) -> None:
        self._sessions = sessions
        self._backends: dict[str, SiemBackend] = (
            dict(backends) if isinstance(backends, Mapping) else {DEFAULT_SOURCE: backends}
        )
        names = tuple(self._backends)
        self._environments: dict[str, ResolvedEnvironment] = (
            dict(environments)
            if environments is not None
            else {
                environment: ResolvedEnvironment(
                    environment, names, DEFAULT_SOURCE if DEFAULT_SOURCE in names else names[0]
                )
            }
        )
        self._store = store
        self._field_cache: dict[
            tuple[str, tuple[str, ...]], tuple[float, dict[str, FieldInfo]]
        ] = {}
        self._remote_cache: dict[str, tuple[float, list[RemoteClusterInfo]]] = {}
        #: per source: fields the SIEM reported as dropping rows in a comparison (multi-valued
        #: in practice); the guard refuses comparisons on them from then on. In memory only.
        self._learned_multi_valued: dict[str, set[str]] = {}

    # ------------------------------------------------------------------ sources

    @property
    def environments(self) -> dict[str, ResolvedEnvironment]:
        return self._environments

    def environment_of(self, operation: Operation) -> ResolvedEnvironment:
        env = self._environments.get(operation.environment)
        if env is None:
            raise SourceError(
                f"operation belongs to environment {operation.environment!r}, which is not "
                f"configured on this instance (configured: {', '.join(sorted(self._environments))})"
            )
        return env

    def resolve(self, operation: Operation, source: str | None = None) -> str:
        """Name of the source a call for ``operation`` goes to; raises :class:`SourceError`."""
        env = self.environment_of(operation)
        name = source or env.primary
        if name not in env.sources:
            raise SourceError(
                f"source {name!r} is not a member of environment {env.name!r} "
                f"(members: {', '.join(env.sources)})"
            )
        if name not in self._backends:
            raise SourceError(f"source {name!r} has no backend on this instance")
        return name

    def sources_for(self, operation: Operation) -> list[str]:
        """Sources the operation scope covers and this instance can reach, primary first."""
        env = self.environment_of(operation)
        covered = operation.scope.source_names(env.primary)
        return [s for s in covered if s in env.sources and s in self._backends]

    def unreachable_sources(self, operation: Operation) -> dict[str, str]:
        """Sources the operation scope names that :meth:`sources_for` leaves out, with the
        reason. For callers that must report a source they could not ask."""
        env = self.environment_of(operation)
        out: dict[str, str] = {}
        for name in operation.scope.source_names(env.primary):
            if name not in env.sources:
                out[name] = f"not a member of environment {env.name!r}"
            elif name not in self._backends:
                out[name] = "no backend on this instance"
        return out

    def backends(self) -> list[SiemBackend]:
        return list(self._backends.values())

    def replace_backends(
        self, backends: Mapping[str, SiemBackend], environments: Mapping[str, ResolvedEnvironment]
    ) -> list[SiemBackend]:
        """Swap the connections after sources changed (ADR-020); returns the old backends for
        the caller to close. Caches keyed by source are dropped: a source may point elsewhere."""
        old = list(self._backends.values())
        self._backends = dict(backends)
        self._environments = dict(environments)
        self._field_cache.clear()
        self._remote_cache.clear()
        self._learned_multi_valued.clear()
        return old

    def primary_of(self, operation: Operation) -> str:
        """Primary source of the operation's environment (the default when unconfigured)."""
        env = self._environments.get(operation.environment)
        return env.primary if env is not None else next(iter(self._backends))

    def targets_for(
        self, operation: Operation, source: str | None = None, *, include_alerts: bool = False
    ) -> list[str]:
        """Scope index patterns of one source (what FROM may name there).

        Event targets by default: SIEM alert indices hold copies of events, so reading them
        next to the event indices would double-count. ``include_alerts=True`` returns the whole
        scope of the source (the alert queue and discovery of alert fields need it)."""
        primary = self.primary_of(operation)
        name = source or primary
        scope = operation.scope
        patterns = (
            scope.patterns_for(name, primary)
            if include_alerts
            else scope.event_patterns_for(name, primary)
        )
        if not patterns:
            if scope.patterns_for(name, primary):
                raise SourceError(
                    f"source {name!r} has only alert indices in the operation scope "
                    f"({', '.join(scope.patterns_for(name, primary))}); there are no event "
                    "indices to query"
                )
            raise SourceError(f"the operation scope has no index patterns for source {name!r}")
        return patterns

    def alert_targets_for(self, operation: Operation, source: str | None = None) -> list[str]:
        """Alert-index patterns of the scope on one source (empty when it has none)."""
        primary = self.primary_of(operation)
        return operation.scope.alert_patterns_for(source or primary, primary)

    async def source_infos(self, operation: Operation) -> list[dict[str, Any]]:
        """Name, backend kind and primary flag of the operation's sources (never URLs or keys)."""
        primary = self.primary_of(operation)
        try:
            names = self.sources_for(operation)
        except SourceError:
            return []
        return [
            {
                "name": n,
                "kind": (await self._backends[n].capabilities()).backend,
                "primary": n == primary,
            }
            for n in names
        ]

    def backend_of(self, source: str) -> SiemBackend:
        return self._backends[source]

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
        source: str | None = None,
    ) -> QueryOutcome:
        """Run one query. ``analytic=True`` raises the row cap for deterministic primitives."""
        ctx.operation.require_writable()  # every query writes a ledger row: not on an archived one
        scope = ctx.operation.scope
        limits = scope.limits
        window = time_range or TimeRange(start=scope.time_from, end=scope.time_to)
        if ctx.window is not None:
            # mission window: imposed here, on every query of the mission, whatever asked
            try:
                check_time_range(window, scope)
                bounded = ctx.effective_window(window)
            except ScopeViolation as exc:
                return await self._finish(
                    ctx,
                    source,
                    language,
                    text,
                    window,
                    target,
                    QueryStatus.REJECTED_SCOPE,
                    str(exc),
                )
            if bounded is None:
                return await self._finish(
                    ctx,
                    source,
                    language,
                    text,
                    ctx.window,
                    target,
                    QueryStatus.REJECTED_SCOPE,
                    "requested time range lies outside the mission time window "
                    f"({ctx.window.start.isoformat()} .. {ctx.window.end.isoformat()})",
                )
            window = bounded
        try:
            name = self.resolve(ctx.operation, source)
        except SourceError as exc:
            return await self._finish(
                ctx, source, language, text, window, target, QueryStatus.REJECTED_SCOPE, str(exc)
            )
        backend = self._backends[name]
        try:
            request, targets = await self._admit(
                ctx, name, language, text, window, target, max_rows, analytic
            )
        except _Rejected as rej:
            reason = rej.reason
            if rej.status is QueryStatus.ERROR:
                reason += await self._unreachable_note(
                    name, self._targets_of(language, text, target)
                )
            return await self._finish(ctx, name, language, text, window, target, rej.status, reason)

        started = time.monotonic()
        try:
            result = await backend.execute(request)
        except BackendError as exc:
            took = int((time.monotonic() - started) * 1000)
            reason = str(exc) + await self._unreachable_note(name, targets)
            return await self._finish(
                ctx, name, language, request.text, window, target, QueryStatus.ERROR, reason, took
            )
        took = int((time.monotonic() - started) * 1000)
        incomplete = await self._incomplete_clusters(name, result, targets)
        self._learn_multi_valued(name, result.warnings)
        return await self._finish(
            ctx,
            name,
            language,
            request.text,
            window,
            target,
            QueryStatus.OK,
            None,
            took,
            result=result,
            summary=summarize(result, limits.sample_size),
            deep_link=backend.deep_link(request),
            incomplete=incomplete,
            warnings=result.warnings,
        )

    def _learn_multi_valued(self, source: str, warnings: list[str]) -> None:
        """Remember the fields a ``rows_dropped`` warning names, for the guard (per source)."""
        for text in warnings:
            hit = classify_warning(text)
            if hit is not None and hit.code is WarningCode.ROWS_DROPPED and hit.expr:
                found = fields_in_expression(hit.expr)
                if found:
                    self._learned_multi_valued.setdefault(source, set()).update(found)

    # ------------------------------------------------------------------ cross-cluster state

    async def _remote_state(self, source: str) -> list[RemoteClusterInfo]:
        """Remote clusters of the source, cached for REMOTE_CACHE_TTL_S. Never raises: when the
        source cannot say, the answer is "unknown" (empty), not a failed query."""
        now = time.monotonic()
        cached = self._remote_cache.get(source)
        if cached and now - cached[0] < REMOTE_CACHE_TTL_S:
            return cached[1]
        try:
            remotes = await self._backends[source].remote_clusters()
        except BackendError:
            return []
        self._remote_cache[source] = (now, remotes)
        return remotes

    async def remote_clusters(self, source: str) -> list[RemoteClusterInfo]:
        """Remote clusters one source reports (cached; empty when it cannot say)."""
        return await self._remote_state(source)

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

    async def _incomplete_clusters(
        self, source: str, result: QueryResult, targets: list[str]
    ) -> list[str]:
        """Clusters that did not answer fully: anything the response reports as not successful,
        plus targeted remotes that the source reports as disconnected but the response does not
        mention at all (cross-cluster search drops them silently)."""
        if not any(":" in t for t in targets):
            return []
        reported = {c.alias: c.status for c in result.clusters}
        out = {alias for alias, status in reported.items() if status != "successful"}
        for remote in await self._remote_state(source):
            if (
                not remote.connected
                and remote.alias not in reported
                and cluster_in_scope(remote.alias, targets)
            ):
                out.add(remote.alias)
        return sorted(out)

    async def _unreachable_note(self, source: str, targets: list[str]) -> str:
        """Suffix naming targeted remote clusters that are disconnected, for error reasons."""
        if not any(":" in t for t in targets):
            return ""
        down = sorted(
            r.alias
            for r in await self._remote_state(source)
            if not r.connected and cluster_in_scope(r.alias, targets)
        )
        return f" [cluster(s) not connected: {', '.join(down)}]" if down else ""

    # ------------------------------------------------------------------ admission

    async def _admit(
        self,
        ctx: QueryContext,
        source: str,
        language: QueryLanguage,
        text: str,
        window: TimeRange,
        target: str | None,
        max_rows: int | None,
        analytic: bool = False,
    ) -> tuple[QueryRequest, list[str]]:
        scope = ctx.operation.scope
        limits = scope.limits
        backend = self._backends[source]
        primary = self.environment_of(ctx.operation).primary
        caps = await backend.capabilities()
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
                check_esql_pitfalls(info, self._learned_multi_valued.get(source, ()))
            except esql_inspect.EsqlSyntaxError as exc:
                raise _Rejected(QueryStatus.REJECTED_VALIDATION, f"syntax: {exc}") from exc
            except SuspectQuery as exc:
                raise _Rejected(QueryStatus.REJECTED_VALIDATION, str(exc)) from exc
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
        elif language is QueryLanguage.DSL:
            try:
                referenced = dsl_inspect.inspect(text).referenced_fields
            except dsl_inspect.DslSyntaxError as exc:
                raise _Rejected(QueryStatus.REJECTED_VALIDATION, f"syntax: {exc}") from exc
            except PolicyViolation as exc:
                raise _Rejected(QueryStatus.REJECTED_POLICY, str(exc)) from exc
            targets = [t.strip() for t in (target or "").split(",") if t.strip()]
        else:
            targets = [t.strip() for t in (target or "").split(",") if t.strip()]

        try:
            check_targets(targets, scope, source, primary)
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
            known = await self._fields([t for t in targets if not t.startswith("-")], source)
            unknown = sorted(f for f in referenced if f not in known)
        hint = self._suggest(unknown, known) if unknown else ""
        if unknown and language is QueryLanguage.DSL:
            # a search on an unmapped field matches nothing instead of failing: the dry-run
            # cannot catch it, so the field check decides (exact here, the envelope is JSON)
            raise _Rejected(QueryStatus.REJECTED_VALIDATION, f"unknown fields{hint}")
        if caps.dry_run:
            try:
                verdict = await backend.validate(request)
            except BackendError as exc:
                raise _Rejected(QueryStatus.ERROR, f"dry-run failed: {exc}") from exc
            if not verdict.ok:
                raise _Rejected(
                    QueryStatus.REJECTED_VALIDATION, f"{verdict.error or 'invalid query'}{hint}"
                )
        elif unknown:
            raise _Rejected(QueryStatus.REJECTED_VALIDATION, f"unknown fields{hint}")
        return request, targets

    async def _fields(self, targets: list[str], source: str) -> dict[str, FieldInfo]:
        key = (source, tuple(sorted(targets)))
        cached = self._field_cache.get(key)
        if cached and time.monotonic() - cached[0] < FIELD_CACHE_TTL_S:
            return cached[1]
        try:
            fields = await self._backends[source].field_caps(list(key[1]))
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
        source: str | None,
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
        warnings: list[str] | None = None,
    ) -> QueryOutcome:
        backend_kind = (
            (await self._backends[source].capabilities()).backend
            if source in self._backends
            else "none"
        )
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
                    backend=backend_kind,
                    source=source,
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
                    **({"warnings": warnings} if warnings else {}),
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
                | ({"incomplete_clusters": incomplete} if incomplete else {})
                | ({"warnings": warnings} if warnings else {}),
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
            warnings=warnings or [],
            rows_may_be_missing=rows_may_be_missing(warnings),
            hint=repair_hint(language.value, status.value, reason) if reason else None,
        )

    def load_rows(self, evidence_ref: str) -> tuple[list[str], list[list[Any]]]:
        """Raw rows of a stored result, for deterministic analytics only (never for prompts)."""
        payload = json.loads(self._store.get(evidence_ref))
        return [c["name"] for c in payload["columns"]], payload["rows"]

    async def known_fields(
        self, targets: list[str], source: str | None = None
    ) -> dict[str, FieldInfo]:
        """Field caps of ``targets`` on a source (None = the primary of the default
        environment). Unlike ``run`` this is not scope-checked: callers pass scope patterns."""
        name = source or self._default_primary()
        if name not in self._backends:
            raise SourceError(f"source {name!r} has no backend on this instance")
        return await self._fields(targets, name)

    async def fields_for(
        self, operation: Operation, source: str | None = None, *, include_alerts: bool = False
    ) -> dict[str, FieldInfo]:
        """Field caps of the operation's event targets on one source (None = the primary
        source); ``include_alerts`` adds the alert indices (their ``kibana.alert.*`` fields)."""
        name = source or self.primary_of(operation)
        targets = self.targets_for(operation, name, include_alerts=include_alerts)
        return await self.known_fields(targets, name)

    def _default_primary(self) -> str:
        return next(iter(self._environments.values())).primary

    def backend_name(self, source: str | None = None) -> str:
        """Backend kind of a source, read from the object: no network call, so a listing
        still renders when the source is down or its key is missing."""
        return self._backends[source or self._default_primary()].name

    async def backend_capabilities(self, source: str | None = None) -> Capabilities:
        return await self._backends[source or self._default_primary()].capabilities()

    def deep_link_for(self, request: QueryRequest, source: str | None = None) -> str | None:
        return self._backends[source or self._default_primary()].deep_link(request)

    @property
    def store(self) -> evidence.EvidenceStore:
        return self._store

    def load_blob(self, evidence_ref: str) -> bytes:
        """Raw evidence bytes (PCAP replay, artefact export). Never for prompts."""
        return self._store.get(evidence_ref)
