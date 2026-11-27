"""One structured event query, on the path that works for its targets (ADR-015).

A caller describes the query as an :class:`EventQuery`, supplies the ES|QL text it wants to keep
where ES|QL works, and names the source. This service picks the path - ES|QL, or the restricted
search envelope - and sends the request through ``QueryService.run`` (the only door to a
backend), so scope, budget, ledger and evidence behave as everywhere else. One call goes to one
source and one path; results of two sources or two paths are never merged here.

The worker tools, the IOC sweep, the baseline and the alert counts of the detection review all
use it; none of them decides on its own whether ES|QL is available.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from dataclasses import dataclass

from ogar.analytics.query_builder import MAX_SHOW, EventQuery, render_dsl
from ogar.backends.base import QueryLanguage
from ogar.config import Settings
from ogar.domain.models import Operation, QueryContext, TimeRange
from ogar.guard.hints import ESQL_CCS_LICENCE_RE
from ogar.guard.scope import cluster_in_scope
from ogar.services.query import QueryOutcome, QueryService

#: (operation, source tag) -> aliases of remote clusters where discovery saw ES|QL refused;
#: the tag is None for the primary source (as the environment graph stores it)
BlockedAliases = Callable[[Operation, str | None], Awaitable[list[str]]]
#: dataset -> fields discovery saw populated in it (``[]`` = not known)
PopulatedFields = Callable[[str], Awaitable[Sequence[str]]]


#: what ``esql_unavailable_on`` returns for a backend that has no ES|QL at all
NO_ESQL_BACKEND = "this backend"


def remote_aliases(targets: str | Sequence[str]) -> set[str]:
    """Aliases of the remote clusters named by ``alias:index`` targets."""
    parts = targets.split(",") if isinstance(targets, str) else targets
    return {t.partition(":")[0].strip() for t in parts if ":" in t}


@dataclass
class BatchResult[T]:
    """One request of :meth:`EventService.events_in_batches`: the items it carried, its outcome
    and whether it went through plain search."""

    items: list[T]
    outcome: QueryOutcome
    searched: bool


class EventService:
    def __init__(
        self, query: QueryService, settings: Settings, blocked_aliases: BlockedAliases
    ) -> None:
        self._query = query
        self._settings = settings
        self._blocked = blocked_aliases

    # ------------------------------------------------------------------ path choice

    def remote_mode(self, source: str) -> str:
        """``remote_query`` of the source (``auto`` for a source that exists only as an
        injected backend, as in tests)."""
        try:
            return self._settings.source(source).siem.elastic.remote_query
        except KeyError:
            return "auto"

    async def esql_unavailable_on(
        self, ctx: QueryContext, source: str, targets: str | Sequence[str]
    ) -> str:
        """Where ES|QL cannot be used for this call, for a message: the remote clusters where
        discovery saw it refused, else the backend as a whole ("this backend"), as on OpenSearch
        which has no ES|QL. Empty when it can."""
        caps = await self._query.backend_capabilities(source)
        if QueryLanguage.ESQL not in caps.languages:
            return NO_ESQL_BACKEND
        blocked = await self.blocked_clusters(ctx.operation, source, targets)
        return ", ".join(blocked or sorted(remote_aliases(targets)))

    async def blocked_clusters(
        self, operation: Operation, source: str, targets: str | Sequence[str]
    ) -> list[str]:
        """Remote clusters named by ``targets`` where discovery says ES|QL is blocked (sorted).
        Nothing is asked of the backend."""
        remote = remote_aliases(targets)
        if not remote:
            return []
        tag = None if source == self._query.primary_of(operation) else source
        blocked = await self._blocked(operation, tag)
        patterns = [f"{r}:x" for r in remote]
        return sorted(a for a in blocked if cluster_in_scope(a, patterns))

    async def uses_search(
        self,
        ctx: QueryContext,
        source: str,
        targets: str | Sequence[str],
        *,
        refused: set[str] | None = None,
    ) -> bool:
        """Must this call go through plain search instead of ES|QL? Decided by code: the
        source's ``remote_query`` setting, then what discovery (or an earlier licence refusal
        recorded in ``refused``) says about ES|QL on the remote clusters the call targets.
        A backend that has no ES|QL at all but runs the envelope (OpenSearch) always searches."""
        caps = await self._query.backend_capabilities(source)
        if QueryLanguage.DSL not in caps.languages:
            return False
        if QueryLanguage.ESQL not in caps.languages:
            return True
        if not remote_aliases(targets):
            return False
        mode = self.remote_mode(source)
        if mode == "esql":
            return False
        if mode == "search" or (refused is not None and source in refused):
            return True
        return bool(await self.blocked_clusters(ctx.operation, source, targets))

    # ------------------------------------------------------------------ running

    async def esql(
        self,
        ctx: QueryContext,
        text: str,
        *,
        source: str | None = None,
        time_range: TimeRange | None = None,
        analytic: bool = False,
    ) -> QueryOutcome:
        return await self._query.run(
            ctx,
            language=QueryLanguage.ESQL,
            text=text,
            time_range=time_range,
            analytic=analytic,
            source=source,
        )

    async def search(
        self,
        ctx: QueryContext,
        query: EventQuery,
        *,
        source: str,
        targets: str,
        dataset: str | None = None,
        populated: PopulatedFields | None = None,
        time_range: TimeRange | None = None,
        analytic: bool = False,
        max_show: int | None = None,
    ) -> QueryOutcome:
        """Run a structured query through the search envelope (never written by a model).

        Raises ``BuildError`` when the query cannot be expressed on this path (unknown field,
        text-only field...). ``max_show`` lifts the cap on ``show`` for callers that build their
        own list; the cap exists for lists a model supplies."""
        limits = ctx.operation.scope.limits
        cap = limits.max_rows_analytics if analytic else limits.max_rows
        known = await self._query.fields_for(ctx.operation, source)
        fields_hint = (await populated(dataset) or None) if dataset and populated else None
        text = render_dsl(
            # a fixed tool limit above a tightened operation cap is cut, as LIMIT is in ES|QL
            query.model_copy(update={"limit": min(query.limit, cap)}),
            fields=known,
            populated=fields_hint,
            max_limit=cap,
            max_show=MAX_SHOW if max_show is None else max_show,
        )
        return await self._query.run(
            ctx,
            language=QueryLanguage.DSL,
            text=text,
            target=",".join(t.strip() for t in targets.split(",")),
            time_range=time_range,
            analytic=analytic,
            source=source,
        )

    def _licence_refused(self, source: str, outcome: QueryOutcome, can_search: bool) -> bool:
        """Did ES|QL fail on the licence wall although discovery had not seen it, and may the
        call be repeated as a search?"""
        return (
            can_search
            and not outcome.ok
            and bool(ESQL_CCS_LICENCE_RE.search(outcome.reason or ""))
            and self.remote_mode(source) == "auto"
        )

    async def events(
        self,
        ctx: QueryContext,
        query: EventQuery,
        esql_text: str,
        *,
        source: str,
        targets: str,
        dataset: str | None = None,
        populated: PopulatedFields | None = None,
        time_range: TimeRange | None = None,
        analytic: bool = False,
        max_show: int | None = None,
        refused: set[str] | None = None,
    ) -> tuple[QueryOutcome, bool]:
        """One structured query on the path that works for its targets. Returns the outcome and
        whether plain search was used (column names of derived values differ there).

        ES|QL first unless it is known to be blocked; a licence refusal at run time (stale
        discovery) switches to search and repeats the call - both rows stay in the ledger. The
        source is added to ``refused`` (when given) so the caller's later calls go straight to
        search."""
        if not await self.uses_search(ctx, source, targets, refused=refused):
            outcome = await self.esql(
                ctx, esql_text, source=source, time_range=time_range, analytic=analytic
            )
            caps = await self._query.backend_capabilities(source)
            if not self._licence_refused(source, outcome, QueryLanguage.DSL in caps.languages):
                return outcome, False
            if refused is not None:
                refused.add(source)
        outcome = await self.search(
            ctx,
            query,
            source=source,
            targets=targets,
            dataset=dataset,
            populated=populated,
            time_range=time_range,
            analytic=analytic,
            max_show=max_show,
        )
        return outcome, True

    async def events_in_batches[T](
        self,
        ctx: QueryContext,
        items: Sequence[T],
        *,
        esql_text: Callable[[list[T]], str],
        query: Callable[[list[T]], EventQuery],
        esql_batch: int,
        search_batch: int,
        source: str,
        targets: str,
        time_range: TimeRange | None = None,
        analytic: bool = False,
        refused: set[str] | None = None,
    ) -> AsyncIterator[BatchResult[T]]:
        """A long list of values (indicators) in requests that fit the chosen path: up to
        ``esql_batch`` per ES|QL request, ``search_batch`` per search request (the envelope
        guard caps the values of one ``terms`` clause). A licence refusal on the first ES|QL
        request moves the rest - and that batch again - to search. Yielded one request at a time, so a
        caller that stops on an error keeps what came before."""
        searching = await self.uses_search(ctx, source, targets, refused=refused)
        caps = await self._query.backend_capabilities(source)
        can_search = QueryLanguage.DSL in caps.languages
        pos = 0
        while pos < len(items):
            size = search_batch if searching else esql_batch
            chunk = list(items[pos : pos + size])
            if not searching:
                outcome = await self.esql(
                    ctx, esql_text(chunk), source=source, time_range=time_range, analytic=analytic
                )
                if self._licence_refused(source, outcome, can_search):
                    searching = True
                    if refused is not None:
                        refused.add(source)
                    continue  # the same items again, in batches the search guard accepts
                yield BatchResult(chunk, outcome, False)
            else:
                outcome = await self.search(
                    ctx,
                    query(chunk),
                    source=source,
                    targets=targets,
                    time_range=time_range,
                    analytic=analytic,
                )
                yield BatchResult(chunk, outcome, True)
            pos += len(chunk)
