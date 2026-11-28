"""Execution of the restricted search envelope (ADR-015) on any ``_search`` API.

The envelope is built by program (``analytics.query_builder.render_dsl``) and checked key by key
by ``guard/dsl_inspect.py``; this module only runs it. It is backend-neutral: the caller passes
a ``post`` callable that sends ``POST <path>`` with a JSON body through the backend's own
read-only transport and returns the raw response. Elasticsearch and OpenSearch use the same code;
what is specific to one engine (per-cluster status of cross-cluster search) is injected.

Responsibilities: the time window (injected here, never taken from the query text), the dry run
(``size 0`` + ``terminate_after 1``), ``composite`` paging with program-side sorting of the
buckets, row caps and truncation, the ``_index`` column and normalisation of ``fields`` values.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Awaitable, Callable
from contextlib import suppress
from typing import Any

import httpx

from ogar.backends.base import (
    BackendError,
    ClusterResult,
    Column,
    QueryRequest,
    QueryResult,
    ValidationResult,
)
from ogar.backends.http import error_reason
from ogar.backends.warnings import clean_warnings
from ogar.domain.models import TimeRange

INDEX_COLUMN = "_index"

#: (path, search body, timeout in seconds) -> raw response of ``POST <path>``
PostSearch = Callable[[str, dict[str, Any], float], Awaitable[httpx.Response]]
#: response body -> per-cluster outcome (empty for engines that report none)
ClusterParser = Callable[[dict[str, Any]], list[ClusterResult]]
#: raw response -> warnings the engine attached to it (e.g. HTTP ``Warning`` headers)
ResponseWarnings = Callable[[httpx.Response], list[str]]
#: (path, search body, group fields, bucket keys of one composite page, timeout) -> exact number of
#: documents per bucket; for engines whose ``composite`` over-counts (see ``needs_recount``)
Recount = Callable[
    [str, dict[str, Any], list[str], list[dict[str, Any]], float], Awaitable[list[int]]
]


def _no_clusters(data: dict[str, Any]) -> list[ClusterResult]:
    return []


def _no_warnings(response: httpx.Response) -> list[str]:
    return []


def shard_warnings(data: dict[str, Any]) -> list[str]:
    """Warning for a ``_search`` answer that some shards did not give (``_shards.failed``).

    Cluster-level problems are already reported through ``_clusters`` (``incomplete``); this is
    the local view: shards that failed inside one cluster."""
    shards = data.get("_shards") or {}
    failed = int(shards.get("failed") or 0)
    if failed <= 0:
        return []
    reason = ""
    failures = shards.get("failures") or []
    if failures:
        inner = failures[0].get("reason") or {}
        reason = str(inner.get("reason") or inner.get("type") or "")
    total = shards.get("total")
    of = f" of {total}" if total is not None else ""
    return [f"{failed}{of} shards failed: {reason}".rstrip(": ")]


def _iso(ts: Any) -> str:
    return str(ts.isoformat())


def time_filter(timestamp_field: str, time_range: TimeRange) -> dict[str, Any]:
    return {
        "range": {
            timestamp_field: {
                "gte": _iso(time_range.start),
                "lt": _iso(time_range.end),
                "format": "strict_date_optional_time",
            }
        }
    }


def agg_value(agg: dict[str, Any] | None) -> Any:
    """Value of a min/max aggregation; dates as their formatted string."""
    if not agg:
        return None
    return agg.get("value_as_string", agg.get("value"))


def unwrap(value: Any) -> Any:
    """``fields`` entries are lists; a single value becomes a scalar, none becomes None."""
    if isinstance(value, list):
        if not value:
            return None
        if len(value) == 1:
            return value[0]
        # as ES|QL returns a multi-valued field (from doc values): strings without duplicates
        # and sorted, numbers sorted; ``fields`` gives them in document order
        if all(isinstance(v, str) for v in value):
            return sorted(set(value))
        if all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in value):
            return sorted(value)
        return value
    return value


def needs_recount(buckets: list[dict[str, Any]], by: list[str]) -> bool:
    """Does a composite page have keys from numeric-like doc values (numbers, booleans, dates)?

    Only for those can an engine count one document more than once in a bucket: a document that
    holds the same value twice in a multi-valued field (``[7, 7, 300]``) contributes two hits to
    the bucket of 7 on OpenSearch, one on Elasticsearch. Keyword and ip keys arrive as strings.
    """
    return any(
        v is not None and not isinstance(v, str)
        for b in buckets
        for f in by
        for v in [b.get("key", {}).get(f)]
    )


def parts(
    request: QueryRequest, timestamp_field: str
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """(path, search body with the program's time filter, parsed envelope)."""
    if not request.target:
        raise BackendError("DSL needs an index target")
    try:
        envelope = json.loads(request.text)
        search = copy.deepcopy(envelope["search"])
        inner = search.get("query") or {"match_all": {}}
    except (ValueError, KeyError, TypeError, AttributeError):
        raise BackendError("DSL query is not a valid search envelope") from None
    if not isinstance(search, dict) or not isinstance(envelope, dict):
        raise BackendError("DSL query is not a valid search envelope")
    # the time window comes from the program, never from the query text
    search["query"] = {
        "bool": {"filter": [time_filter(timestamp_field, request.time_range), inner]}
    }
    # `_index` is a hit property, not a document field: it is read from the hit itself
    if "fields" in search:
        search["fields"] = [f for f in search["fields"] if f != INDEX_COLUMN]
        if not search["fields"]:
            del search["fields"]
    return f"/{request.target}/_search", search, envelope


def dry_body(search: dict[str, Any]) -> dict[str, Any]:
    """The same query as a cheap probe: parsed and run against mappings, no hits, no aggs."""
    return {k: v for k, v in search.items() if k not in ("aggs", "size", "track_total_hits")} | {
        "size": 0,
        "terminate_after": 1,
        "track_total_hits": False,
    }


async def validate(
    post: PostSearch, request: QueryRequest, timestamp_field: str
) -> ValidationResult:
    path, search, _ = parts(request, timestamp_field)
    response = await post(path, dry_body(search), float(request.timeout_s))
    if response.status_code == 400:
        return ValidationResult(ok=False, error=error_reason(response))
    if response.status_code >= 400:
        raise BackendError(error_reason(response))
    return ValidationResult(ok=True)


async def _json(
    post: PostSearch, path: str, body: dict[str, Any], timeout_s: float
) -> dict[str, Any]:
    response = await post(path, body, timeout_s)
    if response.status_code >= 400:
        raise BackendError(error_reason(response))
    data: dict[str, Any] = response.json()
    return data


async def execute(
    post: PostSearch,
    request: QueryRequest,
    timestamp_field: str,
    *,
    clusters: ClusterParser = _no_clusters,
    recount: Recount | None = None,
    response_warnings: ResponseWarnings = _no_warnings,
) -> QueryResult:
    collected: list[str] = []

    async def noting_post(path: str, body: dict[str, Any], timeout_s: float) -> httpx.Response:
        response = await post(path, body, timeout_s)
        collected.extend(response_warnings(response))
        if response.status_code < 400:
            with suppress(ValueError):
                data = response.json()
                if all(c.status == "successful" for c in clusters(data)):
                    collected.extend(shard_warnings(data))
        return response

    result = await _execute(noting_post, request, timestamp_field, clusters, recount)
    result.warnings = clean_warnings(collected)
    return result


async def _execute(
    post: PostSearch,
    request: QueryRequest,
    timestamp_field: str,
    clusters: ClusterParser,
    recount: Recount | None,
) -> QueryResult:
    path, search, envelope = parts(request, timestamp_field)
    timeout = float(request.timeout_s)
    aggs = search.get("aggs") or {}
    if "groups" in aggs:
        return await _groups(
            post,
            request,
            path,
            search,
            envelope.get("buckets") or {},
            timeout,
            clusters,
            recount,
        )
    if aggs:
        data = await _json(post, path, search, timeout)
        total = int(data.get("hits", {}).get("total", {}).get("value", 0))
        agg = data.get("aggregations", {})
        return QueryResult(
            columns=[
                Column(name="first_seen", type="date"),
                Column(name="last_seen", type="date"),
                Column(name="count", type="long"),
            ],
            rows=[[agg_value(agg.get("first_seen")), agg_value(agg.get("last_seen")), total]],
            took_ms=int(data.get("took", 0)),
            clusters=clusters(data),
        )
    wanted = int(search.get("size", 10))
    search["size"] = min(wanted, request.max_rows)
    data = await _json(post, path, search, timeout)
    asked = envelope.get("search", {}).get("fields", [])
    names = [f["field"] if isinstance(f, dict) else str(f) for f in asked]
    hits = data.get("hits", {})
    rows = []
    for hit in hits.get("hits", []):
        values = hit.get("fields") or {}
        # `alias:index` for a hit from a remote cluster
        rows.append(
            [hit.get("_index") if n == INDEX_COLUMN else unwrap(values.get(n)) for n in names]
        )
    total = int(hits.get("total", {}).get("value", len(rows)))
    return QueryResult(
        columns=[Column(name=n, type="unknown") for n in names],
        rows=rows,
        took_ms=int(data.get("took", 0)),
        # rows cut by the query's own small limit are an answer; reaching the row cap with
        # more matches left is a truncated one (analytics ask for "everything")
        truncated=(total > len(rows) >= request.max_rows) or bool(data.get("timed_out")),
        clusters=clusters(data),
    )


async def _groups(
    post: PostSearch,
    request: QueryRequest,
    path: str,
    search: dict[str, Any],
    spec: dict[str, Any],
    timeout_s: float,
    parse: ClusterParser,
    recount: Recount | None,
) -> QueryResult:
    by: list[str] = list(spec.get("by") or [])
    composite = search["aggs"]["groups"]["composite"]
    buckets: list[dict[str, Any]] = []
    clusters: dict[str, ClusterResult] = {}
    took = 0
    exhausted = False
    while len(buckets) <= request.max_rows and not exhausted:
        data = await _json(post, path, search, timeout_s)
        took += int(data.get("took", 0))
        for item in parse(data):
            seen = clusters.get(item.alias)
            if seen is None or (seen.status == "successful" and item.status != "successful"):
                clusters[item.alias] = item
        groups = data.get("aggregations", {}).get("groups", {})
        page = groups.get("buckets", [])
        if recount is not None and page and needs_recount(page, by):
            counts = await recount(path, search, by, [b.get("key", {}) for b in page], timeout_s)
            for bucket, count in zip(page, counts, strict=True):
                bucket["doc_count"] = count
        buckets.extend(page)
        after = groups.get("after_key")
        if not page or after is None:
            exhausted = True
        else:
            composite["after"] = after
    truncated = len(buckets) > request.max_rows
    buckets = buckets[: request.max_rows]

    def key_of(bucket: dict[str, Any]) -> tuple[tuple[bool, str], ...]:
        key = bucket.get("key", {})
        return tuple((key.get(f) is not None, str(key.get(f))) for f in by)

    desc = spec.get("order", "desc") != "asc"
    buckets.sort(key=lambda b: (-int(b["doc_count"]) if desc else int(b["doc_count"]), key_of(b)))
    buckets = buckets[: int(spec.get("limit", len(buckets)))]
    return QueryResult(
        columns=[
            Column(name="count", type="long"),
            Column(name="first_seen", type="date"),
            Column(name="last_seen", type="date"),
            *(Column(name=f, type="unknown") for f in by),
        ],
        rows=[
            [
                int(b["doc_count"]),
                agg_value(b.get("first_seen")),
                agg_value(b.get("last_seen")),
                *(b.get("key", {}).get(f) for f in by),
            ]
            for b in buckets
        ],
        took_ms=took,
        truncated=truncated,
        clusters=[clusters[a] for a in sorted(clusters)],
    )
