"""Search API (DSL) rendering of structured event queries and its execution in the backend."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import httpx
import pytest

from ogar.analytics.query_builder import (
    BuildError,
    EventQuery,
    Filter,
    build_events_query,
    render_dsl,
    render_esql,
)
from ogar.backends.base import BackendError, QueryLanguage, QueryRequest
from ogar.backends.elastic import ElasticBackend
from ogar.config import ElasticConfig
from ogar.domain.models import TimeRange
from tests.conftest import T0
from tests.unit.test_query_builder import FIELDS

WINDOW = TimeRange(start=T0, end=T0 + timedelta(hours=1))


def flt(field: str, op: str = "eq", *values: str) -> Filter:
    return Filter(field=field, op=op, values=list(values))  # type: ignore[arg-type]


def dsl(filters: list[Filter] | None = None, **kw: Any) -> dict[str, Any]:
    kw.setdefault("dataset", "x.y")
    q = EventQuery(filters=filters or [], **kw)
    out: dict[str, Any] = json.loads(render_dsl(q, fields=FIELDS))
    return out


def clauses(filters: list[Filter], **kw: Any) -> dict[str, Any]:
    out: dict[str, Any] = dsl(filters, **kw)["search"]["query"]["bool"]
    return out


def dsl_err(filters: list[Filter] | None = None, **kw: Any) -> str:
    with pytest.raises(BuildError) as ei:
        dsl(filters, **kw)
    return str(ei.value)


DATASET = {"term": {"event.dataset": {"value": "x.y"}}}


# ------------------------------------------------------------------ renderer


def test_row_envelope_shape_and_canonical_json() -> None:
    q = EventQuery(dataset="x.y", filters=[flt("host.name", "eq", "a")])
    text = render_dsl(q, fields=FIELDS)
    assert text == json.dumps(json.loads(text), sort_keys=True, separators=(",", ":"))
    env = json.loads(text)
    assert set(env) == {"search"}
    assert env["search"] == {
        "query": {
            "bool": {"filter": [DATASET, {"term": {"host.name": {"value": "a"}}}], "must_not": []}
        },
        "size": 25,
        "_source": False,
        "fields": [{"field": "@timestamp", "format": "strict_date_optional_time"}, "host.name"],
        "sort": [{"@timestamp": "desc"}],
        "track_total_hits": True,
    }


def test_group_envelope() -> None:
    env = dsl(group_by=["host.name", "host.name", "destination.port"], rare=True, limit=7)
    assert env["buckets"] == {"by": ["host.name", "destination.port"], "order": "asc", "limit": 7}
    s = env["search"]
    assert s["size"] == 0
    assert "fields" not in s and "sort" not in s
    groups = s["aggs"]["groups"]
    assert groups["composite"] == {
        "size": 1000,
        "sources": [
            {"host.name": {"terms": {"field": "host.name", "missing_bucket": True}}},
            {"destination.port": {"terms": {"field": "destination.port", "missing_bucket": True}}},
        ],
    }
    assert groups["aggs"] == {
        "first_seen": {"min": {"field": "@timestamp"}},
        "last_seen": {"max": {"field": "@timestamp"}},
    }
    assert dsl(group_by=["host.name"])["buckets"]["order"] == "desc"


def test_stats_only_envelope() -> None:
    env = dsl(stats_only=True)
    assert "buckets" not in env
    assert env["search"]["size"] == 0
    assert set(env["search"]["aggs"]) == {"first_seen", "last_seen"}


def test_no_dataset_and_any_of_and_sort() -> None:
    env = dsl(
        [flt("host.name", "ne", "a")],
        dataset=None,
        any_of=[flt("event.code", "eq", "1"), flt("source.ip", "ne", "10.0.0.1")],
        sort=("event.duration", "asc"),
        show=["event.code"],
    )
    q = env["search"]["query"]["bool"]
    assert q["must_not"] == [{"term": {"host.name": {"value": "a"}}}]
    assert q["filter"] == [
        {
            "bool": {
                "should": [
                    {"term": {"event.code": {"value": "1"}}},
                    {"bool": {"must_not": [{"term": {"source.ip": {"value": "10.0.0.1"}}}]}},
                ],
                "minimum_should_match": 1,
            }
        }
    ]
    assert env["search"]["sort"] == [{"event.duration": "asc"}]
    assert env["search"]["fields"][-1] == "event.duration"


def test_custom_timestamp_field_and_max_limit() -> None:
    q = EventQuery(dataset=None, stats_only=True, limit=5)
    env = json.loads(render_dsl(q, fields=FIELDS, timestamp_field="event.ingested"))
    assert env["search"]["aggs"]["first_seen"] == {"min": {"field": "event.ingested"}}
    big = EventQuery(dataset=None, limit=500)
    with pytest.raises(BuildError, match="between 1 and 100"):
        render_dsl(big, fields=FIELDS)
    assert json.loads(render_dsl(big, fields=FIELDS, max_limit=1000))["search"]["size"] == 500


def test_string_families() -> None:
    assert clauses([flt("host.name", "eq", "a")])["filter"][1] == {
        "term": {"host.name": {"value": "a"}}
    }
    assert clauses([flt("host.name", "eq", "a", "b")])["filter"][1] == {
        "terms": {"host.name": ["a", "b"]}
    }
    c = clauses([flt("host.name", "ne", "a", "b")])
    assert c["must_not"] == [{"terms": {"host.name": ["a", "b"]}}]
    assert c["filter"] == [DATASET]
    assert clauses([flt("host.name", "contains", "a")])["filter"][1] == {
        "wildcard": {"host.name": {"value": "*a*", "case_insensitive": True}}
    }
    assert (
        clauses([flt("host.name", "starts_with", "A")])["filter"][1]["wildcard"]["host.name"][
            "value"
        ]
        == "A*"
    )
    assert (
        clauses([flt("host.name", "ends_with", "a")])["filter"][1]["wildcard"]["host.name"]["value"]
        == "*a"
    )
    multi = clauses([flt("host.name", "contains", "a", "b")])["filter"][1]
    assert multi["bool"]["minimum_should_match"] == 1
    assert len(multi["bool"]["should"]) == 2


def test_wildcard_escaping() -> None:
    value = clauses([flt("host.name", "contains", r"a*b?c\d")])["filter"][1]["wildcard"][
        "host.name"
    ]["value"]
    assert value == r"*a\*b\?c\\d*"


def test_text_only_field_is_refused_for_every_string_op() -> None:
    # a term query on an analysed field compares tokens: eq would silently find nothing
    for op in ("contains", "starts_with", "eq", "ne"):
        assert "keyword field" in dsl_err([flt("message", op, "x")]), op
    # keyword + text field is usable
    clauses([flt("process.command_line", "contains", "x")])


def test_number_families() -> None:
    assert clauses([flt("destination.port", "eq", "443")])["filter"][1] == {
        "term": {"destination.port": {"value": 443}}
    }
    assert clauses([flt("destination.port", "eq", "1", "2.5")])["filter"][1] == {
        "terms": {"destination.port": [1, 2.5]}
    }
    assert clauses([flt("destination.port", "ne", "1")])["must_not"] == [
        {"term": {"destination.port": {"value": 1}}}
    ]
    assert clauses([flt("destination.port", "gte", "1000")])["filter"][1] == {
        "range": {"destination.port": {"gte": 1000}}
    }
    assert clauses([flt("destination.port", "lt", "1", "2")])["filter"][1]["bool"]["should"] == [
        {"range": {"destination.port": {"lt": 1}}},
        {"range": {"destination.port": {"lt": 2}}},
    ]
    assert "not a number" in dsl_err([flt("destination.port", "eq", "abc")])
    assert "not a finite number" in dsl_err([flt("destination.port", "eq", "nan")])
    assert "numeric" in dsl_err([flt("destination.port", "contains", "1")])


def test_ip_families() -> None:
    assert clauses([flt("source.ip", "eq", "10.0.0.1")])["filter"][1] == {
        "term": {"source.ip": {"value": "10.0.0.1"}}
    }
    assert clauses([flt("source.ip", "eq", "10.0.0.1", "10.0.0.0/8")])["filter"][1] == {
        "terms": {"source.ip": ["10.0.0.1", "10.0.0.0/8"]}
    }
    assert clauses([flt("source.ip", "ne", "10.0.0.0/8")])["must_not"] == [
        {"term": {"source.ip": {"value": "10.0.0.0/8"}}}
    ]
    assert "valid IP or CIDR" in dsl_err([flt("source.ip", "eq", "10.0.*")])
    assert "only eq/ne" in dsl_err([flt("source.ip", "gt", "10.0.0.1")])


def test_date_and_bool_families() -> None:
    assert clauses([flt("event.ingested", "gt", "2025-01-01T00:00:00Z")])["filter"][1] == {
        "range": {"event.ingested": {"gt": "2025-01-01T00:00:00Z"}}
    }
    assert "timezone" in dsl_err([flt("event.ingested", "gt", "2025-01-01T00:00:00")])
    assert "ISO 8601" in dsl_err([flt("event.ingested", "gt", "yesterday")])
    assert "date" in dsl_err([flt("event.ingested", "eq", "2025-01-01T00:00:00Z")])
    assert clauses([flt("tls.established", "eq", "TRUE")])["filter"][1] == {
        "term": {"tls.established": {"value": True}}
    }
    assert clauses([flt("tls.established", "ne", "false")])["must_not"] == [
        {"term": {"tls.established": {"value": False}}}
    ]
    assert "true or false" in dsl_err([flt("tls.established", "eq", "maybe")])


def test_exists_missing() -> None:
    c = clauses([flt("host.name", "exists"), flt("source.ip", "missing")])
    assert c["filter"][1] == {"exists": {"field": "host.name"}}
    assert c["must_not"] == [{"exists": {"field": "source.ip"}}]
    assert "takes no values" in dsl_err([flt("host.name", "exists", "x")])
    assert "at least one value" in dsl_err([flt("host.name", "eq")])


@pytest.mark.parametrize(
    "kwargs",
    [
        {"filters": [flt("@timestamp", "gt", "2025-01-01T00:00:00Z")]},
        {"filters": [flt("event.dataset", "eq", "x")]},
        {"filters": [flt("nope.field", "eq", "x")]},
        {"filters": [flt("bad field", "eq", "x")]},
        {"filters": [flt("labels", "eq", "x")]},
        {"filters": [flt("host.name", "eq", "a\nb")]},
        {"filters": [flt("host.name", "gt", "a")]},
        {"filters": [flt("host.name", "eq", "a")] * 9},
        {"dataset": "bad dataset!"},
        {"group_by": ["a", "b", "c", "d"]},
        {"group_by": ["event.ingested"]},
        {"group_by": ["message"]},
        {"show": ["nope"]},
        {"limit": 0},
        {"stats_only": True, "group_by": ["host.name"]},
        {"sort": ("message", "asc")},
    ],
)
def test_build_errors_match_esql_builder(kwargs: dict[str, Any]) -> None:
    q = EventQuery(**{"dataset": "x.y", **kwargs})
    with pytest.raises(BuildError) as e_dsl:
        render_dsl(q, fields=FIELDS)
    with pytest.raises(BuildError) as e_esql:
        render_esql(q, source="logs-*", fields=FIELDS)
    assert str(e_dsl.value) == str(e_esql.value)


# ------------------------------------------------------------------ ES|QL parity / extensions


def test_render_esql_matches_build_events_query() -> None:
    cases: list[dict[str, Any]] = [
        {"filters": [flt("host.name", "eq", "a"), flt("destination.port", "gt", "80")]},
        {"filters": [flt("source.ip", "eq", "10.0.0.0/8")], "show": ["host.name"], "limit": 5},
        {"filters": [], "group_by": ["host.name", "destination.port"], "rare": True},
        {"filters": [flt("host.name", "contains", "x")], "group_by": ["host.name"]},
    ]
    for kw in cases:
        old = build_events_query(source="logs-*", dataset="x.y", fields=FIELDS, **kw)
        q = EventQuery(dataset="x.y", **kw)
        assert render_esql(q, source="logs-*", fields=FIELDS) == old


def test_render_esql_extensions() -> None:
    def esql(**kw: Any) -> str:
        return render_esql(EventQuery(**kw), source="logs-*", fields=FIELDS)

    assert esql(dataset=None) == ("FROM logs-* | KEEP @timestamp | SORT @timestamp DESC | LIMIT 25")
    assert esql(dataset=None, stats_only=True, filters=[flt("host.name", "eq", "a")]) == (
        'FROM logs-* | WHERE MATCH(host.name, "a") | STATS first_seen = MIN(@timestamp), '
        "last_seen = MAX(@timestamp), count = COUNT(*)"
    )
    out = esql(
        dataset="x.y",
        any_of=[flt("host.name", "eq", "a"), flt("destination.port", "eq", "1")],
        sort=("event.duration", "asc"),
    )
    assert out == (
        'FROM logs-* | WHERE event.dataset == "x.y" AND (MATCH(host.name, "a") OR MATCH(destination.port, 1)) '
        "| KEEP @timestamp, host.name, destination.port, event.duration "
        "| SORT event.duration ASC | LIMIT 25"
    )


# ------------------------------------------------------------------ backend execution

Handler = Callable[[httpx.Request], httpx.Response]


class Es:
    def __init__(self, *responses: dict[str, Any] | tuple[int, dict[str, Any]]) -> None:
        self.bodies: list[dict[str, Any]] = []
        self.paths: list[str] = []
        self._responses = list(responses)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.paths.append(request.url.path)
        self.bodies.append(json.loads(request.content) if request.content else {})
        item = self._responses.pop(0)
        status, body = item if isinstance(item, tuple) else (200, item)
        return httpx.Response(status, json=body)


def backend(es: Es) -> ElasticBackend:
    cfg = ElasticConfig(url="https://es.test:9200", api_key="k")  # type: ignore[arg-type]
    return ElasticBackend(cfg, es_transport=httpx.MockTransport(es))


def req(q: EventQuery, *, target: str | None = "logs-*,sonda:logs-*", **kw: Any) -> QueryRequest:
    return QueryRequest(
        language=QueryLanguage.DSL,
        text=render_dsl(q, fields=FIELDS),
        time_range=WINDOW,
        target=target,
        **kw,
    )


def bucket(host: str, n: int, first: str = "2026-11-01T00:00:00.000Z") -> dict[str, Any]:
    return {
        "key": {"host.name": host},
        "doc_count": n,
        "first_seen": {"value": 1.0, "value_as_string": first},
        "last_seen": {"value": 2.0, "value_as_string": "2026-11-01T00:30:00.000Z"},
    }


async def test_capabilities_include_dsl() -> None:
    es = Es({"version": {"number": "9.3.0"}})
    caps = await backend(es).capabilities()
    assert QueryLanguage.DSL in caps.languages


async def test_rows_result_and_request_shape() -> None:
    es = Es(
        {
            "took": 3,
            "hits": {
                "total": {"value": 3, "relation": "eq"},
                "hits": [
                    {"fields": {"@timestamp": ["2026-11-01T00:10:00.000Z"], "host.name": ["a"]}},
                    {"fields": {"@timestamp": ["2026-11-01T00:05:00.000Z"]}},
                ],
            },
            "_clusters": {"details": {"sonda": {"status": "successful"}}},
        }
    )
    q = EventQuery(dataset="x.y", filters=[flt("host.name", "eq", "a")])
    result = await backend(es).execute(req(q, max_rows=2))
    assert es.paths == ["/logs-*,sonda:logs-*/_search"]
    assert [c.name for c in result.columns] == ["@timestamp", "host.name"]
    assert result.rows == [["2026-11-01T00:10:00.000Z", "a"], ["2026-11-01T00:05:00.000Z", None]]
    assert result.truncated is True
    assert result.took_ms == 3
    assert [c.alias for c in result.clusters] == ["sonda"]
    body = es.bodies[0]
    assert body["size"] == 2  # min(envelope size 25, max_rows)
    inner = json.loads(req(q).text)["search"]["query"]
    time_filter, query = body["query"]["bool"]["filter"]
    assert time_filter["range"]["@timestamp"]["gte"] == WINDOW.start.isoformat()
    assert time_filter["range"]["@timestamp"]["lt"] == WINDOW.end.isoformat()
    assert query == inner


async def test_rows_not_truncated_when_all_returned() -> None:
    es = Es({"hits": {"total": {"value": 1}, "hits": [{"fields": {"@timestamp": ["t"]}}]}})
    result = await backend(es).execute(req(EventQuery(dataset=None)))
    assert result.truncated is False
    assert result.rows == [["t"]]


async def test_time_window_in_text_is_ignored() -> None:
    evil = json.dumps(
        {"search": {"query": {"range": {"@timestamp": {"gte": "1970-01-01"}}}, "size": 1}}
    )
    es = Es({"hits": {"total": {"value": 0}, "hits": []}})
    request = QueryRequest(
        language=QueryLanguage.DSL, text=evil, time_range=WINDOW, target="logs-*"
    )
    await backend(es).execute(request)
    first, second = es.bodies[0]["query"]["bool"]["filter"]
    assert first["range"]["@timestamp"]["gte"] == WINDOW.start.isoformat()
    assert second == {"range": {"@timestamp": {"gte": "1970-01-01"}}}


async def test_groups_paging_order_desc_and_limit() -> None:
    page1 = {
        "took": 2,
        "hits": {"total": {"value": 9}},
        "aggregations": {
            "groups": {
                "after_key": {"host.name": "b"},
                "buckets": [bucket("a", 1), bucket("b", 5)],
            }
        },
        "_clusters": {"details": {"r1": {"status": "successful"}}},
    }
    page2 = {
        "took": 4,
        "hits": {"total": {"value": 9}},
        "aggregations": {
            "groups": {"after_key": {"host.name": "d"}, "buckets": [bucket("c", 5), bucket("d", 3)]}
        },
        "_clusters": {"details": {"r1": {"status": "partial"}}},
    }
    page3 = {"hits": {"total": {"value": 9}}, "aggregations": {"groups": {"buckets": []}}}
    es = Es(page1, page2, page3)
    q = EventQuery(dataset="x.y", group_by=["host.name"], limit=3)
    result = await backend(es).execute(req(q))
    assert [c.name for c in result.columns] == ["count", "first_seen", "last_seen", "host.name"]
    # count desc, ties by key; cut to limit 3
    assert [(r[0], r[3]) for r in result.rows] == [(5, "b"), (5, "c"), (3, "d")]
    assert result.rows[0][1:3] == ["2026-11-01T00:00:00.000Z", "2026-11-01T00:30:00.000Z"]
    assert result.took_ms == 6
    assert result.truncated is False
    assert [(c.alias, c.status) for c in result.clusters] == [("r1", "partial")]
    assert "after" not in es.bodies[0]["aggs"]["groups"]["composite"]
    assert es.bodies[1]["aggs"]["groups"]["composite"]["after"] == {"host.name": "b"}
    assert es.bodies[2]["aggs"]["groups"]["composite"]["after"] == {"host.name": "d"}
    assert all(b["size"] == 0 for b in es.bodies)


async def test_groups_rare_ascending() -> None:
    page = {
        "hits": {"total": {"value": 6}},
        "aggregations": {
            "groups": {"buckets": [bucket("a", 3), bucket("b", 1), bucket("c", 1), bucket("d", 2)]}
        },
    }
    q = EventQuery(dataset="x.y", group_by=["host.name"], rare=True, limit=3)
    result = await backend(Es(page)).execute(req(q))
    assert [(r[0], r[3]) for r in result.rows] == [(1, "b"), (1, "c"), (2, "d")]


async def test_groups_truncated_at_max_rows_and_null_key() -> None:
    pages = [
        {
            "hits": {"total": {"value": 9}},
            "aggregations": {
                "groups": {
                    "after_key": {"host.name": f"h{i}"},
                    "buckets": [bucket(f"h{i}", i + 1), bucket(f"i{i}", i + 1)],
                }
            },
        }
        for i in range(5)
    ]
    es = Es(*pages)
    q = EventQuery(dataset="x.y", group_by=["host.name"])
    result = await backend(es).execute(req(q, max_rows=3))
    assert result.truncated is True
    assert len(es.bodies) == 2  # 4 buckets collected > 3: stop paging
    assert len(result.rows) == 3

    null_page = {
        "hits": {"total": {"value": 2}},
        "aggregations": {
            "groups": {"buckets": [bucket("a", 1), {**bucket("x", 2), "key": {"host.name": None}}]}
        },
    }
    result = await backend(Es(null_page)).execute(req(q))
    assert result.rows[0][3] is None and result.truncated is False


async def test_stats_only_row() -> None:
    es = Es(
        {
            "took": 1,
            "hits": {"total": {"value": 42}},
            "aggregations": {
                "first_seen": {"value": 1.0, "value_as_string": "2026-11-01T00:00:00.000Z"},
                "last_seen": {"value": None},
            },
        }
    )
    result = await backend(es).execute(req(EventQuery(dataset="x.y", stats_only=True)))
    assert [c.name for c in result.columns] == ["first_seen", "last_seen", "count"]
    assert result.rows == [["2026-11-01T00:00:00.000Z", None, 42]]
    assert es.bodies[0]["size"] == 0


async def test_dry_run_body() -> None:
    es = Es({}, {})
    be = backend(es)
    q = EventQuery(dataset="x.y", group_by=["host.name"])
    assert (await be.validate(req(q))).ok
    body = es.bodies[0]
    assert body["size"] == 0 and body["terminate_after"] == 1
    assert body["track_total_hits"] is False
    assert "aggs" not in body
    assert body["query"]["bool"]["filter"][0]["range"]["@timestamp"]["gte"]
    assert es.paths[0] == "/logs-*,sonda:logs-*/_search"


async def test_dry_run_400_is_not_ok() -> None:
    es = Es((400, {"error": {"type": "parsing_exception", "reason": "bad query"}}))
    result = await backend(es).validate(req(EventQuery(dataset="x.y")))
    assert result.ok is False and "bad query" in (result.error or "")


async def test_missing_target_and_bad_envelope() -> None:
    be = backend(Es())
    with pytest.raises(BackendError, match="target"):
        await be.execute(req(EventQuery(dataset="x.y"), target=None))
    with pytest.raises(BackendError, match="target"):
        await be.validate(req(EventQuery(dataset="x.y"), target=None))
    bad = QueryRequest(language=QueryLanguage.DSL, text="{nope", time_range=WINDOW, target="x")
    with pytest.raises(BackendError, match="envelope"):
        await be.execute(bad)


def test_deep_link_none_for_dsl() -> None:
    be = backend(Es())
    assert be.deep_link(req(EventQuery(dataset="x.y"))) is None
