"""ES|QL and Search API renderings of the same EventQuery must return the same rows.

Real Elasticsearch (testcontainers or ``OGAR_TEST_ES_URL``); 200 documents with nulls in every
optional field. Both languages go through ``ElasticBackend.execute``.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from ogar.analytics.query_builder import EventQuery, Filter, render_dsl, render_esql
from ogar.backends.base import FieldInfo, QueryLanguage, QueryRequest, QueryResult
from ogar.backends.elastic import ElasticBackend
from ogar.domain.models import TimeRange
from tests.integration import es_fixture

pytestmark = pytest.mark.integration

INDEX = "dslparity-1"
PATTERN = "dslparity-*"
START = datetime(2026, 1, 1, tzinfo=UTC)
WINDOW = TimeRange(start=START - timedelta(hours=1), end=START + timedelta(days=1))

TEMPLATE = {
    "index_patterns": [PATTERN],
    "priority": 600,
    "template": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "event": {
                    "properties": {
                        "dataset": {"type": "keyword"},
                        "code": {"type": "keyword"},
                        "duration": {"type": "long"},
                        "ended": {"type": "date"},
                        "type": {"type": "keyword"},
                    }
                },
                "related": {"properties": {"ip": {"type": "ip"}}},
                "sizes": {"type": "long"},
                "host": {"properties": {"name": {"type": "keyword"}}},
                "source": {"properties": {"ip": {"type": "ip"}}},
                "destination": {"properties": {"port": {"type": "long"}}},
                "tls": {"properties": {"established": {"type": "boolean"}}},
                "message": {"type": "text", "fields": {"raw": {"type": "keyword"}}},
            }
        },
    },
}


def docs() -> list[dict[str, Any]]:
    out = []
    for i in range(200):
        d: dict[str, Any] = {
            "@timestamp": (START + timedelta(seconds=i)).isoformat(),
            "event": {"dataset": "a.b" if i % 5 else "c.d"},
            "message": f"User Alice-{i % 4} logged_in *now* from {'lab' if i % 2 else 'dmz'}",
        }
        if i % 7:
            d["host"] = {"name": f"Host-{i % 6}"}
        if i % 9:
            d["source"] = {"ip": f"10.{i % 3}.{i % 5}.{i % 11 + 1}"}
        if i % 4:
            d["destination"] = {"port": [22, 80, 443, 8080][i % 4]}
        if i % 3 != 2:
            d["tls"] = {"established": bool(i % 2)}
        if i % 6:
            d["event"]["code"] = str(4600 + i % 5)
        if i % 8:
            d["event"]["duration"] = i * 10
            d["event"]["ended"] = (START + timedelta(hours=i)).isoformat()
        # multi-valued fields: a list in two thirds of the documents, a scalar or nothing else
        if i % 3 == 0:
            d["event"]["type"] = ["connection", "end"]
            d["related"] = {"ip": [f"10.{i % 3}.0.{i % 7 + 1}", f"192.168.0.{i % 4 + 1}"]}
            d["sizes"] = [i % 5, 100 + i % 7]
        elif i % 3 == 1:
            d["event"]["type"] = "start"
            d["related"] = {"ip": f"172.16.0.{i % 4 + 1}"}
            d["sizes"] = 50 + i % 3
        elif i % 2:
            d["event"]["type"] = ["Connection", "denied", "end-user"]
            d["sizes"] = [7, 7, 300]
        out.append(d)
    return out


def f(field: str, op: str = "eq", *values: str) -> Filter:
    return Filter(field=field, op=op, values=list(values))  # type: ignore[arg-type]


def q(**kw: Any) -> EventQuery:
    kw.setdefault("dataset", "a.b")
    kw.setdefault("limit", 100)
    return EventQuery(**kw)


CASES: dict[str, EventQuery] = {
    "rows_default": q(filters=[f("host.name", "eq", "Host-1")]),
    "rows_two_values": q(filters=[f("host.name", "eq", "Host-1", "Host-2")], limit=30),
    "rows_ne_null_safe": q(filters=[f("host.name", "ne", "Host-1")], limit=100),
    "rows_ne_many": q(filters=[f("host.name", "ne", "Host-1", "Host-2")], limit=100),
    "rows_no_dataset": q(dataset=None, filters=[f("event.code", "eq", "4601")], limit=100),
    "rows_contains_ci": q(filters=[f("message.raw", "contains", "ALICE-1")]),
    "rows_contains_escaped": q(filters=[f("message.raw", "contains", "*now*")]),
    "rows_contains_underscore": q(filters=[f("message.raw", "contains", "logged_in")]),
    "rows_starts_with": q(filters=[f("host.name", "starts_with", "host-3")]),
    "rows_ends_with": q(filters=[f("host.name", "ends_with", "-4")]),
    "rows_contains_multi": q(filters=[f("message.raw", "contains", "alice-1", "alice-2")]),
    "rows_number_eq": q(filters=[f("destination.port", "eq", "443")]),
    "rows_number_multi": q(filters=[f("destination.port", "eq", "22", "80")]),
    "rows_number_ne": q(filters=[f("destination.port", "ne", "443")]),
    "rows_number_gt": q(filters=[f("destination.port", "gt", "100")]),
    "rows_number_range_or": q(filters=[f("event.duration", "lt", "50", "1900")], limit=100),
    "rows_number_float": q(filters=[f("event.duration", "gte", "1500.5")]),
    "rows_ip_eq": q(filters=[f("source.ip", "eq", "10.1.1.2")], dataset=None),
    "rows_ip_cidr": q(filters=[f("source.ip", "eq", "10.1.0.0/16")], limit=100),
    "rows_ip_mixed": q(filters=[f("source.ip", "eq", "10.1.1.2", "10.2.0.0/24")], limit=100),
    "rows_ip_ne_cidr": q(filters=[f("source.ip", "ne", "10.0.0.0/8")]),
    "rows_ip_ne_null_safe": q(filters=[f("source.ip", "ne", "10.1.0.0/16")], limit=100),
    "rows_date_gt": q(filters=[f("event.ended", "gt", "2026-01-03T00:00:00Z")], limit=100),
    "rows_date_lte_multi": q(
        filters=[f("event.ended", "lte", "2026-01-01T05:00:00Z", "2026-01-05T00:00:00Z")]
    ),
    "rows_bool_true": q(filters=[f("tls.established", "eq", "true")], limit=100),
    "rows_bool_ne": q(filters=[f("tls.established", "ne", "true")], limit=100),
    "rows_exists": q(filters=[f("host.name", "exists")], limit=100),
    "rows_missing": q(filters=[f("host.name", "missing")], limit=100),
    "rows_missing_and_cmp": q(
        filters=[f("host.name", "missing"), f("destination.port", "gt", "1")], limit=100
    ),
    "rows_any_of": q(
        any_of=[f("host.name", "eq", "Host-1"), f("destination.port", "eq", "22")], limit=100
    ),
    "rows_any_of_ne": q(
        any_of=[f("host.name", "eq", "Host-1"), f("source.ip", "ne", "10.0.0.0/8")],
        filters=[f("event.code", "exists")],
        limit=100,
    ),
    "rows_show": q(
        filters=[f("event.code", "eq", "4602")], show=["host.name", "source.ip", "tls.established"]
    ),
    "rows_sort_asc": q(filters=[f("host.name", "eq", "Host-1")], sort=("@timestamp", "asc")),
    "rows_sort_field": q(
        filters=[f("event.duration", "exists")], sort=("event.duration", "desc"), limit=10
    ),
    "rows_limit": q(filters=[f("host.name", "exists")], limit=7),
    "rows_empty": q(filters=[f("host.name", "eq", "nope")]),
    "group_host": q(group_by=["host.name"], limit=100),
    "group_host_filter": q(group_by=["host.name"], filters=[f("destination.port", "gt", "1")]),
    "group_two": q(group_by=["host.name", "destination.port"], limit=100),
    "group_ip": q(group_by=["source.ip"], limit=1000),
    "group_bool": q(group_by=["tls.established"], limit=100),
    "group_code_rare": q(group_by=["event.code"], rare=True, limit=100),
    "group_no_dataset": q(group_by=["event.dataset"], dataset=None, limit=100),
    "group_any_of": q(
        group_by=["host.name"],
        any_of=[f("event.code", "eq", "4600"), f("event.code", "eq", "4601")],
        limit=100,
    ),
    # multi-valued fields: a condition holds when ANY value satisfies it, in both languages
    "mv_eq": q(filters=[f("event.type", "eq", "end")], limit=100),
    "mv_eq_two": q(filters=[f("event.type", "eq", "start", "denied")], limit=100),
    "mv_ne": q(filters=[f("event.type", "ne", "end")], limit=100),
    "mv_ne_two": q(filters=[f("event.type", "ne", "end", "start")], limit=100),
    "mv_contains": q(filters=[f("event.type", "contains", "CONN")], limit=100),
    "mv_starts_with": q(filters=[f("event.type", "starts_with", "den")], limit=100),
    "mv_starts_first": q(filters=[f("event.type", "starts_with", "conn")], limit=100),
    "mv_ends_with": q(filters=[f("event.type", "ends_with", "nd")], limit=100),
    "mv_ends_last": q(filters=[f("event.type", "ends_with", "-user")], limit=100),
    "mv_ip_eq": q(filters=[f("related.ip", "eq", "192.168.0.2")], limit=100),
    "mv_ip_cidr": q(filters=[f("related.ip", "eq", "192.168.0.0/24")], limit=100),
    "mv_ip_ne_cidr": q(filters=[f("related.ip", "ne", "10.0.0.0/8")], limit=100),
    "mv_num_eq": q(filters=[f("sizes", "eq", "7")], limit=100),
    "mv_num_ne": q(filters=[f("sizes", "ne", "7", "51")], limit=100),
    "mv_num_gt": q(filters=[f("sizes", "gt", "102")], limit=100),
    "mv_num_lte": q(filters=[f("sizes", "lte", "1")], limit=100),
    "mv_num_between": q(filters=[f("sizes", "gt", "10"), f("sizes", "lt", "60")], limit=100),
    "mv_any_of": q(any_of=[f("event.type", "eq", "denied"), f("sizes", "gte", "106")], limit=100),
    "mv_show": q(
        filters=[f("event.code", "eq", "4602")], show=["event.type", "related.ip", "sizes"]
    ),
    "mv_group": q(group_by=["event.type"], limit=100),
    "mv_group_two": q(group_by=["event.type", "host.name"], limit=100),
    "mv_group_ip_filtered": q(
        group_by=["related.ip"], filters=[f("event.type", "eq", "end")], limit=1000
    ),
    "mv_group_num": q(group_by=["sizes"], limit=1000),
    "stats_all": q(stats_only=True),
    "stats_filtered": q(stats_only=True, filters=[f("host.name", "eq", "Host-2")]),
    "stats_empty": q(stats_only=True, filters=[f("host.name", "eq", "nope")]),
}


async def run(backend: ElasticBackend, request: QueryRequest) -> QueryResult:
    return await backend.execute(request)


def as_rows(result: QueryResult) -> list[dict[str, Any]]:
    return [
        {c.name: _norm(v) for c, v in zip(result.columns, row, strict=True)} for row in result.rows
    ]


def _norm(value: Any) -> Any:
    if isinstance(
        value, list
    ):  # multi-valued cell: the order of values is not part of the contract
        return sorted((_norm(v) for v in value), key=repr)
    if isinstance(value, str) and len(value) >= 19 and value[4] == "-" and value[10] == "T":
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC).isoformat()
    return value


def key_of(row: dict[str, Any]) -> str:
    return repr(sorted((k, repr(v)) for k, v in row.items()))


@pytest.fixture
async def backend() -> Any:
    url = es_fixture.es_url()
    async with httpx.AsyncClient(base_url=url, timeout=60) as admin:
        await es_fixture._wait_ready(admin)
        (await admin.put("/_index_template/ogar-dslparity", json=TEMPLATE)).raise_for_status()
    async with es_fixture.seeded_elastic_backend({INDEX: docs()}) as be:
        yield be


@pytest.fixture
async def fields(backend: ElasticBackend) -> dict[str, FieldInfo]:
    return await backend.field_caps([PATTERN])


@pytest.mark.parametrize("case", list(CASES))
async def test_dsl_matches_esql(
    backend: ElasticBackend, fields: dict[str, FieldInfo], case: str
) -> None:
    query = CASES[case]
    esql = render_esql(query, source=PATTERN, fields=fields, max_limit=1000)
    dsl = render_dsl(query, fields=fields, max_limit=1000)
    r_esql = await run(
        backend, QueryRequest(language=QueryLanguage.ESQL, text=esql, time_range=WINDOW)
    )
    r_dsl = await run(
        backend,
        QueryRequest(language=QueryLanguage.DSL, text=dsl, time_range=WINDOW, target=PATTERN),
    )
    assert [c.name for c in r_dsl.columns] == [c.name for c in r_esql.columns], case
    assert r_dsl.truncated == r_esql.truncated, (case, esql)
    a, b = as_rows(r_esql), as_rows(r_dsl)
    if case.startswith("rows_sort") or case in ("rows_limit", "rows_default"):
        assert b == a, (case, esql)  # ordered comparison: timestamps / durations are unique
    else:
        assert sorted(map(key_of, b)) == sorted(map(key_of, a)), (case, esql)
    if case.startswith("rows_") and "limit" not in case:
        assert len(a) == len(b)


async def test_corpus_is_not_trivial(backend: ElasticBackend, fields: dict[str, FieldInfo]) -> None:
    nonempty = 0
    for name, query in CASES.items():
        r = await run(
            backend,
            QueryRequest(
                language=QueryLanguage.DSL,
                text=render_dsl(query, fields=fields, max_limit=1000),
                time_range=WINDOW,
                target=PATTERN,
            ),
        )
        nonempty += bool(r.rows) and name != "rows_empty"
    assert nonempty >= len(CASES) - 2


async def test_dsl_group_truncation_and_dry_run(
    backend: ElasticBackend, fields: dict[str, FieldInfo]
) -> None:
    query = q(group_by=["host.name", "source.ip"], limit=100)
    request = QueryRequest(
        language=QueryLanguage.DSL,
        text=render_dsl(query, fields=fields),
        time_range=WINDOW,
        target=PATTERN,
        max_rows=10,
    )
    result = await backend.execute(request)
    assert result.truncated is True and len(result.rows) == 10
    assert (await backend.validate(request)).ok
