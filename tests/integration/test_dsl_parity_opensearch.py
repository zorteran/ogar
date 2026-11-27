"""The search envelope on OpenSearch must return what it returns on Elasticsearch.

Both engines run in containers (``OGAR_TEST_ES_URL`` / ``OGAR_TEST_OS_URL`` point at running ones).
The corpus and the ``CASES`` are those of ``test_dsl_parity`` (ES|QL vs envelope on Elasticsearch);
here the same ~70 structured queries are rendered as envelopes, executed on both engines through
their backends and compared. Seeding goes through plain HTTP clients, never through a backend.

A case that legitimately differs on OpenSearch is listed in ``KNOWN_DIFFERENCES`` with the reason;
it is still executed (it must not raise) and the difference is asserted, so a fixed or changed
difference fails the test instead of passing silently.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from ogar.analytics.query_builder import render_dsl
from ogar.backends.base import FieldInfo, QueryLanguage, QueryRequest, QueryResult
from ogar.backends.elastic import ElasticBackend
from ogar.backends.opensearch import OpenSearchBackend
from ogar.config import ElasticConfig
from tests.integration import es_fixture
from tests.integration.test_dsl_parity import (
    CASES,
    INDEX,
    PATTERN,
    TEMPLATE,
    WINDOW,
    as_rows,
    docs,
    key_of,
    q,
)

pytestmark = pytest.mark.integration

#: case -> why OpenSearch 2.19 answers differently from Elasticsearch 9.3 (see the test body for
#: what exactly is compared). Empty while the two agree on the whole corpus.
KNOWN_DIFFERENCES: dict[str, str] = {}

ORDERED = ("rows_sort", "rows_limit", "rows_default")


async def _seed(url: str, wait: bool = True) -> None:
    async with httpx.AsyncClient(base_url=url, timeout=60) as admin:
        if wait:
            await es_fixture._wait_ready(admin)
        (await admin.put("/_index_template/ogar-dslparity", json=TEMPLATE)).raise_for_status()
        await admin.delete(f"/{INDEX}", params={"ignore_unavailable": "true"})
        lines: list[str] = []
        for doc in docs():
            lines.append(json.dumps({"index": {"_index": INDEX}}))
            lines.append(json.dumps(doc))
        response = await admin.post(
            "/_bulk",
            params={"refresh": "true"},
            content="\n".join(lines) + "\n",
            headers={"Content-Type": "application/x-ndjson"},
        )
        response.raise_for_status()
        assert not response.json()["errors"], response.text[:500]


@pytest.fixture
async def engines() -> Any:
    es_url, os_url = es_fixture.es_url(), es_fixture.os_url()
    await _seed(es_url)
    await _seed(os_url)
    es = ElasticBackend(ElasticConfig(url=es_url, verify_tls=False))
    os_ = OpenSearchBackend(ElasticConfig(url=os_url, verify_tls=False))
    try:
        yield es, os_
    finally:
        await es.aclose()
        await os_.aclose()


def _request(text: str, **over: Any) -> QueryRequest:
    base: dict[str, Any] = {
        "language": QueryLanguage.DSL,
        "text": text,
        "time_range": WINDOW,
        "target": PATTERN,
    }
    return QueryRequest(**(base | over))


async def _both(
    engines: tuple[ElasticBackend, OpenSearchBackend], case: str
) -> tuple[QueryResult, QueryResult, dict[str, FieldInfo], dict[str, FieldInfo]]:
    es, os_ = engines
    es_fields, os_fields = await es.field_caps([PATTERN]), await os_.field_caps([PATTERN])
    query = CASES[case]
    on_es = await es.execute(_request(render_dsl(query, fields=es_fields, max_limit=1000)))
    on_os = await os_.execute(_request(render_dsl(query, fields=os_fields, max_limit=1000)))
    return on_es, on_os, es_fields, os_fields


async def test_opensearch_declares_the_envelope() -> None:
    await _seed(es_fixture.os_url())  # also waits until the container answers
    os_ = OpenSearchBackend(ElasticConfig(url=es_fixture.os_url(), verify_tls=False))
    try:
        caps = await os_.capabilities()
    finally:
        await os_.aclose()
    assert QueryLanguage.DSL in caps.languages and QueryLanguage.PPL in caps.languages


@pytest.mark.parametrize("case", list(CASES))
async def test_envelope_on_opensearch_matches_elasticsearch(
    engines: tuple[ElasticBackend, OpenSearchBackend], case: str
) -> None:
    on_es, on_os, es_fields, os_fields = await _both(engines, case)
    same = (
        [c.name for c in on_os.columns] == [c.name for c in on_es.columns]
        and on_os.truncated == on_es.truncated
        and (
            as_rows(on_os) == as_rows(on_es)
            if case.startswith(ORDERED)
            else sorted(map(key_of, as_rows(on_os))) == sorted(map(key_of, as_rows(on_es)))
        )
    )
    if case in KNOWN_DIFFERENCES:
        assert not same, f"{case} no longer differs: drop it from KNOWN_DIFFERENCES"
        return
    keys_es, keys_os = set(map(key_of, as_rows(on_es))), set(map(key_of, as_rows(on_os)))
    only_es = [r for r in as_rows(on_es) if key_of(r) not in keys_os]
    only_os = [r for r in as_rows(on_os) if key_of(r) not in keys_es]
    assert same, (case, "only ES:", only_es[:6], "only OS:", only_os[:6])
    assert set(os_fields) == set(es_fields)


async def test_known_differences_name_real_cases() -> None:
    assert set(KNOWN_DIFFERENCES) <= set(CASES)


async def test_corpus_is_not_trivial_on_opensearch(
    engines: tuple[ElasticBackend, OpenSearchBackend],
) -> None:
    _, os_ = engines
    fields = await os_.field_caps([PATTERN])
    nonempty = 0
    for name, query in CASES.items():
        r = await os_.execute(_request(render_dsl(query, fields=fields, max_limit=1000)))
        nonempty += bool(r.rows) and name != "rows_empty"
    assert nonempty >= len(CASES) - 2


async def test_group_truncation_dry_run_and_bad_request_on_opensearch(
    engines: tuple[ElasticBackend, OpenSearchBackend],
) -> None:
    _, os_ = engines
    fields = await os_.field_caps([PATTERN])
    request = _request(
        render_dsl(q(group_by=["host.name", "source.ip"], limit=100), fields=fields),
        max_rows=10,
    )
    result = await os_.execute(request)
    assert result.truncated is True and len(result.rows) == 10
    assert (await os_.validate(request)).ok
    # a malformed clause is a verdict of the dry run, not an exception
    bad = _request(json.dumps({"search": {"query": {"range": {"event.duration": {"gte": "x"}}}}}))
    verdict = await os_.validate(bad)
    assert verdict.ok is False and verdict.error


async def test_opensearch_composite_counts_duplicate_numeric_values_twice(
    engines: tuple[ElasticBackend, OpenSearchBackend],
) -> None:
    """Why ``OpenSearchBackend._recount`` exists, measured with raw requests: a document holding
    ``sizes: [7, 7, 300]`` is counted twice in the bucket of 7 by OpenSearch's ``composite`` and
    once by Elasticsearch's. If this test fails, OpenSearch fixed it and the recount can go."""
    source = {"s": {"terms": {"field": "sizes"}}}
    body = {
        "size": 0,
        "query": {"term": {"event.dataset": {"value": "a.b"}}},
        "aggs": {"g": {"composite": {"size": 1000, "sources": [source]}}},
    }
    counts = {}
    for name, url in (("es", es_fixture.es_url()), ("os", es_fixture.os_url())):
        async with httpx.AsyncClient(base_url=url, timeout=60) as client:
            data = (await client.post(f"/{PATTERN}/_search", json=body)).json()
        counts[name] = {b["key"]["s"]: b["doc_count"] for b in data["aggregations"]["g"]["buckets"]}
    assert counts["os"][7] == 2 * counts["es"][7]
    assert {k: v for k, v in counts["os"].items() if k != 7} == {
        k: v for k, v in counts["es"].items() if k != 7
    }
