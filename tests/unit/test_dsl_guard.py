"""Guard for the search envelope (QueryLanguage.DSL): allowlist, scope, field check."""

from __future__ import annotations

import json
from typing import Any

import pytest

from ogar.backends.base import (
    Capabilities,
    Column,
    QueryLanguage,
    QueryRequest,
    QueryResult,
    ValidationResult,
)
from ogar.backends.memory.siem import MemorySiemBackend
from ogar.db.session import SessionFactory
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.guard import dsl_inspect
from ogar.guard.policy import PolicyViolation
from ogar.services.query import QueryContext, QueryService, QueryStatus

DSL = QueryLanguage.DSL


def env(search: dict[str, Any], buckets: dict[str, Any] | None = None) -> str:
    body: dict[str, Any] = {"search": search}
    if buckets is not None:
        body["buckets"] = buckets
    return json.dumps(body)


ROWS = {
    "query": {
        "bool": {
            "filter": [
                {"term": {"event.dataset": {"value": "zeek.connection"}}},
                {"terms": {"destination.port": [80, 443]}},
                {
                    "wildcard": {
                        "dns.question.name": {"value": "*.example", "case_insensitive": True}
                    }
                },
                {"range": {"network.bytes": {"gte": 10}}},
                {
                    "bool": {
                        "should": [{"exists": {"field": "source.ip"}}],
                        "minimum_should_match": 1,
                    }
                },
            ],
            "must_not": [{"term": {"source.ip": {"value": "10.0.0.0/8"}}}],
        }
    },
    "size": 25,
    "_source": False,
    "fields": ["source.ip", {"field": "@timestamp", "format": "strict_date_optional_time"}],
    "sort": [{"@timestamp": "desc"}],
    "track_total_hits": True,
}

GROUPS = {
    "query": {"match_all": {}},
    "size": 0,
    "aggs": {
        "groups": {
            "composite": {
                "size": 1000,
                "sources": [
                    {"source.ip": {"terms": {"field": "source.ip", "missing_bucket": True}}}
                ],
            },
            "aggs": {"first_seen": {"min": {"field": "@timestamp"}}},
        }
    },
}
BUCKETS = {"by": ["source.ip"], "order": "asc", "limit": 25}


def test_allowed_shapes_report_their_fields() -> None:
    rows = dsl_inspect.inspect(env(ROWS))
    assert rows.shape == "rows"
    assert rows.referenced_fields == {
        "event.dataset",
        "destination.port",
        "dns.question.name",
        "network.bytes",
        "source.ip",
        "@timestamp",
    }
    groups = dsl_inspect.inspect(env(GROUPS, BUCKETS))
    assert groups.shape == "groups" and groups.referenced_fields == {"source.ip", "@timestamp"}
    stats = dsl_inspect.inspect(
        env({"size": 0, "aggs": {"last": {"max": {"field": "@timestamp"}}}})
    )
    assert stats.shape == "stats"


@pytest.mark.parametrize(
    "search",
    [
        {"query": {"script": {"script": "true"}}},
        {"query": {"script_score": {"query": {"match_all": {}}, "script": {"source": "1"}}}},
        {"query": {"query_string": {"query": "*"}}},
        {"query": {"terms": {"source.ip": {"index": "secret-hr", "id": "1", "path": "ips"}}}},
        {"query": {"has_child": {"type": "x", "query": {"match_all": {}}}}},
        {"query": {"match_all": {}}, "runtime_mappings": {"x": {"type": "keyword"}}},
        {"query": {"match_all": {}}, "script_fields": {"x": {"script": "1"}}},
        {"query": {"match_all": {}}, "pit": {"id": "abc"}},
        {"query": {"match_all": {}}, "_source": True},
        {"query": {"match_all": {}}, "sort": [{"_script": {"type": "number", "script": "1"}}]},
        {"query": {"term": {"a": {"value": "x", "boost": 2}}}},
        {"size": 0, "aggs": {"x": {"scripted_metric": {"map_script": "1"}}}},
        {"size": 0, "aggs": {"x": {"terms": {"field": "a", "script": "1"}}}},
        {"size": 0, "aggs": {"x": {"significant_text": {"field": "a"}}}},
        {
            "size": 0,
            "aggs": {
                "groups": {
                    "composite": {"size": 10, "sources": [{"a": {"terms": {"script": "1"}}}]}
                }
            },
        },
        {
            "size": 0,
            "aggs": {
                "groups": {
                    "composite": {
                        "size": 10,
                        "after": {"a": "x"},
                        "sources": [{"a": {"terms": {"field": "a"}}}],
                    }
                }
            },
        },
    ],
)
def test_everything_off_the_allowlist_is_a_policy_violation(search: dict[str, Any]) -> None:
    buckets = (
        {"by": ["a"], "order": "asc", "limit": 5} if "groups" in search.get("aggs", {}) else None
    )
    with pytest.raises(PolicyViolation):
        dsl_inspect.inspect(env(search, buckets))


def test_unknown_top_level_key_and_index_in_body_are_refused() -> None:
    with pytest.raises(PolicyViolation):
        dsl_inspect.inspect(json.dumps({"search": {"size": 0}, "index": "secret-hr"}))
    with pytest.raises(PolicyViolation):
        dsl_inspect.inspect(env({"query": {"match_all": {}}, "indices_boost": [{"secret-hr": 2}]}))


@pytest.mark.parametrize(
    "text",
    [
        "FROM logs-* | LIMIT 1",
        "[]",
        json.dumps({"search": {"size": 10_001}}),
        json.dumps({"search": {"size": 5, "aggs": {"a": {"max": {"field": "x"}}}}}),
        json.dumps({"search": GROUPS}),  # groups without buckets
        json.dumps({"search": {"size": 1}, "buckets": BUCKETS}),  # buckets without groups
        json.dumps({"search": GROUPS, "buckets": BUCKETS | {"by": ["other"]}}),
        json.dumps({"search": {"query": {"term": {"bad field": {"value": 1}}}}}),
        json.dumps({"search": {"query": {"terms": {"a": []}}}}),
        json.dumps({"search": {"query": {"match_all": {}}, "fields": ["*"]}}),
    ],
)
def test_malformed_envelopes_are_syntax_errors(text: str) -> None:
    with pytest.raises(dsl_inspect.DslSyntaxError):
        dsl_inspect.inspect(text)


def test_depth_and_size_limits() -> None:
    node: dict[str, Any] = {"match_all": {}}
    for _ in range(dsl_inspect.MAX_DEPTH + 1):
        node = {"bool": {"filter": [node]}}
    with pytest.raises(dsl_inspect.DslSyntaxError):
        dsl_inspect.inspect(env({"query": node}))
    big = {"query": {"terms": {"a": ["x" * 2000] * 20}}}
    with pytest.raises(dsl_inspect.DslSyntaxError):
        dsl_inspect.inspect(env(big))


# ------------------------------------------------------------------ through the query service


class SearchBackend(MemorySiemBackend):
    """Memory backend that claims the search envelope and records what reaches it."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.searched: list[QueryRequest] = []

    async def capabilities(self) -> Capabilities:
        caps = await super().capabilities()
        return caps.model_copy(update={"languages": (QueryLanguage.ESQL, DSL)})

    async def validate(self, request: QueryRequest) -> ValidationResult:
        if request.language is DSL:
            return ValidationResult(ok=True)
        return await super().validate(request)

    async def execute(self, request: QueryRequest) -> QueryResult:
        if request.language is DSL:
            self.searched.append(request)
            return QueryResult(columns=[Column(name="source.ip", type="ip")], rows=[["10.0.0.5"]])
        return await super().execute(request)


@pytest.fixture
def search_service(
    sessions: SessionFactory, backend: MemorySiemBackend, evidence_store: FilesystemEvidenceStore
) -> tuple[QueryService, SearchBackend]:
    fake = SearchBackend(backend.indices)
    return QueryService(sessions, fake, evidence_store), fake


def _simple(field: str = "source.ip") -> str:
    return env({"query": {"exists": {"field": field}}, "size": 5, "fields": [field]})


async def test_envelope_runs_inside_scope_and_lands_in_the_ledger(
    search_service: tuple[QueryService, SearchBackend], ctx: QueryContext
) -> None:
    service, fake = search_service
    out = await service.run(ctx, language=DSL, text=_simple(), target="logs-zeek*")
    assert out.status is QueryStatus.OK and out.evidence_ref
    assert [r.target for r in fake.searched] == ["logs-zeek*"]


async def test_envelope_cannot_leave_the_scope_or_skip_the_field_check(
    search_service: tuple[QueryService, SearchBackend], ctx: QueryContext
) -> None:
    service, fake = search_service
    for target in ("secret-hr", "logs-zeek*,secret-hr", "*", "other:logs-zeek*", None):
        out = await service.run(ctx, language=DSL, text=_simple(), target=target)
        assert out.status is QueryStatus.REJECTED_SCOPE, target
    out = await service.run(ctx, language=DSL, text=_simple("no.such.field"), target="logs-zeek*")
    assert out.status is QueryStatus.REJECTED_VALIDATION and "no.such.field" in (out.reason or "")
    script = env({"query": {"script": {"script": "true"}}})
    out = await service.run(ctx, language=DSL, text=script, target="logs-zeek*")
    assert out.status is QueryStatus.REJECTED_POLICY
    out = await service.run(ctx, language=DSL, text="not json", target="logs-zeek*")
    assert out.status is QueryStatus.REJECTED_VALIDATION
    assert fake.searched == []
