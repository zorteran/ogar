"""The envelope on a PPL-only SIEM (OpenSearch): path choice, messages and the shared executor."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from ogar.backends import search_envelope as envelope
from ogar.backends.base import Capabilities, QueryLanguage, QueryRequest
from ogar.config import Settings
from ogar.domain.models import TimeRange
from ogar.services.events import NO_ESQL_BACKEND, EventService

T0 = datetime(2026, 1, 1, tzinfo=UTC)
WINDOW = TimeRange(start=T0, end=T0 + timedelta(hours=1))


class FakeQuery:
    """Only what ``EventService`` asks of ``QueryService`` for the path decision."""

    def __init__(self, *languages: QueryLanguage) -> None:
        self.languages = languages

    async def backend_capabilities(self, source: str | None = None) -> Capabilities:
        return Capabilities(backend="fake", languages=self.languages)

    def primary_of(self, operation: Any) -> str:
        return "main"


class Ctx:
    operation = object()


async def _no_blocked(operation: Any, tag: str | None) -> list[str]:
    return []


def service(*languages: QueryLanguage) -> EventService:
    return EventService(FakeQuery(*languages), Settings(), _no_blocked)  # type: ignore[arg-type]


@pytest.mark.parametrize("targets", ["logs-*", "logs-*,sonda:logs-*"])
async def test_a_backend_without_esql_but_with_the_envelope_always_searches(targets: str) -> None:
    svc = service(QueryLanguage.PPL, QueryLanguage.DSL)
    assert await svc.uses_search(Ctx(), "main", targets)  # type: ignore[arg-type]
    assert await svc.esql_unavailable_on(Ctx(), "main", targets) == NO_ESQL_BACKEND  # type: ignore[arg-type]


async def test_existing_decisions_are_unchanged() -> None:
    ctx: Any = Ctx()
    elastic = service(QueryLanguage.ESQL, QueryLanguage.EQL, QueryLanguage.DSL)
    assert not await elastic.uses_search(ctx, "main", "logs-*")  # local target: ES|QL
    assert not await elastic.uses_search(ctx, "main", "sonda:logs-*")  # nothing blocked: ES|QL
    # a backend with neither ES|QL nor the envelope has nothing to switch to
    assert not await service(QueryLanguage.PPL).uses_search(ctx, "main", "logs-*")
    assert not await service(QueryLanguage.ESQL).uses_search(ctx, "main", "sonda:logs-*")


def _resp(body: dict[str, Any], status: int = 200) -> httpx.Response:
    return httpx.Response(status, json=body)


def _request(text: dict[str, Any], **over: Any) -> QueryRequest:
    base: dict[str, Any] = {
        "language": QueryLanguage.DSL,
        "text": json.dumps(text),
        "time_range": WINDOW,
        "target": "logs-*",
    }
    return QueryRequest(**(base | over))


async def test_time_window_is_injected_and_dry_run_is_a_cheap_probe() -> None:
    sent: list[tuple[str, dict[str, Any]]] = []

    async def post(path: str, body: dict[str, Any], timeout_s: float) -> httpx.Response:
        sent.append((path, body))
        return _resp({"hits": {"hits": []}})

    req = _request({"search": {"query": {"term": {"a": {"value": 1}}}, "size": 5, "aggs": {}}})
    assert (await envelope.validate(post, req, "@timestamp")).ok
    path, body = sent[0]
    assert path == "/logs-*/_search"
    assert body["size"] == 0 and body["terminate_after"] == 1 and body["track_total_hits"] is False
    window = body["query"]["bool"]["filter"][0]["range"]["@timestamp"]
    assert window["gte"] == T0.isoformat() and window["lt"] == (T0 + timedelta(hours=1)).isoformat()


async def test_a_400_is_a_verdict_not_an_error() -> None:
    async def post(path: str, body: dict[str, Any], timeout_s: float) -> httpx.Response:
        return _resp({"error": {"reason": "bad range"}}, 400)

    verdict = await envelope.validate(post, _request({"search": {}}), "@timestamp")
    assert verdict.ok is False and "bad range" in (verdict.error or "")


async def test_groups_page_sort_and_recount_numeric_buckets() -> None:
    pages = [
        {
            "aggregations": {
                "groups": {
                    "buckets": [
                        {"key": {"sizes": 7}, "doc_count": 52},  # one document twice: [7, 7, 300]
                        {"key": {"sizes": 300}, "doc_count": 26},
                    ],
                    "after_key": {"sizes": 300},
                }
            }
        },
        {"aggregations": {"groups": {"buckets": []}}},
    ]
    recounted: list[list[dict[str, Any]]] = []

    async def post(path: str, body: dict[str, Any], timeout_s: float) -> httpx.Response:
        return _resp(pages.pop(0))

    async def recount(
        path: str, search: dict[str, Any], by: list[str], keys: list[dict[str, Any]], t: float
    ) -> list[int]:
        recounted.append(keys)
        return [26, 26]

    text = {
        "search": {
            "query": {"match_all": {}},
            "size": 0,
            "aggs": {"groups": {"composite": {"size": 1000, "sources": []}}},
        },
        "buckets": {"by": ["sizes"], "order": "desc", "limit": 10},
    }
    result = await envelope.execute(post, _request(text), "@timestamp", recount=recount)
    assert [row[0] for row in result.rows] == [26, 26] and recounted == [
        [{"sizes": 7}, {"sizes": 300}]
    ]
    # keyword keys cannot be double counted: no recount request
    recounted.clear()
    pages[:] = [
        {"aggregations": {"groups": {"buckets": [{"key": {"h": "a"}, "doc_count": 3}]}}},
    ]
    text["buckets"]["by"] = ["h"]
    await envelope.execute(post, _request(text), "@timestamp", recount=recount)
    assert recounted == []


def test_needs_recount_only_for_numeric_like_keys() -> None:
    assert envelope.needs_recount([{"key": {"p": 443}}], ["p"])
    assert envelope.needs_recount([{"key": {"b": True}}], ["b"])
    assert not envelope.needs_recount([{"key": {"h": "x", "i": None}}], ["h", "i"])
