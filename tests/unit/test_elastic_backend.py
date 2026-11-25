"""Elastic backend against a mocked transport: request shaping and the read-only allowlist."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import httpx
import pytest

from ogar.backends.base import BackendError, QueryLanguage, QueryRequest, WriteBlockedError
from ogar.backends.elastic import ElasticBackend
from ogar.backends.elastic.client import ES_ALLOWLIST, KIBANA_ALLOWLIST, ReadOnlyHttp, check_allowed
from ogar.config import ElasticConfig
from ogar.domain.models import TimeRange
from tests.conftest import T0

WINDOW = TimeRange(start=T0, end=T0 + timedelta(hours=1))


class Recorder:
    def __init__(self, responses: dict[str, Any]) -> None:
        self.requests: list[httpx.Request] = []
        self._responses = responses

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        body = self._responses.get(request.url.path, {})
        status = 200
        if isinstance(body, tuple):
            status, body = body
        return httpx.Response(status, json=body)


def _backend(es: Recorder, kibana: Recorder | None = None) -> ElasticBackend:
    cfg = ElasticConfig(
        url="https://es.test:9200",
        kibana_url="https://kibana.test:5601" if kibana else None,
        kibana_space="dev",
        api_key="secret-key",  # type: ignore[arg-type]
    )
    return ElasticBackend(
        cfg,
        es_transport=httpx.MockTransport(es),
        kibana_transport=httpx.MockTransport(kibana) if kibana else None,
    )


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("PUT", "/logs-a/_doc/1"),
        ("POST", "/logs-a/_doc"),
        ("DELETE", "/logs-a"),
        ("POST", "/_bulk"),
        ("POST", "/logs-a/_bulk"),
        ("POST", "/logs-a/_update_by_query"),
        ("POST", "/logs-a/_delete_by_query"),
        ("PUT", "/_index_template/x"),
        ("POST", "/_security/api_key"),
        ("PUT", "/_cluster/settings"),
        ("POST", "/_reindex"),
        ("POST", "/_query/async"),
        ("GET", "/_cat/indices"),
        ("POST", "/logs-a/../_bulk/_search"),
        ("POST", "/_all/_search/../../_bulk"),
        ("POST", "/_security/_search"),
        ("GET", "/_query"),
    ],
)
def test_es_allowlist_blocks_everything_that_is_not_a_known_read(method: str, path: str) -> None:
    with pytest.raises(WriteBlockedError):
        check_allowed(method, path, ES_ALLOWLIST)


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/api/detection_engine/rules"),
        ("PUT", "/api/detection_engine/rules"),
        ("DELETE", "/api/detection_engine/rules"),
        ("POST", "/api/detection_engine/rules/_bulk_action"),
        ("POST", "/s/dev/api/detection_engine/rules/_import"),
        ("GET", "/api/saved_objects/_find"),
    ],
)
def test_kibana_allowlist_blocks_writes(method: str, path: str) -> None:
    with pytest.raises(WriteBlockedError):
        check_allowed(method, path, KIBANA_ALLOWLIST)


async def test_blocked_request_never_reaches_the_network() -> None:
    es = Recorder({})
    http = ReadOnlyHttp("https://es.test", ES_ALLOWLIST, transport=httpx.MockTransport(es))
    with pytest.raises(WriteBlockedError):
        await http.request("DELETE", "/logs-a")
    with pytest.raises(WriteBlockedError):
        await http.request("POST", "/logs-a/_search", params={"scroll": "1m"})
    assert es.requests == []


async def test_esql_execute_imposes_time_filter_and_row_cap() -> None:
    es = Recorder(
        {
            "/_query": {
                "took": 7,
                "columns": [{"name": "source.ip", "type": "ip"}],
                "values": [["10.0.0.1"], ["10.0.0.2"], ["10.0.0.3"]],
            }
        }
    )
    backend = _backend(es)
    result = await backend.execute(
        QueryRequest(
            language=QueryLanguage.ESQL,
            text="FROM logs-* | KEEP source.ip // trailing comment",
            time_range=WINDOW,
            max_rows=2,
        )
    )
    (request,) = es.requests
    body = json.loads(request.content)
    assert request.method == "POST" and request.headers["authorization"] == "ApiKey secret-key"
    assert body["query"].endswith("// trailing comment\n| LIMIT 3")
    assert body["filter"]["range"]["@timestamp"] == {
        "gte": "2026-11-01T00:00:00+00:00",
        "lt": "2026-11-01T01:00:00+00:00",
        "format": "strict_date_optional_time",
    }
    assert result.rows == [["10.0.0.1"], ["10.0.0.2"]] and result.truncated is True
    assert result.took_ms == 7


async def test_validate_uses_limit_zero_and_maps_400_to_a_verdict() -> None:
    es = Recorder(
        {"/_query": (400, {"error": {"root_cause": [{"reason": "Unknown column [nope]"}]}})}
    )
    backend = _backend(es)
    verdict = await backend.validate(
        QueryRequest(language=QueryLanguage.ESQL, text="FROM logs-* | KEEP nope", time_range=WINDOW)
    )
    assert verdict.ok is False and verdict.error == "Unknown column [nope]"
    assert json.loads(es.requests[0].content)["query"].endswith("| LIMIT 0")


async def test_server_errors_raise_backend_error() -> None:
    backend = _backend(Recorder({"/_query": (503, {"error": {"reason": "no shards"}})}))
    request = QueryRequest(language=QueryLanguage.ESQL, text="FROM logs-*", time_range=WINDOW)
    with pytest.raises(BackendError, match="no shards"):
        await backend.validate(request)
    with pytest.raises(BackendError, match="no shards"):
        await backend.execute(request)


async def test_eql_flattens_events_and_sequences() -> None:
    es = Recorder(
        {
            "/logs-endpoint-*/_eql/search": {
                "took": 3,
                "hits": {
                    "sequences": [
                        {
                            "events": [
                                {"_index": "i", "_id": "1", "_source": {"process": {"name": "a"}}},
                                {"_index": "i", "_id": "2", "_source": {"process": {"name": "b"}}},
                            ]
                        }
                    ]
                },
            }
        }
    )
    backend = _backend(es)
    result = await backend.execute(
        QueryRequest(
            language=QueryLanguage.EQL,
            text="sequence [process where true] [process where true]",
            time_range=WINDOW,
            target="logs-endpoint-*",
        )
    )
    assert [c.name for c in result.columns] == ["_id", "_index", "_sequence", "process.name"]
    assert result.rows == [["1", "i", 0, "a"], ["2", "i", 0, "b"]]
    body = json.loads(es.requests[0].content)
    assert "range" in body["filter"] and body["size"] == 1000


async def test_field_caps_drops_objects_and_metadata() -> None:
    es = Recorder(
        {
            "/logs-*/_field_caps": {
                "fields": {
                    "_id": {"_id": {"searchable": True, "aggregatable": False}},
                    "source": {"object": {"searchable": False, "aggregatable": False}},
                    "source.ip": {"ip": {"searchable": True, "aggregatable": True}},
                    "message": {
                        "text": {"searchable": True, "aggregatable": False},
                        "keyword": {"searchable": True, "aggregatable": True},
                    },
                }
            }
        }
    )
    fields = await _backend(es).field_caps(["logs-*"])
    assert set(fields) == {"source.ip", "message"}
    assert fields["message"].types == ("keyword", "text") and not fields["message"].aggregatable


async def test_list_rules_pages_and_extracts_techniques() -> None:
    def rule(i: int) -> dict[str, Any]:
        return {
            "id": f"so-{i}",
            "rule_id": f"rule-{i}",
            "name": f"Rule {i}",
            "enabled": True,
            "type": "esql",
            "threat": [
                {"technique": [{"id": "T1059", "subtechnique": [{"id": "T1059.001"}]}]},
            ],
        }

    class Kibana(Recorder):
        def __call__(self, request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            page = int(request.url.params["page"])
            data = [rule(i) for i in range(100)] if page == 1 else [rule(100)]
            return httpx.Response(200, json={"total": 101, "data": data})

    kibana = Kibana({})
    backend = _backend(Recorder({"/": {"version": {"number": "9.3.0"}}}), kibana)
    rules = await backend.list_rules()
    assert len(rules) == 101 and rules[0].technique_ids == ["T1059", "T1059.001"]
    assert kibana.requests[0].url.path == "/s/dev/api/detection_engine/rules/_find"
    assert {r.method for r in kibana.requests} == {"GET"}
    caps = await backend.capabilities()
    assert caps.version == "9.3.0" and caps.rules_read and caps.dry_run


async def test_deep_link_is_a_discover_url() -> None:
    backend = _backend(Recorder({}), Recorder({}))
    link = backend.deep_link(
        QueryRequest(
            language=QueryLanguage.ESQL,
            text='FROM logs-* | WHERE user.name == "o\'neil"',
            time_range=WINDOW,
        )
    )
    assert link is not None
    assert link.startswith("https://kibana.test:5601/s/dev/app/discover#/?_g=(time:(from:")
    assert "o!%27neil" in link and " " not in link
