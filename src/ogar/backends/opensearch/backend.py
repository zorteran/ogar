"""OpenSearch (PPL) implementation of :class:`ogar.backends.base.SiemBackend`.

Proof that the backend abstraction holds for a SIEM with a different query language: the only
things that differ from Elastic are in this package and in ``guard/ppl_inspect.py``.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any

import httpx

from ogar.backends import search_envelope as envelope
from ogar.backends.base import (
    DATASET_SAMPLE_SIZE,
    MAX_SAMPLED_DATASETS,
    BackendError,
    Capabilities,
    Column,
    DatasetInfo,
    DiscoveryReport,
    FieldInfo,
    QueryLanguage,
    QueryRequest,
    QueryResult,
    RemoteClusterInfo,
    RuleInfo,
    StreamInfo,
    ValidationResult,
    flatten_source_paths,
    select_dataset_fields,
)
from ogar.backends.http import ReadOnlyHttp, error_reason, tls_verify
from ogar.config import ElasticConfig
from ogar.domain.models import TimeRange
from ogar.guard import ppl_inspect

_T = r"(?!_)[A-Za-z0-9_.\-*:,]+"
ALLOWLIST: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GET", re.compile(r"/")),
    ("POST", re.compile(r"/_plugins/_ppl")),
    ("POST", re.compile(r"/_plugins/_ppl/_explain")),
    ("POST", re.compile(rf"/{_T}/_search")),
    ("GET", re.compile(rf"/{_T}/_field_caps")),
    ("GET", re.compile(rf"/_resolve/index/{_T}")),
)
_NON_LEAF = {"object", "nested"}


class OpenSearchBackend:
    name = "opensearch"

    def __init__(self, config: ElasticConfig, transport: httpx.AsyncBaseTransport | None = None):
        self._cfg = config
        headers = {}
        if config.api_key:
            headers["Authorization"] = f"Basic {config.api_key.get_secret_value()}"
        self._http = ReadOnlyHttp(
            config.url,
            ALLOWLIST,
            verify=tls_verify(config.ca_path, config.verify_tls),
            extra_headers=headers,
            transport=transport,
        )
        self._caps: Capabilities | None = None

    async def _post(self, path: str, body: dict[str, Any], timeout_s: float) -> httpx.Response:
        return await self._http.request("POST", path, json=body, timeout_s=timeout_s)

    async def _recount(
        self,
        path: str,
        search: dict[str, Any],
        by: list[str],
        keys: list[dict[str, Any]],
        timeout_s: float,
    ) -> list[int]:
        """Exact documents per composite bucket.

        OpenSearch's ``composite`` counts a document once per *value occurrence* for numeric,
        boolean and date doc values, so ``sizes: [7, 7, 300]`` puts the document twice into the
        bucket of 7 (Elasticsearch counts it once). One ``filters`` aggregation over the page's
        keys, with the query of the search, gives the document count the other engine reports.
        """

        def clause(key: dict[str, Any]) -> dict[str, Any]:
            return {
                "bool": {
                    "filter": [
                        {"term": {f: {"value": key[f]}}} for f in by if key.get(f) is not None
                    ],
                    "must_not": [{"exists": {"field": f}} for f in by if key.get(f) is None],
                }
            }

        body = {
            "size": 0,
            "track_total_hits": False,
            "query": search["query"],
            "aggs": {
                "c": {"filters": {"filters": {str(i): clause(k) for i, k in enumerate(keys)}}}
            },
        }
        data = await self._json("POST", path, json=body, timeout_s=timeout_s)
        found = data.get("aggregations", {}).get("c", {}).get("buckets", {})
        return [int(found[str(i)]["doc_count"]) for i in range(len(keys))]

    async def _json(self, method: str, path: str, **kw: Any) -> dict[str, Any]:
        response = await self._http.request(method, path, **kw)
        if response.status_code >= 400:
            raise BackendError(error_reason(response))
        data: dict[str, Any] = response.json()
        return data

    async def capabilities(self) -> Capabilities:
        if self._caps is None:
            info = await self._json("GET", "/")
            self._caps = Capabilities(
                backend=self.name,
                version=str(info.get("version", {}).get("number")),
                # PPL for free text; the search envelope (ADR-015) for the structured tools
                languages=(QueryLanguage.PPL, QueryLanguage.DSL),
                dry_run=True,
            )
        return self._caps

    async def remote_clusters(self) -> list[RemoteClusterInfo]:
        """Not implemented: OpenSearch cross-cluster search (``cluster:index``) exists, but PPL
        does not report per-cluster status, so completeness could not be judged. Empty list."""
        return []

    async def field_caps(self, patterns: list[str]) -> dict[str, FieldInfo]:
        data = await self._json(
            "GET",
            f"/{','.join(patterns)}/_field_caps",
            params={"fields": "*", "ignore_unavailable": "true", "allow_no_indices": "true"},
        )
        fields: dict[str, FieldInfo] = {}
        for name, by_type in data.get("fields", {}).items():
            types = tuple(sorted(t for t in by_type if t not in _NON_LEAF))
            if name.startswith("_") or not types:
                continue
            fields[name] = FieldInfo(
                name=name,
                types=types,
                searchable=all(by_type[t].get("searchable", False) for t in types),
                aggregatable=all(by_type[t].get("aggregatable", False) for t in types),
            )
        return fields

    def _query(self, request: QueryRequest, *, limit: int | None) -> str:
        """Impose the time window right after the source clause, and the row cap at the end."""
        if request.language is not QueryLanguage.PPL:
            raise BackendError(f"language {request.language.value} is not supported")
        info = ppl_inspect.inspect(request.text)
        ts = f"`{self._cfg.timestamp_field}`"
        start = request.time_range.start.strftime("%Y-%m-%d %H:%M:%S")
        end = request.time_range.end.strftime("%Y-%m-%d %H:%M:%S")
        window = f"where {ts} >= TIMESTAMP('{start}') and {ts} < TIMESTAMP('{end}')"
        parts = [info.head, window, *([info.tail] if info.tail else [])]
        if limit is not None:
            parts.append(f"head {limit}")
        return " | ".join(parts)

    async def validate(self, request: QueryRequest) -> ValidationResult:
        if request.language is QueryLanguage.DSL:
            return await envelope.validate(self._post, request, self._cfg.timestamp_field)
        response = await self._http.request(
            "POST", "/_plugins/_ppl/_explain", json={"query": self._query(request, limit=None)}
        )
        # the explain endpoint answers a semantically invalid query with HTTP 500 and a text body
        explain_failed = response.status_code == 500 and "Failed to explain" in response.text
        if response.status_code == 400 or explain_failed:
            return ValidationResult(ok=False, error=_ppl_error(response))
        if response.status_code >= 400:
            raise BackendError(_ppl_error(response))
        return ValidationResult(ok=True)

    async def execute(self, request: QueryRequest) -> QueryResult:
        if request.language is QueryLanguage.DSL:
            return await envelope.execute(
                self._post, request, self._cfg.timestamp_field, recount=self._recount
            )
        response = await self._http.request(
            "POST",
            "/_plugins/_ppl",
            json={"query": self._query(request, limit=request.max_rows + 1)},
            timeout_s=request.timeout_s,
        )
        if response.status_code >= 400:
            raise BackendError(_ppl_error(response))
        data = response.json()
        rows: list[list[Any]] = data.get("datarows", [])
        return QueryResult(
            columns=[
                Column(name=c["name"], type=c.get("type", "unknown"))
                for c in data.get("schema", [])
            ],
            rows=rows[: request.max_rows],
            truncated=len(rows) > request.max_rows,
        )

    async def discover(self, patterns: list[str], time_range: TimeRange) -> DiscoveryReport:
        expr = ",".join(patterns)
        resolved = await self._json("GET", f"/_resolve/index/{expr}")
        streams = [
            StreamInfo(name=i["name"], kind="data_stream") for i in resolved.get("data_streams", [])
        ]
        streams += [
            StreamInfo(name=i["name"], kind="index")
            for i in resolved.get("indices", [])
            if "data_stream" not in i and not i["name"].startswith(".")
        ]

        def terms(field: str, size: int = 20) -> dict[str, Any]:
            return {"terms": {"field": field, "size": size}}

        body = {
            "size": 0,
            "query": {
                "range": {
                    self._cfg.timestamp_field: {
                        "gte": time_range.start.isoformat(),
                        "lt": time_range.end.isoformat(),
                    }
                }
            },
            "aggs": {
                "datasets": {
                    "terms": {"field": "event.dataset", "size": 500, "missing": "(none)"},
                    "aggs": {
                        "module": terms("event.module", 3),
                        "observer_type": terms("observer.type"),
                        "observer_vendor": terms("observer.vendor"),
                        "observer_name": terms("observer.name", 100),
                        "host_os_type": terms("host.os.type"),
                        "host_name": terms("host.name", 2000),
                        "host_count": {"cardinality": {"field": "host.name"}},
                        "index": terms("_index", 50),
                        "community_id": {"filter": {"exists": {"field": "network.community_id"}}},
                        "ns_zeek": {"filter": {"exists": {"field": "zeek"}}},
                        "ns_suricata": {"filter": {"exists": {"field": "suricata"}}},
                    },
                }
            },
        }
        data = await self._json(
            "POST", f"/{expr}/_search", params={"ignore_unavailable": "true"}, json=body
        )

        def keys(bucket: dict[str, Any], agg: str) -> list[str]:
            return [str(b["key"]) for b in bucket.get(agg, {}).get("buckets", [])]

        datasets = []
        for bucket in data.get("aggregations", {}).get("datasets", {}).get("buckets", []):
            modules = keys(bucket, "module")
            datasets.append(
                DatasetInfo(
                    dataset=str(bucket["key"]),
                    module=modules[0] if modules else None,
                    doc_count=int(bucket["doc_count"]),
                    observer_types=keys(bucket, "observer_type"),
                    observer_vendors=keys(bucket, "observer_vendor"),
                    observer_names=keys(bucket, "observer_name"),
                    host_os_types=keys(bucket, "host_os_type"),
                    host_names=keys(bucket, "host_name"),
                    host_count=int(bucket.get("host_count", {}).get("value", 0)),
                    indices=keys(bucket, "index"),
                    community_id_count=int(bucket.get("community_id", {}).get("doc_count", 0)),
                    namespaces=[
                        ns
                        for ns in ("zeek", "suricata")
                        if bucket.get(f"ns_{ns}", {}).get("doc_count", 0)
                    ],
                )
            )
        await self._attach_fields(patterns, time_range, datasets)
        return DiscoveryReport(
            streams=streams, datasets=datasets, host_ips=await self._host_ips(patterns, time_range)
        )

    async def _host_ips(self, patterns: list[str], time_range: TimeRange) -> dict[str, list[str]]:
        """``host.name`` -> a few ``host.ip`` values; best effort (the field may be absent)."""
        ts = self._cfg.timestamp_field
        body = {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {
                            "range": {
                                ts: {
                                    "gte": time_range.start.isoformat(),
                                    "lt": time_range.end.isoformat(),
                                }
                            }
                        },
                        {"exists": {"field": "host.ip"}},
                    ]
                }
            },
            "aggs": {
                "host": {
                    "terms": {"field": "host.name", "size": 1000},
                    "aggs": {"ip": {"terms": {"field": "host.ip", "size": 24}}},
                }
            },
        }
        try:
            data = await self._json(
                "POST",
                f"/{','.join(patterns)}/_search",
                params={"ignore_unavailable": "true"},
                json=body,
            )
        except BackendError:
            return {}
        return {
            str(h["key"]): [str(i["key"]) for i in h.get("ip", {}).get("buckets", [])]
            for h in data.get("aggregations", {}).get("host", {}).get("buckets", [])
        }

    async def _attach_fields(
        self, patterns: list[str], time_range: TimeRange, datasets: list[DatasetInfo]
    ) -> None:
        """Fill ``DatasetInfo.fields`` from a sample of newest documents; keeps only names."""
        largest = sorted(datasets, key=lambda d: -d.doc_count)[:MAX_SAMPLED_DATASETS]
        if not largest:
            return
        try:
            known = set(await self.field_caps(patterns))
        except BackendError:
            return
        expr = ",".join(patterns)
        ts = self._cfg.timestamp_field
        window = {
            "range": {ts: {"gte": time_range.start.isoformat(), "lt": time_range.end.isoformat()}}
        }
        gate = asyncio.Semaphore(4)

        async def sample(info: DatasetInfo) -> None:
            if info.dataset == "(none)":
                dataset_filter: dict[str, Any] = {
                    "bool": {"must_not": [{"exists": {"field": "event.dataset"}}]}
                }
            else:
                dataset_filter = {"term": {"event.dataset": info.dataset}}
            body = {
                "size": DATASET_SAMPLE_SIZE,
                "track_total_hits": False,
                "query": {"bool": {"filter": [window, dataset_filter]}},
                "sort": [{ts: {"order": "desc", "unmapped_type": "date"}}],
                "_source": True,
            }
            async with gate:
                try:
                    data = await self._json(
                        "POST", f"/{expr}/_search", params={"ignore_unavailable": "true"}, json=body
                    )
                except BackendError:
                    return
            paths: set[str] = set()
            for hit in data.get("hits", {}).get("hits", []):
                paths |= flatten_source_paths(hit.get("_source", {}))
            info.fields = select_dataset_fields(paths, known)

        await asyncio.gather(*(sample(info) for info in largest))

    async def list_rules(self) -> list[RuleInfo]:
        return []

    def deep_link(self, request: QueryRequest) -> str | None:
        return None

    async def aclose(self) -> None:
        await self._http.aclose()


def _ppl_error(response: httpx.Response) -> str:
    try:
        err = response.json().get("error", {})
    except ValueError:
        return f"HTTP {response.status_code}: {response.text[:300]}"
    if isinstance(err, dict):
        return str(err.get("details") or err.get("reason") or err)[:600]
    return str(err)[:600]
