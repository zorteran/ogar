"""Elastic Stack implementation of :class:`ogar.backends.base.SiemBackend` (8.x / 9.x)."""

from __future__ import annotations

import asyncio
from contextlib import suppress
from typing import Any, cast
from urllib.parse import quote

import httpx

from ogar.backends import search_envelope as envelope
from ogar.backends.base import (
    DATASET_SAMPLE_SIZE,
    LOCAL_CLUSTER,
    MAX_SAMPLED_DATASETS,
    BackendError,
    Capabilities,
    ClusterResult,
    ClusterStatus,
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
    split_cluster,
)
from ogar.backends.elastic.client import (
    ES_ALLOWLIST,
    KIBANA_ALLOWLIST,
    ReadOnlyHttp,
    error_reason,
)
from ogar.backends.elastic.warnings import response_warnings
from ogar.backends.http import tls_verify
from ogar.backends.warnings import clean_warnings
from ogar.config import ElasticConfig
from ogar.domain.models import TimeRange
from ogar.guard import esql_inspect

_NON_LEAF_TYPES = {"object", "nested"}
_AGG_SIZE = 500
_NAMESPACES = ("zeek", "suricata")
#: ``_index`` buckets read per dataset in discovery (one per backing index and cluster)
_INDEX_BUCKETS = 200
#: hosts and addresses per host asked for in the host.ip aggregation (hosts x values stays far
#: below the bucket limit; loopback and link-local values take a few slots before filtering)
_HOST_IP_HOSTS = 1000
_HOST_IP_VALUES = 24
_REMOTE_TIMEOUT = "5s"
_CLUSTER_STATUSES = {"successful", "partial", "skipped", "failed"}


def parse_clusters(data: dict[str, Any]) -> list[ClusterResult]:
    """``_clusters.details`` of a search / ES|QL response -> one result per cluster.

    A response without ``_clusters`` (local-only query) gives an empty list. A status Elasticsearch
    reports as still ``running`` is treated as ``partial``: the answer is not complete.
    """
    details = (data.get("_clusters") or {}).get("details") or {}
    out = []
    for alias, info in sorted(details.items()):
        raw = str(info.get("status", "partial"))
        failures = info.get("failures") or []
        reason = None
        if failures:
            inner = failures[0].get("reason") or {}
            reason = str(inner.get("reason") or inner.get("type") or "")[:300] or None
        out.append(
            ClusterResult(
                alias=alias,
                status=cast(ClusterStatus, raw if raw in _CLUSTER_STATUSES else "partial"),
                reason=reason,
            )
        )
    return out


def _iso(ts: Any) -> str:
    return str(ts.isoformat())


def _flatten(obj: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in obj.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            out.update(_flatten(value, name + "."))
        else:
            out[name] = value
    return out


def _rison_str(text: str) -> str:
    return "'" + text.replace("!", "!!").replace("'", "!'") + "'"


class ElasticBackend:
    name = "elastic"

    def __init__(
        self,
        config: ElasticConfig,
        *,
        es_transport: httpx.AsyncBaseTransport | None = None,
        kibana_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._cfg = config
        verify = tls_verify(config.ca_path, config.verify_tls)
        api_key = config.api_key.get_secret_value() if config.api_key else None
        self._es = ReadOnlyHttp(
            config.url, ES_ALLOWLIST, api_key=api_key, verify=verify, transport=es_transport
        )
        self._kibana: ReadOnlyHttp | None = None
        if config.kibana_url:
            self._kibana = ReadOnlyHttp(
                config.kibana_url,
                KIBANA_ALLOWLIST,
                api_key=api_key,
                verify=verify,
                transport=kibana_transport,
            )
        self._caps: Capabilities | None = None

    # ------------------------------------------------------------------ plumbing

    def _time_filter(self, time_range: TimeRange) -> dict[str, Any]:
        return envelope.time_filter(self._cfg.timestamp_field, time_range)

    async def _es_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        timeout_s: float = 60.0,
        warnings: list[str] | None = None,
    ) -> dict[str, Any]:
        """JSON of a successful call; ``warnings`` (when given) collects its ``Warning`` headers."""
        response = await self._es.request(
            method, path, params=params, json=json, timeout_s=timeout_s
        )
        if response.status_code >= 400:
            raise BackendError(error_reason(response))
        if warnings is not None:
            warnings.extend(response_warnings(response))
        data: dict[str, Any] = response.json()
        return data

    # ------------------------------------------------------------------ protocol

    async def capabilities(self) -> Capabilities:
        if self._caps is None:
            # GET / needs the `monitor` cluster privilege, which a minimal read-only key
            # does not have. The version is informational, so its absence is not an error.
            response = await self._es.request("GET", "/")
            version = None
            if response.status_code == 200:
                version = response.json().get("version", {}).get("number")
            elif response.status_code not in (401, 403):
                raise BackendError(error_reason(response))
            elif response.status_code == 401:
                raise BackendError(f"authentication failed: {error_reason(response)}")
            self._caps = Capabilities(
                backend=self.name,
                version=version,
                languages=(QueryLanguage.ESQL, QueryLanguage.EQL, QueryLanguage.DSL),
                dry_run=True,
                cross_cluster=True,
                rules_read=self._kibana is not None,
                deep_links=self._kibana is not None,
            )
        return self._caps

    async def field_caps(self, patterns: list[str]) -> dict[str, FieldInfo]:
        try:
            data = await self._field_caps_raw(patterns)
        except BackendError:
            # field_caps does not honour skip_unavailable: one unreachable remote fails the
            # whole call. Ask per cluster instead and keep what answers; fail only if none does.
            groups: dict[str, list[str]] = {}
            for pattern in patterns:
                groups.setdefault(split_cluster(pattern.lstrip("-"))[0], []).append(pattern)
            if len(groups) < 2 and LOCAL_CLUSTER in groups:
                raise
            parts: list[dict[str, Any]] = []
            first_error: BackendError | None = None
            for group in groups.values():
                try:
                    parts.append(await self._field_caps_raw(group))
                except BackendError as exc:
                    first_error = first_error or exc
            if not parts:
                assert first_error is not None
                raise first_error from None
            merged: dict[str, dict[str, Any]] = {}
            for part in parts:
                for name, by_type in part.get("fields", {}).items():
                    merged.setdefault(name, {}).update(by_type)
            data = {"fields": merged}
        fields: dict[str, FieldInfo] = {}
        for name, by_type in data.get("fields", {}).items():
            if name.startswith("_"):
                continue
            types = tuple(sorted(t for t in by_type if t not in _NON_LEAF_TYPES))
            if not types:
                continue
            fields[name] = FieldInfo(
                name=name,
                types=types,
                searchable=all(by_type[t].get("searchable", False) for t in types),
                aggregatable=all(by_type[t].get("aggregatable", False) for t in types),
            )
        return fields

    async def _field_caps_raw(self, patterns: list[str]) -> dict[str, Any]:
        return await self._es_json(
            "GET",
            f"/{','.join(patterns)}/_field_caps",
            params={
                "fields": "*",
                "ignore_unavailable": "true",
                "allow_no_indices": "true",
                "include_unmapped": "false",
            },
        )

    async def remote_clusters(self) -> list[RemoteClusterInfo]:
        """Remote clusters of this source. ``_resolve/cluster`` works with a plain read key;
        ``_remote/info`` (needs ``monitor``) is only used to add the connection mode."""
        state: dict[str, Any] = {}
        # older Elasticsearch or no privilege: fall back to _remote/info below
        with suppress(BackendError):
            state = await self._es_json(
                "GET", "/_resolve/cluster", params={"timeout": _REMOTE_TIMEOUT}
            )
        modes: dict[str, Any] = {}
        try:
            modes = await self._es_json("GET", "/_remote/info")
        except BackendError:
            if not state:
                raise
        out = []
        for alias in sorted({*state, *modes} - {LOCAL_CLUSTER}):
            info, mode_info = state.get(alias, {}), modes.get(alias, {})
            connected = info.get("connected", mode_info.get("connected", False))
            skip = info.get("skip_unavailable", mode_info.get("skip_unavailable"))
            out.append(
                RemoteClusterInfo(
                    alias=alias,
                    connected=bool(connected),
                    skip_unavailable=None if skip is None else bool(skip),
                    mode=mode_info.get("mode"),
                )
            )
        return out

    def _body(self, request: QueryRequest, *, dry: bool) -> tuple[str, dict[str, Any]]:
        time_filter = self._time_filter(request.time_range)
        if request.language is QueryLanguage.ESQL:
            limit = 0 if dry else request.max_rows + 1
            body: dict[str, Any] = {
                "query": f"{request.text}\n| LIMIT {limit}",
                "filter": time_filter,
            }
            if self._targets_remote(request.text):
                # per-cluster status in the response (`_clusters.details`); only sent when the
                # query touches a remote cluster, local-only responses carry no `_clusters`
                body["include_ccs_metadata"] = True
            return "/_query", body
        if request.language is QueryLanguage.EQL:
            if not request.target:
                raise BackendError("EQL needs an index target")
            return f"/{request.target}/_eql/search", {
                "query": request.text,
                "filter": time_filter,
                "size": 0 if dry else min(request.max_rows, 10_000),
                "timestamp_field": self._cfg.timestamp_field,
            }
        raise BackendError(f"language {request.language.value} is not supported")

    @staticmethod
    def _targets_remote(text: str) -> bool:
        try:
            return any(":" in t for t in esql_inspect.inspect(text).targets)
        except esql_inspect.EsqlSyntaxError:
            return False

    async def _post(self, path: str, body: dict[str, Any], timeout_s: float) -> httpx.Response:
        return await self._es.request("POST", path, json=body, timeout_s=timeout_s)

    async def validate(self, request: QueryRequest) -> ValidationResult:
        if request.language is QueryLanguage.DSL:
            return await envelope.validate(self._post, request, self._cfg.timestamp_field)
        path, body = self._body(request, dry=True)
        response = await self._es.request("POST", path, json=body, timeout_s=request.timeout_s)
        if response.status_code == 400:
            return ValidationResult(ok=False, error=error_reason(response))
        if response.status_code >= 400:
            raise BackendError(error_reason(response))
        return ValidationResult(ok=True)

    async def execute(self, request: QueryRequest) -> QueryResult:
        if request.language is QueryLanguage.DSL:
            return await envelope.execute(
                self._post,
                request,
                self._cfg.timestamp_field,
                clusters=parse_clusters,
                response_warnings=response_warnings,
            )
        path, body = self._body(request, dry=False)
        warnings: list[str] = []
        data = await self._es_json(
            "POST", path, json=body, timeout_s=request.timeout_s, warnings=warnings
        )
        if request.language is QueryLanguage.ESQL:
            rows: list[list[Any]] = data.get("values", [])
            return QueryResult(
                columns=[Column(name=c["name"], type=c["type"]) for c in data.get("columns", [])],
                rows=rows[: request.max_rows],
                took_ms=int(data.get("took", 0)),
                truncated=len(rows) > request.max_rows or bool(data.get("is_partial")),
                clusters=parse_clusters(data),
                warnings=warnings,
            )
        result = self._eql_result(data, request.max_rows)
        result.warnings = clean_warnings(warnings)
        return result

    @staticmethod
    def _eql_result(data: dict[str, Any], max_rows: int) -> QueryResult:
        hits = data.get("hits", {})
        events: list[tuple[int | None, dict[str, Any]]] = [
            (None, e) for e in hits.get("events", [])
        ]
        for seq_no, seq in enumerate(hits.get("sequences", [])):
            events.extend((seq_no, e) for e in seq.get("events", []))
        flat = [
            {"_sequence": seq_no, "_index": e.get("_index"), "_id": e.get("_id")}
            | _flatten(e.get("_source", {}))
            for seq_no, e in events
        ]
        names = sorted({k for doc in flat for k in doc})
        return QueryResult(
            columns=[Column(name=n, type="unknown") for n in names],
            rows=[[doc.get(n) for n in names] for doc in flat[:max_rows]],
            took_ms=int(data.get("took", 0)),
            truncated=len(flat) > max_rows or bool(data.get("timed_out")),
            clusters=parse_clusters(data),
        )

    async def discover(self, patterns: list[str], time_range: TimeRange) -> DiscoveryReport:
        expr = ",".join(patterns)
        resolved = await self._es_json(
            "GET", f"/_resolve/index/{expr}", params={"expand_wildcards": "open"}
        )
        streams = [
            StreamInfo(name=item["name"], kind=kind)
            for key, kind in (("data_streams", "data_stream"), ("aliases", "alias"))
            for item in resolved.get(key, [])
        ]
        streams += [
            StreamInfo(name=item["name"], kind="index")
            for item in resolved.get("indices", [])
            if "data_stream" not in item and not item["name"].startswith(".")
        ]

        def terms(field: str, size: int = 20) -> dict[str, Any]:
            return {"terms": {"field": field, "size": size}}

        body = {
            "size": 0,
            "track_total_hits": False,
            "query": {"bool": {"filter": [self._time_filter(time_range)]}},
            "aggs": {
                "datasets": {
                    "terms": {"field": "event.dataset", "size": _AGG_SIZE, "missing": "(none)"},
                    "aggs": {
                        "module": terms("event.module", 3),
                        "observer_type": terms("observer.type"),
                        "observer_vendor": terms("observer.vendor"),
                        "observer_name": terms("observer.name", 100),
                        "host_os_type": terms("host.os.type"),
                        "host_name": terms("host.name", 2000),
                        "host_count": {"cardinality": {"field": "host.name"}},
                        # one bucket per backing index; remote ones are named `alias:index`
                        "index": {
                            "terms": {"field": "_index", "size": _INDEX_BUCKETS},
                            "aggs": {"observer": terms("observer.name", 5)},
                        },
                        "community_id": {"filter": {"exists": {"field": "network.community_id"}}},
                        **{f"ns_{ns}": {"filter": {"exists": {"field": ns}}} for ns in _NAMESPACES},
                    },
                }
            },
        }
        data = await self._es_json(
            "POST",
            f"/{expr}/_search",
            params={"ignore_unavailable": "true", "allow_no_indices": "true"},
            json=body,
        )

        def keys(bucket: dict[str, Any], agg: str) -> list[str]:
            return [str(b["key"]) for b in bucket.get(agg, {}).get("buckets", [])]

        datasets = []
        for bucket in data.get("aggregations", {}).get("datasets", {}).get("buckets", []):
            modules = keys(bucket, "module")
            clusters: dict[str, int] = {}
            cluster_observers: dict[str, list[str]] = {}
            index_buckets = bucket.get("index", {}).get("buckets", [])
            for ib in index_buckets:
                cluster = split_cluster(str(ib["key"]))[0]
                clusters[cluster] = clusters.get(cluster, 0) + int(ib["doc_count"])
                names = cluster_observers.setdefault(cluster, [])
                names += [
                    str(o["key"])
                    for o in ib.get("observer", {}).get("buckets", [])
                    if str(o["key"]) not in names
                ]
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
                    indices=[str(ib["key"]) for ib in index_buckets[:50]],
                    clusters=clusters,
                    cluster_observers={k: v for k, v in cluster_observers.items() if v},
                    community_id_count=int(bucket.get("community_id", {}).get("doc_count", 0)),
                    namespaces=[
                        ns for ns in _NAMESPACES if bucket.get(f"ns_{ns}", {}).get("doc_count", 0)
                    ],
                )
            )
        await self._attach_fields(patterns, time_range, datasets)
        return DiscoveryReport(
            streams=streams,
            datasets=datasets,
            cluster_results=parse_clusters(data),
            host_ips=await self._host_ips(patterns, time_range),
        )

    async def _host_ips(self, patterns: list[str], time_range: TimeRange) -> dict[str, list[str]]:
        """``host.name`` -> a few ``host.ip`` values; best effort (the field may be absent)."""
        body = {
            "size": 0,
            "track_total_hits": False,
            "query": {
                "bool": {
                    "filter": [self._time_filter(time_range), {"exists": {"field": "host.ip"}}]
                }
            },
            "aggs": {
                "host": {
                    "terms": {"field": "host.name", "size": _HOST_IP_HOSTS},
                    "aggs": {"ip": {"terms": {"field": "host.ip", "size": _HOST_IP_VALUES}}},
                }
            },
        }
        try:
            data = await self._es_json(
                "POST",
                f"/{','.join(patterns)}/_search",
                params={"ignore_unavailable": "true", "allow_no_indices": "true"},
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
                "query": {"bool": {"filter": [self._time_filter(time_range), dataset_filter]}},
                "sort": [{self._cfg.timestamp_field: {"order": "desc", "unmapped_type": "date"}}],
                "_source": True,
            }
            async with gate:
                try:
                    data = await self._es_json(
                        "POST",
                        f"/{expr}/_search",
                        params={"ignore_unavailable": "true", "allow_no_indices": "true"},
                        json=body,
                    )
                except BackendError:
                    return
            paths: set[str] = set()
            for hit in data.get("hits", {}).get("hits", []):
                paths |= flatten_source_paths(hit.get("_source", {}))
            info.fields = select_dataset_fields(paths, known)

        await asyncio.gather(*(sample(info) for info in largest))

    async def list_rules(self) -> list[RuleInfo]:
        if self._kibana is None:
            return []
        prefix = "" if self._cfg.kibana_space == "default" else f"/s/{self._cfg.kibana_space}"
        rules: list[RuleInfo] = []
        page = 1
        while True:
            response = await self._kibana.request(
                "GET",
                f"{prefix}/api/detection_engine/rules/_find",
                params={"page": page, "per_page": 100},
            )
            if response.status_code >= 400:
                raise BackendError(error_reason(response))
            data = response.json()
            for raw in data.get("data", []):
                techniques: list[str] = []
                for threat in raw.get("threat", []):
                    for tech in threat.get("technique", []):
                        techniques.append(tech.get("id", ""))
                        techniques.extend(s.get("id", "") for s in tech.get("subtechnique", []))
                rules.append(
                    RuleInfo(
                        rule_id=raw.get("rule_id") or raw["id"],
                        name=raw.get("name", ""),
                        enabled=bool(raw.get("enabled")),
                        rule_type=raw.get("type"),
                        language=raw.get("language"),
                        query=raw.get("query"),
                        index_patterns=raw.get("index") or [],
                        technique_ids=sorted({t for t in techniques if t}),
                        severity=raw.get("severity"),
                    )
                )
            if page * 100 >= int(data.get("total", 0)) or not data.get("data"):
                return rules
            page += 1

    def deep_link(self, request: QueryRequest) -> str | None:
        if not self._cfg.kibana_url or request.language is not QueryLanguage.ESQL:
            return None
        prefix = "" if self._cfg.kibana_space == "default" else f"/s/{self._cfg.kibana_space}"
        g = (
            f"(time:(from:{_rison_str(_iso(request.time_range.start))},"
            f"to:{_rison_str(_iso(request.time_range.end))}))"
        )
        a = f"(query:(esql:{_rison_str(request.text)}))"
        base = self._cfg.kibana_url.rstrip("/")
        return (
            f"{base}{prefix}/app/discover#/?_g={quote(g, safe='():,!')}&_a={quote(a, safe='():,!')}"
        )

    async def aclose(self) -> None:
        await self._es.aclose()
        if self._kibana is not None:
            await self._kibana.aclose()
