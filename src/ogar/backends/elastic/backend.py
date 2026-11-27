"""Elastic Stack implementation of :class:`ogar.backends.base.SiemBackend` (8.x / 9.x)."""

from __future__ import annotations

import asyncio
import copy
import json
from contextlib import suppress
from typing import Any, cast
from urllib.parse import quote

import httpx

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
from ogar.backends.http import tls_verify
from ogar.config import ElasticConfig
from ogar.domain.models import TimeRange
from ogar.guard import esql_inspect

INDEX_COLUMN = "_index"
_NON_LEAF_TYPES = {"object", "nested"}
_AGG_SIZE = 500
_NAMESPACES = ("zeek", "suricata")
#: ``_index`` buckets read per dataset in discovery (one per backing index and cluster)
_INDEX_BUCKETS = 200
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


def _agg_value(agg: dict[str, Any] | None) -> Any:
    """Value of a min/max aggregation; dates as their formatted string."""
    if not agg:
        return None
    return agg.get("value_as_string", agg.get("value"))


def _unwrap(value: Any) -> Any:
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
        return {
            "range": {
                self._cfg.timestamp_field: {
                    "gte": _iso(time_range.start),
                    "lt": _iso(time_range.end),
                    "format": "strict_date_optional_time",
                }
            }
        }

    async def _es_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        timeout_s: float = 60.0,
    ) -> dict[str, Any]:
        response = await self._es.request(
            method, path, params=params, json=json, timeout_s=timeout_s
        )
        if response.status_code >= 400:
            raise BackendError(error_reason(response))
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
        if request.language is QueryLanguage.DSL:
            path, search, _ = self._dsl_parts(request)
            if dry:
                search = {
                    k: v for k, v in search.items() if k not in ("aggs", "size", "track_total_hits")
                } | {"size": 0, "terminate_after": 1, "track_total_hits": False}
            return path, search
        raise BackendError(f"language {request.language.value} is not supported")

    def _dsl_parts(self, request: QueryRequest) -> tuple[str, dict[str, Any], dict[str, Any]]:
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
        search["query"] = {"bool": {"filter": [self._time_filter(request.time_range), inner]}}
        # `_index` is a hit property, not a document field: it is read from the hit itself
        if "fields" in search:
            search["fields"] = [f for f in search["fields"] if f != INDEX_COLUMN]
            if not search["fields"]:
                del search["fields"]
        return f"/{request.target}/_search", search, envelope

    @staticmethod
    def _targets_remote(text: str) -> bool:
        try:
            return any(":" in t for t in esql_inspect.inspect(text).targets)
        except esql_inspect.EsqlSyntaxError:
            return False

    async def validate(self, request: QueryRequest) -> ValidationResult:
        path, body = self._body(request, dry=True)
        response = await self._es.request("POST", path, json=body, timeout_s=request.timeout_s)
        if response.status_code == 400:
            return ValidationResult(ok=False, error=error_reason(response))
        if response.status_code >= 400:
            raise BackendError(error_reason(response))
        return ValidationResult(ok=True)

    async def execute(self, request: QueryRequest) -> QueryResult:
        if request.language is QueryLanguage.DSL:
            return await self._execute_dsl(request)
        path, body = self._body(request, dry=False)
        data = await self._es_json("POST", path, json=body, timeout_s=request.timeout_s)
        if request.language is QueryLanguage.ESQL:
            rows: list[list[Any]] = data.get("values", [])
            return QueryResult(
                columns=[Column(name=c["name"], type=c["type"]) for c in data.get("columns", [])],
                rows=rows[: request.max_rows],
                took_ms=int(data.get("took", 0)),
                truncated=len(rows) > request.max_rows or bool(data.get("is_partial")),
                clusters=parse_clusters(data),
            )
        return self._eql_result(data, request.max_rows)

    async def _execute_dsl(self, request: QueryRequest) -> QueryResult:
        path, search, envelope = self._dsl_parts(request)
        aggs = search.get("aggs") or {}
        if "groups" in aggs:
            return await self._dsl_groups(request, path, search, envelope.get("buckets") or {})
        if aggs:
            data = await self._es_json("POST", path, json=search, timeout_s=request.timeout_s)
            total = int(data.get("hits", {}).get("total", {}).get("value", 0))
            agg = data.get("aggregations", {})
            return QueryResult(
                columns=[
                    Column(name="first_seen", type="date"),
                    Column(name="last_seen", type="date"),
                    Column(name="count", type="long"),
                ],
                rows=[[_agg_value(agg.get("first_seen")), _agg_value(agg.get("last_seen")), total]],
                took_ms=int(data.get("took", 0)),
                clusters=parse_clusters(data),
            )
        wanted = int(search.get("size", 10))
        search["size"] = min(wanted, request.max_rows)
        data = await self._es_json("POST", path, json=search, timeout_s=request.timeout_s)
        asked = envelope.get("search", {}).get("fields", [])
        names = [f["field"] if isinstance(f, dict) else str(f) for f in asked]
        hits = data.get("hits", {})
        rows = []
        for hit in hits.get("hits", []):
            values = hit.get("fields") or {}
            # `alias:index` for a hit from a remote cluster
            rows.append(
                [hit.get("_index") if n == INDEX_COLUMN else _unwrap(values.get(n)) for n in names]
            )
        total = int(hits.get("total", {}).get("value", len(rows)))
        return QueryResult(
            columns=[Column(name=n, type="unknown") for n in names],
            rows=rows,
            took_ms=int(data.get("took", 0)),
            # rows cut by the query's own small limit are an answer; reaching the row cap with
            # more matches left is a truncated one (analytics ask for "everything")
            truncated=(total > len(rows) >= request.max_rows) or bool(data.get("timed_out")),
            clusters=parse_clusters(data),
        )

    async def _dsl_groups(
        self,
        request: QueryRequest,
        path: str,
        search: dict[str, Any],
        spec: dict[str, Any],
    ) -> QueryResult:
        by: list[str] = list(spec.get("by") or [])
        composite = search["aggs"]["groups"]["composite"]
        buckets: list[dict[str, Any]] = []
        clusters: dict[str, ClusterResult] = {}
        took = 0
        exhausted = False
        while len(buckets) <= request.max_rows and not exhausted:
            data = await self._es_json("POST", path, json=search, timeout_s=request.timeout_s)
            took += int(data.get("took", 0))
            for item in parse_clusters(data):
                seen = clusters.get(item.alias)
                if seen is None or (seen.status == "successful" and item.status != "successful"):
                    clusters[item.alias] = item
            groups = data.get("aggregations", {}).get("groups", {})
            page = groups.get("buckets", [])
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
        buckets.sort(
            key=lambda b: (-int(b["doc_count"]) if desc else int(b["doc_count"]), key_of(b))
        )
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
                    _agg_value(b.get("first_seen")),
                    _agg_value(b.get("last_seen")),
                    *(b.get("key", {}).get(f) for f in by),
                ]
                for b in buckets
            ],
            took_ms=took,
            truncated=truncated,
            clusters=[clusters[a] for a in sorted(clusters)],
        )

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
            streams=streams, datasets=datasets, cluster_results=parse_clusters(data)
        )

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
