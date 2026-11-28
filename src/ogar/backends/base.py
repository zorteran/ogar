"""Backend-neutral interfaces (ADR-004).

Nothing in here knows about Elastic or Arkime. Implementations live in sub-packages and are
only reached through :mod:`ogar.backends.registry` and, for queries, through the guard
(:class:`ogar.services.query.QueryService`). Calling ``execute`` directly bypasses the scope
check, the ledger and the evidence store, so application code must not do it.
"""

from __future__ import annotations

from collections.abc import Container, Iterable
from enum import StrEnum
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ogar.backends.warnings import clean_warnings
from ogar.domain.models import TimeRange


class QueryLanguage(StrEnum):
    ESQL = "esql"
    EQL = "eql"
    KQL = "kql"
    LUCENE = "lucene"
    PPL = "ppl"
    #: OGAR's restricted search envelope (ADR-015): built by code, never written by a model
    DSL = "dsl"


class BackendError(Exception):
    """Backend failed (transport, server error). Not a validation problem."""


class WriteBlockedError(BackendError):
    """A request that could modify data was stopped before it left the process."""


class Capabilities(BaseModel):
    model_config = ConfigDict(frozen=True)

    backend: str
    version: str | None = None
    languages: tuple[QueryLanguage, ...]
    dry_run: bool = False
    cross_cluster: bool = False
    rules_read: bool = False
    deep_links: bool = False


class QueryRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    language: QueryLanguage
    text: str
    time_range: TimeRange
    #: index target for languages that do not name it in the query text (EQL, KQL, Lucene)
    target: str | None = None
    max_rows: int = 1000
    timeout_s: int = 60


class Column(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    type: str


LOCAL_CLUSTER = "(local)"
ClusterStatus = Literal["successful", "partial", "skipped", "failed"]


class ClusterResult(BaseModel):
    """How one cluster answered a cross-cluster query (ADR-013)."""

    model_config = ConfigDict(frozen=True)

    alias: str  # LOCAL_CLUSTER for the cluster the query was sent to
    status: ClusterStatus
    #: first failure reason reported for the cluster, when there was one
    reason: str | None = None


class RemoteClusterInfo(BaseModel):
    """A remote cluster as seen by the source (alias, connection state, CCS settings)."""

    model_config = ConfigDict(frozen=True)

    alias: str
    connected: bool
    #: None when the source did not say
    skip_unavailable: bool | None = None
    mode: str | None = None  # "sniff" | "proxy" | None when not reported


class QueryResult(BaseModel):
    columns: list[Column]
    rows: list[list[Any]]
    took_ms: int = 0
    truncated: bool = False
    #: per-cluster outcome; empty when the query did not touch a remote cluster
    clusters: list[ClusterResult] = Field(default_factory=list)
    #: warnings the engine attached to the answer (deduplicated, bounded; see
    #: :mod:`ogar.backends.warnings`). Empty = the engine said nothing, not "all rows were seen".
    warnings: list[str] = Field(default_factory=list)

    @field_validator("warnings")
    @classmethod
    def _bound_warnings(cls, value: list[str]) -> list[str]:
        return clean_warnings(value)


class ValidationResult(BaseModel):
    ok: bool
    error: str | None = None


class FieldInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    types: tuple[str, ...]
    searchable: bool = True
    aggregatable: bool = True


MAX_DATASET_FIELDS = 150
#: datasets sampled per discovery run (largest doc_count first)
MAX_SAMPLED_DATASETS = 40
#: documents sampled per dataset
DATASET_SAMPLE_SIZE = 200
_BOILERPLATE_PREFIXES = (
    "agent.",
    "ecs.",
    "input.",
    "log.",
    "fileset.",
    "service.",
    "container.",
    "cloud.",
    "elastic_agent.",
    "data_stream.",
    # engine counters, hundreds of names, never what a hunt filters on
    "suricata.eve.stats.",
)


def _is_boilerplate(name: str) -> bool:
    return name == "tags" or name.startswith(_BOILERPLATE_PREFIXES)


def _populated(value: Any) -> bool:
    return value is not None and value != "" and value != [] and value != {}


def flatten_source_paths(source: Any, prefix: str = "") -> set[str]:
    """Dotted leaf paths of a ``_source`` document that carry a value.

    Nested objects are flattened, arrays of objects are flattened element by element, and
    null / empty-string / empty-list / empty-object values are ignored. Already-dotted keys
    (flat documents) are kept as they are. Only names are returned, never values.
    """
    out: set[str] = set()
    if isinstance(source, dict):
        for key, value in source.items():
            out |= flatten_source_paths(value, f"{prefix}.{key}" if prefix else str(key))
    elif isinstance(source, list):
        for item in source:
            out |= flatten_source_paths(item, prefix)
    elif prefix and _populated(source):
        out.add(prefix)
    return out


def select_dataset_fields(
    paths: Iterable[str], known: Container[str], cap: int = MAX_DATASET_FIELDS
) -> list[str]:
    """Keep sampled paths that exist in field caps (or whose ancestor does), sorted and capped.

    When over the cap, boilerplate (agent.*, ecs.*, ... and ``tags``) is dropped first.
    """
    kept: set[str] = set()
    for path in paths:
        parts = path.split(".")
        for end in range(len(parts), 0, -1):
            candidate = ".".join(parts[:end])
            if candidate in known:
                kept.add(candidate)
                break
    ordered = sorted(kept)
    if len(ordered) <= cap:
        return ordered
    core = [n for n in ordered if not _is_boilerplate(n)]
    rest = [n for n in ordered if _is_boilerplate(n)]
    return sorted((core + rest)[:cap])


class StreamInfo(BaseModel):
    name: str
    kind: str  # data_stream | index | alias


class DatasetInfo(BaseModel):
    """One ``event.dataset`` value seen in scope, with what we could learn about it."""

    dataset: str
    module: str | None = None
    doc_count: int = 0
    observer_types: list[str] = Field(default_factory=list)
    observer_vendors: list[str] = Field(default_factory=list)
    observer_names: list[str] = Field(default_factory=list)
    host_os_types: list[str] = Field(default_factory=list)
    #: raw ``host.name`` values (up to 2000) and the true distinct count
    host_names: list[str] = Field(default_factory=list)
    host_count: int = 0
    indices: list[str] = Field(default_factory=list)
    community_id_count: int = 0
    #: top-level vendor namespaces present in the documents (e.g. "zeek", "suricata")
    namespaces: list[str] = Field(default_factory=list)
    #: dotted names of fields seen with a value in a sample of the dataset's documents, sorted,
    #: capped at MAX_DATASET_FIELDS; empty = unknown (not sampled)
    fields: list[str] = Field(default_factory=list)
    #: documents per cluster holding the dataset; key LOCAL_CLUSTER for the local one.
    #: Empty = not reported. Counts come from a bounded ``_index`` aggregation.
    clusters: dict[str, int] = Field(default_factory=dict)
    #: observer.name values seen per cluster (up to a few per cluster)
    cluster_observers: dict[str, list[str]] = Field(default_factory=dict)


class RuleInfo(BaseModel):
    rule_id: str
    name: str
    enabled: bool = False
    rule_type: str | None = None
    language: str | None = None
    query: str | None = None
    index_patterns: list[str] = Field(default_factory=list)
    technique_ids: list[str] = Field(default_factory=list)
    severity: str | None = None


class DiscoveryReport(BaseModel):
    streams: list[StreamInfo] = Field(default_factory=list)
    datasets: list[DatasetInfo] = Field(default_factory=list)
    #: how each cluster answered the discovery aggregation (empty = local only / not reported)
    cluster_results: list[ClusterResult] = Field(default_factory=list)
    #: raw ``host.name`` -> ``host.ip`` values seen in scope (a few per host; unfiltered)
    host_ips: dict[str, list[str]] = Field(default_factory=dict)


@runtime_checkable
class SiemBackend(Protocol):
    name: str

    async def capabilities(self) -> Capabilities: ...

    async def discover(self, patterns: list[str], time_range: TimeRange) -> DiscoveryReport: ...

    async def remote_clusters(self) -> list[RemoteClusterInfo]:
        """Remote clusters the source can search across; empty when it has no such concept."""
        ...

    async def field_caps(self, patterns: list[str]) -> dict[str, FieldInfo]: ...

    async def validate(self, request: QueryRequest) -> ValidationResult:
        """Dry-run: parse and plan the query without returning data."""
        ...

    async def execute(self, request: QueryRequest) -> QueryResult: ...

    async def list_rules(self) -> list[RuleInfo]: ...

    def deep_link(self, request: QueryRequest) -> str | None: ...

    async def aclose(self) -> None: ...


# --------------------------------------------------------------------------- network evidence


class NetCapabilities(BaseModel):
    model_config = ConfigDict(frozen=True)

    backend: str
    version: str | None = None
    community_id: bool = False
    pcap_export: bool = False
    payload_preview: bool = False
    deep_links: bool = False


class NetSession(BaseModel):
    node: str
    id: str
    fields: dict[str, Any] = Field(default_factory=dict)


class UniqueValue(BaseModel):
    value: str
    count: int


@runtime_checkable
class NetworkEvidenceBackend(Protocol):
    name: str

    async def capabilities(self) -> NetCapabilities: ...

    async def fields(self) -> dict[str, FieldInfo]: ...

    async def sessions(
        self, expression: str, time_range: TimeRange, fields: list[str], limit: int
    ) -> list[NetSession]: ...

    async def unique(
        self, field: str, expression: str, time_range: TimeRange, limit: int
    ) -> list[UniqueValue]: ...

    async def session_detail(self, node: str, session_id: str) -> NetSession: ...

    async def payload_preview(self, node: str, session_id: str, max_bytes: int) -> bytes: ...

    async def export_pcap(self, node: str, session_ids: list[str], max_bytes: int) -> bytes: ...

    def deep_link(self, expression: str, time_range: TimeRange) -> str | None: ...

    async def aclose(self) -> None: ...


def split_cluster(name: str) -> tuple[str, str]:
    """``alias:index`` -> (alias, index); a name without a cluster part -> (LOCAL_CLUSTER, name)."""
    cluster, sep, rest = name.partition(":")
    return (cluster, rest) if sep else (LOCAL_CLUSTER, name)


def cluster_of(index_value: object) -> str | None:
    """Remote cluster an ``_index`` value (``alias:index``) belongs to; None = the local one."""
    if not isinstance(index_value, str):
        return None
    cluster, sep, _ = index_value.partition(":")
    return cluster if sep and cluster else None
