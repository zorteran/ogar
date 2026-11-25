"""Node/edge vocabularies and per-kind property schemas (ADR-003).

``props`` is JSON in the database but never free-form: the store validates it against the
model registered here, and computes the dedup key in code (never taken from an agent).
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Graph(StrEnum):
    ENV = "env"
    THREAT = "threat"
    HUNT = "hunt"


GLOBAL_SCOPE = "global"


class Props(BaseModel):
    model_config = ConfigDict(extra="forbid")

    def dedup_key(self) -> str:
        raise NotImplementedError


# ------------------------------------------------------------------ environment graph


class DataStream(Props):
    name: str
    stream_kind: str = "index"

    def dedup_key(self) -> str:
        return self.name.lower()


class DataSource(Props):
    """One ``event.dataset`` as observed in scope."""

    dataset: str
    module: str | None = None
    family: Literal["zeek", "suricata", "endpoint", "other"] = "other"
    doc_count: int = 0
    community_id_ratio: float = 0.0
    community_id: bool = False
    host_os_types: list[str] = Field(default_factory=list)

    def dedup_key(self) -> str:
        return self.dataset.lower()


Unknown = Literal["unknown"]


class Sensor(Props):
    """A network probe. Visibility attributes default to *unknown*, never to "sees it"."""

    name: str
    sensor_kind: Literal["zeek", "suricata", "arkime", "other"] = "other"
    segment: str | None = None
    tap_mode: Literal["tap", "span", "inline"] | Unknown = "unknown"
    direction: Literal["north-south", "east-west", "both"] | Unknown = "unknown"
    tls_visibility: Literal["metadata", "decrypted", "none"] | Unknown = "unknown"
    retention_meta_days: int | None = None
    retention_pcap_days: int | None = None
    community_id: bool = False

    def dedup_key(self) -> str:
        return f"{self.sensor_kind}:{self.name.lower()}"


class EcsField(Props):
    name: str
    types: list[str]
    searchable: bool = True
    aggregatable: bool = True

    def dedup_key(self) -> str:
        return self.name


class NetworkSegment(Props):
    name: str
    cidrs: list[str] = Field(default_factory=list)

    def dedup_key(self) -> str:
        return self.name.lower()


class ExistingRule(Props):
    rule_id: str
    name: str
    enabled: bool = False
    rule_type: str | None = None
    language: str | None = None
    index_patterns: list[str] = Field(default_factory=list)
    technique_ids: list[str] = Field(default_factory=list)
    severity: str | None = None

    def dedup_key(self) -> str:
        return self.rule_id


# ------------------------------------------------------------------ threat graph


class Technique(Props):
    technique_id: str
    name: str
    stix_id: str
    tactics: list[str] = Field(default_factory=list)
    platforms: list[str] = Field(default_factory=list)
    data_sources: list[str] = Field(default_factory=list)
    is_subtechnique: bool = False
    revoked: bool = False
    deprecated: bool = False

    def dedup_key(self) -> str:
        return self.technique_id.upper()


class ThreatEntity(Props):
    """Actor (intrusion set), malware/tool or campaign from the ATT&CK bundle."""

    external_id: str
    name: str
    stix_id: str
    aliases: list[str] = Field(default_factory=list)
    is_tool: bool = False
    revoked: bool = False
    deprecated: bool = False

    def dedup_key(self) -> str:
        return self.external_id.upper()


NODE_KINDS: dict[Graph, dict[str, type[Props]]] = {
    Graph.ENV: {
        "data_stream": DataStream,
        "data_source": DataSource,
        "sensor": Sensor,
        "ecs_field": EcsField,
        "network_segment": NetworkSegment,
        "existing_rule": ExistingRule,
    },
    Graph.THREAT: {
        "technique": Technique,
        "actor": ThreatEntity,
        "malware": ThreatEntity,
        "campaign": ThreatEntity,
    },
    Graph.HUNT: {},  # stage 1
}

EDGE_KINDS = frozenset(
    {
        # environment
        "provides", "contains_field", "monitors", "covers_technique", "observed_on", "member_of",
        # threat
        "uses", "subtechnique_of", "attributed_to", "reported_in", "indicates",
        # hunt (stage 1)
        "spawns", "tests", "executed_as", "yields", "supports", "refutes", "derived_from",
        "promotes_to",
    }
)  # fmt: skip
