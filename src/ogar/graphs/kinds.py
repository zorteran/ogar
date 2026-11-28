"""Node/edge vocabularies and per-kind property schemas (ADR-003).

``props`` is JSON in the database but never free-form: the store validates it against the
model registered here, and computes the dedup key in code (never taken from an agent).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from enum import StrEnum
from typing import Any, Literal, Protocol

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    model_serializer,
)


class Graph(StrEnum):
    ENV = "env"
    THREAT = "threat"
    HUNT = "hunt"


GLOBAL_SCOPE = "global"


def normalise_host(name: str) -> str:
    """Canonical host name for coverage comparisons: lowercase, short DNS label (IPs kept)."""
    value = name.strip().lower()
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value.split(".", 1)[0]
    return value


#: addresses kept per host
MAX_HOST_IPS = 8


def clean_host_ips(values: Iterable[Any], cap: int = MAX_HOST_IPS) -> list[str]:
    """Canonical, de-duplicated own addresses of a host (ECS ``host.ip``), at most ``cap``.

    Loopback, link-local (169.254/16, fe80::/10) and unspecified addresses say nothing about
    which machine it is, so they are dropped; non-addresses too."""
    out: list[str] = []
    for value in values:
        try:
            ip = ipaddress.ip_address(str(value).strip().strip("[]").split("%", 1)[0])
        except ValueError:
            continue
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
            continue
        text = str(ip)
        if text not in out:
            out.append(text)
        if len(out) >= cap:
            break
    return out


#: upper bound of host names stored per data source (the true count is stored separately)
MAX_REPORTING_HOSTS = 2000


class Props(BaseModel):
    model_config = ConfigDict(extra="forbid")

    def dedup_key(self) -> str:
        raise NotImplementedError


# ------------------------------------------------------------------ environment graph


def source_key(source: str | None, key: str) -> str:
    """Dedup key of an object that lives on one configured source (ADR-013). ``source`` is
    None for the primary source, so single-source graphs keep the keys they always had."""
    return f"{source.lower()}@{key}" if source else key


class DataStream(Props):
    name: str
    stream_kind: str = "index"
    #: configured source holding the stream; None = the primary source
    source: str | None = None

    def dedup_key(self) -> str:
        return source_key(self.source, self.name.lower())


class DataSource(Props):
    """One ``event.dataset`` as observed in scope."""

    dataset: str
    module: str | None = None
    family: Literal["zeek", "suricata", "endpoint", "other"] = "other"
    doc_count: int = 0
    community_id_ratio: float = 0.0
    community_id: bool = False
    host_os_types: list[str] = Field(default_factory=list)
    #: normalised ``host.name`` values seen in the operation window (endpoint family only),
    #: sorted and capped at MAX_REPORTING_HOSTS; ``reporting_host_count`` is the true count
    reporting_hosts: list[str] = Field(default_factory=list)
    reporting_host_count: int = 0
    #: populated field names from the discovery sample (sorted); empty = unknown
    fields: list[str] = Field(default_factory=list)
    #: documents per cluster holding the dataset ("(local)" for the source's own cluster);
    #: empty = not reported
    clusters: dict[str, int] = Field(default_factory=dict)
    #: configured sources holding the dataset (primary first); empty = nodes written before
    #: multi-source support, i.e. the primary source only. The node is ONE per dataset: a
    #: dataset present on two sources is not two data sources.
    sources: list[str] = Field(default_factory=list)
    #: documents per configured source; ``doc_count`` is their sum
    source_docs: dict[str, int] = Field(default_factory=dict)

    def dedup_key(self) -> str:
        return self.dataset.lower()


class RemoteCluster(Props):
    """A remote cluster of the source, searched across with ``alias:index`` (ADR-013)."""

    alias: str
    connected: bool = True
    skip_unavailable: bool | None = None
    mode: str | None = None
    #: configured source that sees this remote cluster; None = the primary source
    source: str | None = None
    #: can ES|QL be run across this cluster (dry-run probe at discovery)? "blocked" = the
    #: backend refused definitively (e.g. licence); anything unproven stays "unknown"
    esql: Literal["ok", "blocked", "unknown"] = "unknown"
    esql_reason: str | None = None
    #: does the structured search path (ADR-015) work across this cluster? Probed the same way.
    search: Literal["ok", "unknown"] = "unknown"

    def dedup_key(self) -> str:
        return source_key(self.source, self.alias.lower())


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
    #: remote cluster this sensor's documents live on; None = the source's own cluster
    cluster: str | None = None
    #: configured source whose cluster holds the sensor's documents; None = the primary source
    source: str | None = None

    def dedup_key(self) -> str:
        where = f"{self.cluster.lower()}/" if self.cluster else ""
        return f"{self.sensor_kind}:{source_key(self.source, where + self.name.lower())}"


class EcsField(Props):
    name: str
    types: list[str]
    searchable: bool = True
    aggregatable: bool = True

    def dedup_key(self) -> str:
        return self.name


class ThreatFocus(Props):
    """What matters to the protected organisation: actors, reports, techniques of interest."""

    actor_ids: list[str] = Field(default_factory=list)
    technique_ids: list[str] = Field(default_factory=list)
    report_ids: list[str] = Field(default_factory=list)

    def dedup_key(self) -> str:
        return "focus"


class KeyTerrain(Props):
    """A system or service the mission of the protected organisation depends on."""

    name: str
    terrain_kind: str = "system"  # system | service | data | account
    hosts: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    segment: str | None = None
    criticality: Literal["low", "medium", "high", "critical"] = "high"
    owner: str | None = None
    note: str | None = None

    def dedup_key(self) -> str:
        return self.name.lower()


class HostInventory(Props):
    """Hosts that *should* send endpoint telemetry (imported by the analyst); one per operation."""

    hosts: list[str] = Field(default_factory=list)
    source: str = ""
    imported_at: str
    #: host -> directories it came from (``inventory sync``); a host without an entry was
    #: imported from a file. Nodes stored before directory sync existed load with the defaults.
    origins: dict[str, list[str]] = Field(default_factory=dict)
    #: host -> operating system, as the directory reports it
    os: dict[str, str] = Field(default_factory=dict)
    #: hosts the directory marks as domain controllers
    domain_controllers: list[str] = Field(default_factory=list)

    def dedup_key(self) -> str:
        return "inventory"


class HostAddresses(Props):
    """Own addresses of hosts as their events report them (ECS ``host.ip``), refreshed by every
    discovery run; one per operation. Feeds the ``ips`` of the environment's host assets."""

    #: normalised host name -> addresses (loopback and link-local already dropped)
    hosts: dict[str, list[str]] = Field(default_factory=dict)

    def dedup_key(self) -> str:
        return "addresses"


class SourceBaseline(BaseModel):
    """The baseline sections of one non-primary source (same shape as the top level)."""

    model_config = ConfigDict(extra="forbid")

    sections: dict[str, list[tuple[str, int]]] = Field(default_factory=dict)
    skipped: dict[str, str] = Field(default_factory=dict)
    ledger_ids: list[str] = Field(default_factory=list)


class Baseline(Props):
    """Deterministic reference picture of normal activity for one time window."""

    label: str
    window_from: str
    window_to: str
    computed_at: str
    #: section -> [[key, count], ...] (top talkers, services, external destinations, ...)
    sections: dict[str, list[tuple[str, int]]] = Field(default_factory=dict)
    skipped: dict[str, str] = Field(default_factory=dict)
    ledger_ids: list[str] = Field(default_factory=list)
    #: what the other in-scope sources said, each computed on its own connection and never added
    #: to the top-level sections (those belong to the primary source). Empty - and absent from
    #: the stored JSON - for single-source operations, so old rows and old readers are unaffected.
    by_source: dict[str, SourceBaseline] = Field(default_factory=dict)
    #: the source the top-level sections come from; set only when ``by_source`` is used
    source: str | None = None

    def dedup_key(self) -> str:
        return self.label.lower()

    @model_serializer(mode="wrap")
    def _omit_empty_sources(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data: dict[str, Any] = handler(self)
        if not self.by_source:
            data.pop("by_source", None)
        if self.source is None:
            data.pop("source", None)
        return data


class AssetProfile(Props):
    """What one address or host did in a time window: per source and facet, count per key.

    Computed by code (``ogar.dco.asset_profile``); a profile labelled ``reference`` is what a
    later window is compared with. A facet that is absent from ``sources[src]`` was skipped (see
    ``skipped``) - never read it as "nothing there"."""

    entity: str
    entity_kind: Literal["ip", "host"]
    label: str
    window_from: str
    window_to: str
    computed_at: str
    #: source -> facet -> [[key, count], ...], highest count first
    sources: dict[str, dict[str, list[tuple[str, int]]]] = Field(default_factory=dict)
    #: "source/facet" of facets whose answer hit the row limit (the list is cut)
    truncated: list[str] = Field(default_factory=list)
    #: "source/facet" (or "source", or "source/facet:incomplete") -> why it is missing or partial
    skipped: dict[str, str] = Field(default_factory=dict)
    ledger_ids: list[str] = Field(default_factory=list)

    def dedup_key(self) -> str:
        return asset_profile_key(self.entity, self.label)


def asset_profile_key(entity: str, label: str) -> str:
    return f"{entity.strip().lower()}|{label.strip().lower()}"


AlertGroupKind = Literal["detection_engine", "sensor", "log_rule"]
AlertGroupState = Literal["new", "triaging", "triaged", "failed"]
AlertVerdict = Literal["true_positive", "explained", "false_positive", "needs_review"]
#: ADR-026: what the deterministic first sieve decided about a group (not a verdict)
Disposition = Literal["emulation", "known_incident", "expected", "recurring", "to_triage"]
#: in rule order: the first rule that matches wins
DISPOSITIONS: tuple[Disposition, ...] = (
    "emulation",
    "known_incident",
    "expected",
    "recurring",
    "to_triage",
)


class PretriageReason(BaseModel):
    """One machine-readable reason (``code`` + ``params`` let the UI phrase it in the user's
    language) with its English ``text`` for the API and the CLI."""

    code: str
    text: str
    params: dict[str, str] = Field(default_factory=dict)


class Pretriage(BaseModel):
    """The first sieve (ADR-026): a disposition and a score, computed by code at sync time.
    It orders the queue and decides whether the queue spends a model run on the group by itself;
    it is NOT a verdict and hides nothing."""

    disposition: Disposition
    score: int = 0
    reasons: list[PretriageReason] = Field(default_factory=list)
    computed_at: str


def alert_group_key(kind: str, signature: str, entity: str) -> str:
    """One group = one signature (of one field kind) on one entity. Computed by code."""
    return f"{kind}|{_digest(signature)}|{entity.strip().lower()}"


class AlertGroup(Props):
    """One alert signature on one host (or address): the unit of the standing triage queue.

    Lives in the environment graph, scope = operation id. Counts and times come from the
    SIEM (``ogar.hunt.alert_queue.sync``); ``state`` / ``verdict`` are written by the queue.
    OGAR never changes the alert in the SIEM: this node is OGAR's own bookkeeping."""

    signature: str
    kind: AlertGroupKind
    entity: str
    entity_kind: Literal["host", "ip", "none"]
    count: int = 0
    first_seen: str
    last_seen: str
    severity: str = "unknown"
    technique_ids: list[str] = Field(default_factory=list)
    state: AlertGroupState = "new"
    mission_id: str | None = None
    verdict: AlertVerdict | None = None
    verdict_reason: str | None = None
    triaged_at: str | None = None
    #: ``last_seen`` of the group when it was triaged (newer alerts later = reason to reopen)
    triaged_last_seen: str | None = None
    #: ledger row of the sync query that produced the counts (short id)
    ledger_id: str | None = None
    #: error class and message of a failed triage
    error: str | None = None
    #: the verdict was copied from another operation of the same environment at sync time
    #: (``operation``, ``mission_id``, ``triaged_at``); cleared when this group is triaged itself
    inherited_from: dict[str, str | None] | None = None
    #: distinct hours of the operation window with at least one alert of this group (sync query);
    #: ``None`` while the SIEM could not tell
    hours_active: int | None = None
    #: the deterministic first sieve (ADR-026), recomputed at every sync
    pretriage: Pretriage | None = None
    #: the alert incident this group belonged to at the last sync (ADR-026; the id changes when
    #: the member set changes)
    incident_id: str | None = None

    def dedup_key(self) -> str:
        return alert_group_key(self.kind, self.signature, self.entity)


class NetworkSegment(Props):
    name: str
    cidrs: list[str] = Field(default_factory=list)
    description: str | None = None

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
    #: configured source the rule was imported from; None = the primary source
    source: str | None = None

    def dedup_key(self) -> str:
        return source_key(self.source, self.rule_id)


# ------------------------------------------------------------------ threat graph


class Technique(Props):
    technique_id: str
    name: str
    stix_id: str
    tactics: list[str] = Field(default_factory=list)
    platforms: list[str] = Field(default_factory=list)
    #: ATT&CK data component names that can reveal the technique (e.g. "Process Creation")
    data_sources: list[str] = Field(default_factory=list)
    summary: str = ""
    is_subtechnique: bool = False
    revoked: bool = False
    deprecated: bool = False

    def dedup_key(self) -> str:
        return self.technique_id.upper()


class Tactic(Props):
    tactic_id: str  # TA0011
    name: str
    shortname: str  # command-and-control (as used in technique kill-chain phases)

    def dedup_key(self) -> str:
        return self.shortname


class CtiReport(Props):
    title: str
    sha256: str
    source: str = ""
    media_type: str = "text/plain"
    technique_ids: list[str] = Field(default_factory=list)
    actor_ids: list[str] = Field(default_factory=list)
    ioc_count: int = 0

    def dedup_key(self) -> str:
        return self.sha256


class IocEnvSightings(BaseModel):
    """What the sweeps of one environment found for an indicator (a fact about that
    environment's data only)."""

    sightings: int = 0
    sightings_by_instance: dict[str, int] = Field(default_factory=dict)
    last_sighting: str | None = None
    #: when the indicator was last swept in this environment
    last_swept_at: str | None = None
    #: the operation whose sweep wrote this
    operation: str | None = None


class Ioc(Props):
    """Indicator with its own lifecycle, separate from hunts and detections.

    The indicator is instance-wide; ``sightings`` / ``sightings_by_instance`` / ``last_sighting``
    are those of the latest sweep in any environment and are not to be shown as hits of an
    environment: ``by_environment`` holds them per environment (``ogar.cti.hits``)."""

    ioc_type: Literal["ipv4", "domain", "url", "sha256", "sha1", "md5", "email"]
    value: str
    status: Literal["active", "expired", "false_positive"] = "active"
    first_reported: str | None = None
    expires: str | None = None
    last_sighting: str | None = None
    #: sightings of the last sweep, summed over every connection it asked
    sightings: int = 0
    #: the same, per connection (``siem``, ``siem[sonda]``, ``arkime@sonda01``...): the sum above
    #: is only meaningful together with this breakdown
    sightings_by_instance: dict[str, int] = Field(default_factory=dict)
    #: environment -> what its sweeps found; empty on rows written before this existed
    by_environment: dict[str, IocEnvSightings] = Field(default_factory=dict)

    def dedup_key(self) -> str:
        return f"{self.ioc_type}:{self.value.lower()}"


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


# ------------------------------------------------------------------ hunt graph (per mission)


def _digest(*parts: str) -> str:
    import hashlib

    return hashlib.sha256(
        "\n".join(" ".join(p.lower().split()) for p in parts).encode()
    ).hexdigest()[:24]


class Traffic(BaseModel):
    """What kind of traffic a network hypothesis is about (for the sensor visibility check)."""

    model_config = ConfigDict(extra="forbid")

    direction: Literal["north-south", "east-west", "any"] = "any"
    needs_decryption: bool = False


HypothesisStatus = Literal["open", "testing", "supported", "refuted", "inconclusive"]


class Hypothesis(Props):
    statement: str
    technique_ids: list[str] = Field(default_factory=list)
    data_sources: list[str] = Field(default_factory=list)
    traffic: Traffic | None = None
    #: hosts the hypothesis is about (normalised); empty = the whole environment
    hosts: list[str] = Field(default_factory=list)
    status: HypothesisStatus = "open"
    conclusion_reason: str | None = None
    #: numbers / times of the conclusion reason that no cited result contains (set by the program)
    unsupported_numbers: list[str] = Field(default_factory=list)

    def dedup_key(self) -> str:
        return _digest(self.statement)


class Intent(Props):
    uid: str  # generated by the program
    hypothesis_id: str
    description: str
    profile: Literal["host", "network", "pcap", "cti"]
    anchors: list[str] = Field(default_factory=list)
    status: Literal["pending", "running", "done", "failed"] = "pending"
    outcome: str | None = None
    #: names of the hunt playbooks the worker was given (set by the program)
    playbooks: list[str] = Field(default_factory=list)
    #: ATT&CK ids of those playbooks (set by the program; part of the closed list of finding tags)
    playbook_techniques: list[str] = Field(default_factory=list)
    #: numbers / times of the outcome that the intent's results do not contain (set by the program)
    unsupported_numbers: list[str] = Field(default_factory=list)

    def dedup_key(self) -> str:
        return self.uid


class Observation(Props):
    text: str
    intent_id: str
    ledger_id: str
    evidence_ref: str
    stance: Literal["supports", "refutes", "neutral"] = "neutral"
    net_session_refs: list[dict[str, Any]] = Field(default_factory=list)
    #: facts of the cited result, read by the program (``ogar.evidence.data.ObservationData``);
    #: ``None`` on rows written before it existed
    data: dict[str, Any] | None = None
    #: the one-line rendering of ``data`` shown next to the text everywhere
    data_line: str = ""
    #: numbers / times of ``text`` that the result does not contain (set by the program)
    unsupported_numbers: list[str] = Field(default_factory=list)

    def dedup_key(self) -> str:
        return _digest(self.ledger_id, self.text)


class Finding(Props):
    title: str
    description: str
    severity: Literal["info", "low", "medium", "high", "critical"] = "medium"
    technique_ids: list[str] = Field(default_factory=list)
    observation_ids: list[str]
    hypothesis_id: str | None = None
    entities: list[str] = Field(default_factory=list)
    #: short ids of analyst-supplied asset facts matching ``entities`` (context, not a verdict)
    context_facts: list[str] = Field(default_factory=list)
    #: short ids of the facts that explain it (ADR-023): active at record time, matched to
    #: ``entities`` and covering every technique. Re-checked at read time.
    explained_by: list[str] = Field(default_factory=list)
    #: numbers / times of title and description that no cited observation's result contains
    unsupported_numbers: list[str] = Field(default_factory=list)
    #: observation (id) the model named as showing the causal link its text claims
    causal_link: str | None = None
    #: the text claims a causal link / successful compromise and no observation links it
    unlinked_causal_claim: bool = False
    #: ids the worker tried to tag the finding with that are outside its closed list (STIX-valid
    #: only). A pointer for the analyst; never used for coverage, assessment, facts or rules.
    suggested_techniques: list[str] = Field(default_factory=list)

    def dedup_key(self) -> str:
        return _digest(self.title)


def finding_match_key(props: Mapping[str, Any]) -> str:
    """Wording-independent identity of a finding, for matching it between runs of a hunt.

    Computed from the sorted ATT&CK technique ids and the sorted normalised entities; the
    title is used only when the finding has neither. Works on stored props, so rows written
    before this existed need no migration.
    """
    techniques = sorted(
        {str(t).strip().upper() for t in props.get("technique_ids") or [] if str(t).strip()}
    )
    entities = sorted(
        {" ".join(str(e).lower().split()) for e in props.get("entities") or [] if str(e).strip()}
    )
    if not techniques and not entities:
        return "title:" + _digest(str(props.get("title", "")))
    return "content:" + _digest(",".join(techniques), ",".join(entities))


class Lead(Props):
    text: str
    status: Literal["open", "accepted", "rejected"] = "open"
    assignee: str | None = None
    source: str | None = None
    #: ATT&CK id the lead is about (checked against the local bundle); a candidate for a
    #: follow-up hypothesis, never a tag on a finding
    technique_id: str | None = None

    def dedup_key(self) -> str:
        return _digest(self.text)


class Gap(Props):
    description: str
    missing: Literal[
        "data_source", "sensor_visibility", "host_coverage", "field", "retention", "other"
    ]
    technique_ids: list[str] = Field(default_factory=list)
    hypothesis_id: str | None = None
    subject: str | None = None  # data source / sensor the gap is about

    def dedup_key(self) -> str:
        return _digest(self.missing, self.subject or "", self.description)


class Note(Props):
    uid: str
    text: str
    author: str

    def dedup_key(self) -> str:
        return self.uid


class DetectionCandidate(Props):
    uid: str
    finding_id: str
    title: str
    kind: Literal["elastic", "suricata", "sigma"]
    technique_ids: list[str] = Field(default_factory=list)
    status: str = "draft"
    #: detection lifecycle: requirements -> build -> tuning -> runbook -> production
    stage: Literal["requirements", "build", "tuning", "runbook", "production"] = "build"
    stage_history: dict[str, str] = Field(default_factory=dict)  # stage -> ISO timestamp
    #: source (connection) the rule is written for: its probe, backtest, alert counts and
    #: emulation check run there and its Kibana is the target. ``None`` = rows from before
    #: sources existed, i.e. the operation's primary source.
    source: str | None = None
    artifact_refs: dict[str, str] = Field(default_factory=dict)  # name -> evidence sha256
    validation: dict[str, Any] = Field(default_factory=dict)
    backtest: dict[str, Any] = Field(default_factory=dict)

    def dedup_key(self) -> str:
        return self.uid


class EmulationResult(Props):
    """Outcome of one emulation test against one detection: detected or missed."""

    uid: str
    candidate_id: str
    action_id: str
    test_name: str
    technique_id: str | None = None
    host: str
    started_at: str
    finished_at: str
    verdict: Literal["detected", "missed", "not_run"]
    hits: int = 0
    ledger_id: str | None = None
    note: str | None = None

    def dedup_key(self) -> str:
        return self.uid


class DetectionFeedback(Props):
    """Analyst verdict on alerts of a detection (feeds the false-positive rate)."""

    uid: str
    candidate_id: str
    verdict: Literal["true_positive", "false_positive"]
    count: int = 1
    comment: str | None = None
    author: str

    def dedup_key(self) -> str:
        return self.uid


NODE_KINDS: dict[Graph, dict[str, type[Props]]] = {
    Graph.ENV: {
        "data_stream": DataStream,
        "data_source": DataSource,
        "sensor": Sensor,
        "remote_cluster": RemoteCluster,
        "ecs_field": EcsField,
        "network_segment": NetworkSegment,
        "threat_focus": ThreatFocus,
        "key_terrain": KeyTerrain,
        "host_inventory": HostInventory,
        "host_addresses": HostAddresses,
        "baseline": Baseline,
        "asset_profile": AssetProfile,
        "alert_group": AlertGroup,
        "existing_rule": ExistingRule,
    },
    Graph.THREAT: {
        "technique": Technique,
        "tactic": Tactic,
        "cti_report": CtiReport,
        "ioc": Ioc,
        "actor": ThreatEntity,
        "malware": ThreatEntity,
        "campaign": ThreatEntity,
    },
    Graph.HUNT: {
        "hypothesis": Hypothesis,
        "intent": Intent,
        "observation": Observation,
        "finding": Finding,
        "lead": Lead,
        "gap": Gap,
        "note": Note,
        "detection_candidate": DetectionCandidate,
        "emulation_result": EmulationResult,
        "detection_feedback": DetectionFeedback,
    },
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


def hypothesis_fact_context(
    hypothesis_id: str, findings: Iterable[Mapping[str, Any]]
) -> tuple[list[str], bool]:
    """Analyst facts the findings of one hypothesis touch: ``(fact refs, every finding has one)``.

    Computed from what the program pinned to each finding (``context_facts``); shown as a label
    next to the verdict. It is context for the reader and never an input to the verdict."""
    mine = [f for f in findings if f.get("hypothesis_id") == hypothesis_id]
    refs = sorted({ref for f in mine for ref in f.get("context_facts") or []})
    return refs, bool(mine) and all(f.get("context_facts") for f in mine)


# ------------------------------------------------------------------ explanation (ADR-023)

Assessment = Literal["malicious", "explained", "unassessed"]
#: verdicts of an analyst review that make a finding "explained" (ADR-016)
EXPLAINING_REVIEWS = frozenset({"benign", "false_positive"})


def _tech(value: Any) -> str:
    return str(value).strip().upper()


def technique_covered(technique: str, explains: Iterable[str]) -> bool:
    """``technique`` is covered by a fact's list when it equals an entry or is a sub-technique
    of one (``T1021`` covers ``T1021.006``; never the reverse)."""
    wanted = _tech(technique)
    if not wanted:
        return False
    for entry in explains:
        entry = _tech(entry)
        if entry and (wanted == entry or ("." in wanted and wanted.split(".", 1)[0] == entry)):
            return True
    return False


def covers_all(techniques: Iterable[str], explains: Iterable[str]) -> bool:
    """Every technique is covered by ``explains``; false for an empty ``techniques``."""
    wanted = [_tech(t) for t in techniques if _tech(t)]
    listed = list(explains)
    return bool(wanted) and bool(listed) and all(technique_covered(t, listed) for t in wanted)


class _ExplainingFact(Protocol):
    @property
    def fact_id(self) -> str: ...

    @property
    def explains_techniques(self) -> list[str]: ...


def explaining_facts(
    finding_techniques: Iterable[str], matched_facts: Iterable[_ExplainingFact]
) -> list[str]:
    """Refs of the facts whose list covers EVERY technique of the finding. A finding without
    techniques is never explained; a fact without ``explains_techniques`` never explains."""
    techniques = [t for t in finding_techniques if _tech(t)]
    if not techniques:
        return []
    out: list[str] = []
    for fact in matched_facts:
        if covers_all(techniques, fact.explains_techniques or []) and fact.fact_id not in out:
            out.append(fact.fact_id)
    return out


def finding_explained_by(
    finding: Mapping[str, Any], active_facts: Mapping[str, Sequence[str]]
) -> list[str]:
    """The facts that explain this finding NOW: pinned at record time (``explained_by``), still
    active (a key of ``active_facts``, which maps ref -> ``explains_techniques``), and still
    covering every technique of the finding (a merged finding may have gained techniques)."""
    techniques = finding.get("technique_ids") or []
    return sorted(
        {
            ref
            for ref in finding.get("explained_by") or []
            if ref in active_facts and covers_all(techniques, active_facts[ref])
        }
    )


def hypothesis_assessment(
    status: str,
    findings: Iterable[Mapping[str, Any]],
    *,
    active_facts: Mapping[str, Sequence[str]],
    reviews: Mapping[str, str],
) -> Assessment | None:
    """The second axis of a verdict (ADR-023), computed at read time and never stored.

    ``None`` unless the hypothesis is ``supported``. ``malicious`` when the analyst's latest
    review of any finding is ``confirmed`` (it beats every fact); ``explained`` when every
    finding is explained (reviewed ``benign`` / ``false_positive``, or by an active fact that
    covers all its techniques); otherwise ``unassessed`` - also for a hypothesis without
    findings. ``reviews`` maps ``finding_match_key`` to the latest review verdict."""
    if status != "supported":
        return None
    mine = list(findings)
    verdicts = [reviews.get(finding_match_key(f)) for f in mine]
    if "confirmed" in verdicts:
        return "malicious"
    if mine and all(
        v in EXPLAINING_REVIEWS or finding_explained_by(f, active_facts)
        for f, v in zip(mine, verdicts, strict=True)
    ):
        return "explained"
    return "unassessed"


def hypothesis_explained_by(
    findings: Iterable[Mapping[str, Any]], active_facts: Mapping[str, Sequence[str]]
) -> list[str]:
    """Refs of the active facts that explain at least one finding of the hypothesis."""
    return sorted({ref for f in findings for ref in finding_explained_by(f, active_facts)})
