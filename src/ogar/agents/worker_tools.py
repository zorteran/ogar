"""Worker tools. Small sets per profile, strict schemas, bounded text results.

Every tool that touches data goes through ``QueryService`` (guard, ledger, evidence) and
prints the ``ledger_id`` the worker must cite in ``record_observation``.
"""

from __future__ import annotations

import logging
import re
import uuid
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, Field, create_model
from sqlalchemy import select

from ogar.agents.deps import Deps
from ogar.agents.loop import Tool, ToolError
from ogar.analytics import primitives
from ogar.analytics.community_id import community_id_v1
from ogar.analytics.query_builder import (
    INDEX_COLUMN,
    BuildError,
    EventQuery,
    Filter,
    Op,
    build_events_query,
    esql_condition,
)
from ogar.analytics.render import mark_untrusted, render_cell, render_outcome, short_id, with_hint
from ogar.backends.base import LOCAL_CLUSTER, FieldInfo, NetSession, QueryLanguage, cluster_of
from ogar.db.models import AgentStepRow, GraphNodeRow
from ogar.dco.asset_profile import (
    Measured,
    ProfileDiff,
    compare_profiles,
    load_profile,
    measure_asset,
    normalize_entity,
)
from ogar.domain.models import Actor, Operation, QueryContext, TimeRange
from ogar.graphs.kinds import AssetProfile, explaining_facts
from ogar.guard import esql_inspect
from ogar.guard.scope import cluster_in_scope
from ogar.hunt.service import EvidenceChallenge, HuntError, TechniqueNotAllowed, short
from ogar.hunt.techniques import AllowedTechniques
from ogar.knowledge.context import with_address_map, with_known_assets
from ogar.knowledge.models import HostMention, MatchedFact
from ogar.services.events import NO_ESQL_BACKEND
from ogar.services.network import NetOutcome, NetworkService, session_ref
from ogar.services.query import QueryOutcome, SourceError

log = logging.getLogger("ogar.worker_tools")
_NAME = re.compile(r"^[A-Za-z0-9_.\-]+$")
_FIELD = re.compile(r"^[@A-Za-z_][A-Za-z0-9_.@]*$")
#: ECS fields shown by the flow pivot, when the environment has them
PIVOT_FIELDS = (
    "@timestamp", "event.dataset", "event.action", "source.ip", "source.port", "destination.ip",
    "destination.port", "network.transport", "network.bytes", "rule.name", "url.original",
    "dns.question.name", "tls.server.name", "host.name", "process.name", "process.pid",
    "process.entity_id", "process.executable", "user.name",
)  # fmt: skip


#: populated on almost every document and rarely what a hunt filters on: left out of field cards
_BOILERPLATE = (
    "agent.", "ecs.", "input.", "log.", "fileset.", "service.", "container.", "cloud.",
    "elastic_agent.", "data_stream.", "host.os.", "host.architecture", "host.id", "host.mac",
    "host.containerized", "host.hostname", "event.ingested", "event.created", "event.kind",
    "event.module", "event.dataset", "event.original", "tags", "@timestamp", "message",
    "suricata.eve.stats.",
)  # fmt: skip
_STRING_TYPES = frozenset({"keyword", "text", "wildcard", "constant_keyword", "match_only_text"})
MAX_CARD_FIELDS = 60
MAX_CARD_DATASETS = 4
#: dataset prefixes written by network sensors (the ones with a PCAP next to them)
_SENSOR_DATASETS = ("zeek.", "suricata.")
#: clusters a flow pivot asks the Arkime of, at most (a flow seen on more is listed, not queried)
MAX_PIVOT_CLUSTERS = 3
#: analytic lines kept per ledger row, and challenges of one kind per worker run
MAX_ANALYTIC_LINES = 40
MAX_CLAIM_CHALLENGES = 2
_LEDGER_REF = re.compile(r"ledger_id:? ([0-9a-f]{8})|\[([0-9a-f]{8})\]")
#: tools whose rendered text holds values the stored rows do not (see ``WorkerContext.note_text``)
NOTED_TOOLS = frozenset(
    {
        "asset_profile", "pivot_community_id", "arkime_sessions", "arkime_unique",
        "arkime_session_detail", "arkime_payload_preview",
    }
)  # fmt: skip


#: the only field types the tools build queries on (geo, flattened, nested... are left out)
_QUERYABLE = _STRING_TYPES | frozenset({
    "version", "long", "integer", "short", "byte", "double", "float", "half_float",
    "scaled_float", "unsigned_long", "ip", "date", "date_nanos", "boolean",
})  # fmt: skip


def queryable(info: FieldInfo) -> bool:
    return bool(_FIELD.match(info.name)) and bool(info.types) and set(info.types) <= _QUERYABLE


def _typed(name: str, fields: dict[str, FieldInfo]) -> str:
    """``name`` for string fields, ``name(type)`` for the rest: the type decides the literal."""
    types = fields[name].types if name in fields else ()
    return name if not types or set(types) <= _STRING_TYPES else f"{name}({'/'.join(types)})"


def render_field_card(dataset: str, populated: list[str], fields: dict[str, FieldInfo]) -> str:
    """One prompt line: the fields of a dataset that actually carry values."""
    names = [
        n
        for n in populated
        if n in fields and queryable(fields[n]) and not n.startswith(_BOILERPLATE)
    ]
    more = (
        f" (+{len(names) - MAX_CARD_FIELDS} more: find_fields)"
        if len(names) > MAX_CARD_FIELDS
        else ""
    )
    return f"{dataset}: " + " ".join(_typed(n, fields) for n in names[:MAX_CARD_FIELDS]) + more


def _dataset(value: str) -> str:
    if not _NAME.match(value):
        raise ToolError(f"invalid dataset name {value!r}")
    return value


def _field(value: str) -> str:
    if not _FIELD.match(value):
        raise ToolError(f"invalid field name {value!r}")
    return value


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


_SOURCE_DESC = (
    "Source (connection) to query; names from the SOURCES line. Omit it when the dataset "
    "lives on exactly one source."
)


def with_source(model: type[BaseModel]) -> type[BaseModel]:
    """The same argument model plus an optional ``source`` (only multi-source operations get it,
    so single-source prompts and tool schemas stay exactly as small as before)."""
    return create_model(
        model.__name__,
        __base__=model,
        source=(str | None, Field(default=None, description=_SOURCE_DESC)),
    )


_CLUSTER_DESC = (
    "Remote cluster (sensor) whose Arkime to ask; names from the PCAP line. Omit it for the "
    "Arkime of the central cluster's own data."
)


def with_cluster(model: type[BaseModel]) -> type[BaseModel]:
    """The same argument model plus an optional ``cluster`` (only operations with a sensor
    Arkime get it, so single-Arkime tool schemas stay exactly as before)."""
    return create_model(
        model.__name__,
        __base__=model,
        cluster=(str | None, Field(default=None, description=_CLUSTER_DESC)),
    )


def _clu(args: BaseModel) -> str | None:
    value = getattr(args, "cluster", None)
    return value.strip() if isinstance(value, str) and value.strip() else None


def _src(args: BaseModel) -> str | None:
    value = getattr(args, "source", None)
    return value if isinstance(value, str) and value.strip() else None


class WorkerContext:
    def __init__(
        self,
        deps: Deps,
        operation: Operation,
        mission_id: uuid.UUID,
        intent_id: uuid.UUID,
        window: TimeRange | None = None,
    ) -> None:
        #: mission-level time window (re-runs, recurring hunts); None = the operation window
        self.window = window
        #: hosts the intent's hypothesis names (set by the worker role); fact matching falls
        #: back to them for a finding recorded without entities
        self.hypothesis_hosts: list[str] = []
        #: the closed list of technique ids a finding of this intent may carry (set by the
        #: worker role; ``None`` = no hypothesis known, no restriction)
        self.allowed_techniques: AllowedTechniques | None = None
        #: ids the worker tagged outside that list and was sent back for; attached to the next
        #: finding as ``suggested_techniques`` when it no longer carries them
        self.dropped_techniques: list[str] = []
        self.deps = deps
        self.operation = operation
        self.mission_id = mission_id
        self.intent_id = intent_id
        self.actor = Actor(type="agent", id=f"worker:{short(intent_id)}")
        self.query_ctx = QueryContext(
            operation=operation,
            actor=self.actor,
            mission_id=mission_id,
            intent_id=intent_id,
            window=window,
        )
        query = deps.query
        #: primary source of the operation's environment, and the in-scope sources (primary first)
        self.primary = query.primary_of(operation)
        try:
            self.sources = query.sources_for(operation)
        except SourceError:  # environment not configured here: every query is rejected anyway
            self.sources = [self.primary]
        self.multi = len(self.sources) > 1
        #: FROM targets of the primary source (the whole scope of a single-source operation)
        try:
            self.source = ", ".join(query.targets_for(operation, self.primary))
        except SourceError:  # no event indices in scope: every query is rejected anyway
            self.source = ", ".join(operation.scope.index_patterns)
        #: ledger id (8 hex) -> network session refs found by that call, attached to observations
        self.net_refs: dict[str, list[dict[str, Any]]] = {}
        #: ledger id (8 hex) -> lines of an analytic tool's own result for that query (derived
        #: values that are no cell of the stored rows); the program turns them into data
        self.analytic: dict[str, list[str]] = {}
        #: texts already sent back once, and how many challenges each kind used (see
        #: :meth:`may_challenge`)
        self._challenged: set[str] = set()
        self._challenge_count: dict[str, int] = {}
        #: dataset (lower case) -> populated field names from discovery; [] = not known
        self._populated: dict[str, list[str]] = {}
        #: sources where ES|QL across clusters was refused during this intent (ADR-015)
        self._search_only: set[str] = set()

    def note_analytic(self, ledger_id: str, lines: list[str]) -> None:
        """Remember the lines of a tool's own structured result for the query ``ledger_id``."""
        bucket = self.analytic.setdefault(ledger_id.strip().lower()[:8], [])
        bucket.extend(line.strip() for line in lines if line.strip())
        del bucket[MAX_ANALYTIC_LINES:]

    def note_text(self, text: str) -> None:
        """Remember a tool's rendered text for every ledger id it prints (a flow pivot, an
        asset profile, Arkime sessions: counts the stored rows do not hold)."""
        lines = text.splitlines()
        ids = dict.fromkeys(m.group(1) or m.group(2) for m in _LEDGER_REF.finditer(text))
        for ledger_id in ids:
            self.note_analytic(ledger_id, lines)

    def may_challenge(self, kind: str, text: str) -> bool:
        """Should this text be sent back for what the evidence does not support? Once per
        distinct text (a repeat is accepted), and at most :data:`MAX_CLAIM_CHALLENGES` per
        kind in one run: a worker must not burn its step budget on wording."""
        key = f"{kind}:{' '.join(text.lower().split())}"
        return (
            key not in self._challenged
            and self._challenge_count.get(kind, 0) < MAX_CLAIM_CHALLENGES
        )

    def mark_challenged(self, kind: str, text: str) -> None:
        self._challenged.add(f"{kind}:{' '.join(text.lower().split())}")
        self._challenge_count[kind] = self._challenge_count.get(kind, 0) + 1

    def from_for(self, source: str | None = None) -> str:
        """FROM targets of the scope on one source (None = primary)."""
        try:
            return ", ".join(self.deps.query.targets_for(self.operation, source or self.primary))
        except SourceError as exc:
            raise ToolError(str(exc)) from exc

    def has_remote(self, source: str) -> bool:
        """Does the scope reach remote clusters (``alias:index`` patterns) on this source?"""
        return any(":" in p for p in self.operation.scope.patterns_for(source, self.primary))

    def sensor_clusters(self, source: str) -> list[str]:
        """Remote clusters of a source that have their own Arkime and are in scope."""
        net = self.deps.net
        return net.clusters_with_network(self.operation, source) if net is not None else []

    def label(self, source: str | None) -> str:
        """Head-line suffix naming the source of a result when it is not the primary one."""
        return f" | source: {source}" if source and source != self.primary else ""

    async def fields(self, source: str | None = None) -> dict[str, FieldInfo]:
        name = source or self.primary
        try:
            targets = self.deps.query.targets_for(self.operation, name)
        except SourceError as exc:
            raise ToolError(str(exc)) from exc
        return await self.deps.query.known_fields(targets, name)

    async def pick_source(self, dataset: str | None, explicit: str | None) -> str:
        """The source a tool call goes to, decided by code (never by the model's FROM clause).

        An explicit ``source`` must be in scope. Otherwise a single-source operation always uses
        its source; with several, a dataset must be held by exactly one in-scope source (from the
        environment graph), and tools without a dataset default to the primary source.
        """
        if explicit:
            if explicit not in self.sources:
                raise ToolError(f"unknown source {explicit!r}; in scope: {', '.join(self.sources)}")
            return explicit
        if not self.multi or dataset is None:
            return self.primary
        held = await self.deps.hunt.dataset_sources(self.operation, dataset)
        if held is None:
            raise ToolError(
                f"dataset {dataset!r} is not in the discovered data sources of any in-scope "
                f"source ({', '.join(self.sources)}); check the DATA SOURCES list"
            )
        candidates = [s for s in (held or [self.primary]) if s in self.sources]
        if len(candidates) == 1:
            return candidates[0]
        if not candidates:
            raise ToolError(
                f"dataset {dataset!r} is not held by any in-scope source ({', '.join(self.sources)})"
            )
        raise ToolError(
            f"dataset {dataset!r} is held by several sources: {', '.join(candidates)}; "
            "repeat the call with source=<name> (each source is queried separately)"
        )

    async def populated(self, dataset: str) -> list[str]:
        """Fields discovery saw with a value in this dataset; empty when it never sampled it."""
        key = dataset.lower()
        if key not in self._populated:
            found = await self.deps.hunt.dataset_fields(self.operation, [dataset])
            self._populated[key] = next(iter(found.values()), [])
        return self._populated[key]

    async def source_for(self, clusters: list[str], source: str | None = None) -> str:
        """FROM targets of the operation scope on one source, restricted to the named clusters.

        Built from the scope's own patterns, so every target is inside the scope; the model
        never writes the FROM clause of this tool. Empty list = every pattern of the scope.
        """
        name = source or self.primary
        patterns = self.operation.scope.event_patterns_for(name, self.primary)
        if not clusters:
            return self.from_for(name)
        tag = None if name == self.primary else name
        known = {
            LOCAL_CLUSTER,
            *await self.deps.hunt.remote_cluster_aliases(self.operation, tag),
            *(c for p in patterns if (c := p.partition(":")[0]) and ":" in p and "*" not in c),
        }
        wanted = list(dict.fromkeys(c.strip() for c in clusters if c.strip()))
        unknown = [c for c in wanted if c not in known]
        if unknown:
            raise ToolError(
                f"unknown cluster(s): {', '.join(unknown)}. Valid: {', '.join(sorted(known))}"
            )
        targets: list[str] = []
        for pattern in patterns:
            _, sep, index = pattern.partition(":")
            if not sep:
                if LOCAL_CLUSTER in wanted:
                    targets.append(pattern)
                continue
            targets += [
                f"{alias}:{index}"
                for alias in wanted
                if alias != LOCAL_CLUSTER and cluster_in_scope(alias, [pattern])
            ]
        targets = list(dict.fromkeys(targets))
        if not targets:
            raise ToolError(
                f"the operation scope has no index pattern for cluster(s): {', '.join(wanted)}"
            )
        return ", ".join(targets)

    async def field_cards(self, datasets: list[str]) -> str:
        lines = []
        for dataset in datasets[:MAX_CARD_DATASETS]:
            names = await self.populated(dataset)
            if names:
                try:  # the card shows the field types of the source that holds the dataset
                    source = await self.pick_source(dataset, None)
                except ToolError:
                    source = self.primary
                lines.append(render_field_card(dataset, names, await self.fields(source)))
        return "\n".join(lines)

    async def esql(
        self,
        text: str,
        *,
        time_range: TimeRange | None = None,
        analytic: bool = False,
        source: str | None = None,
    ) -> QueryOutcome:
        return await self.deps.query.run(
            self.query_ctx,
            language=QueryLanguage.ESQL,
            text=text,
            time_range=time_range or self.window,
            analytic=analytic,
            source=source,
        )

    # ------------------------------------------------------------------ query path (ADR-015)

    def _remote_mode(self, source: str) -> str:
        return self.deps.events.remote_mode(source)

    async def uses_search(self, source: str, targets: str) -> bool:
        """Must this call go through plain search instead of ES|QL? Decided by code, see
        :meth:`EventService.uses_search`; a licence refusal seen during this intent counts."""
        return await self.deps.events.uses_search(
            self.query_ctx, source, targets, refused=self._search_only
        )

    async def _populated_fields(self, dataset: str) -> list[str]:
        return await self.populated(dataset)

    async def search(
        self,
        query: EventQuery,
        *,
        source: str,
        targets: str,
        dataset: str | None = None,
        time_range: TimeRange | None = None,
        analytic: bool = False,
        max_show: int | None = None,
    ) -> QueryOutcome:
        """Run a structured query through the search envelope (never written by the model)."""
        try:
            return await self.deps.events.search(
                self.query_ctx,
                query,
                source=source,
                targets=targets,
                dataset=dataset,
                populated=self._populated_fields,
                time_range=time_range or self.window,
                analytic=analytic,
                max_show=max_show,
            )
        except (BuildError, SourceError) as exc:
            raise ToolError(str(exc)) from exc

    async def events(
        self,
        query: EventQuery,
        esql_text: str,
        *,
        source: str,
        targets: str,
        dataset: str | None = None,
        time_range: TimeRange | None = None,
        analytic: bool = False,
        max_show: int | None = None,
    ) -> tuple[QueryOutcome, bool]:
        """One structured query on the path that works for its targets. Returns the outcome
        and whether plain search was used (column names of derived values differ there)."""
        try:
            return await self.deps.events.events(
                self.query_ctx,
                query,
                esql_text,
                source=source,
                targets=targets,
                dataset=dataset,
                populated=self._populated_fields,
                time_range=time_range or self.window,
                analytic=analytic,
                max_show=max_show,
                refused=self._search_only,
            )
        except (BuildError, SourceError) as exc:
            raise ToolError(str(exc)) from exc

    def rows(self, outcome: QueryOutcome) -> tuple[list[str], list[list[object]]]:
        if not outcome.ok or outcome.evidence_ref is None:
            raise ToolError(f"query rejected: {outcome.reason}{with_hint(outcome.hint)}")
        return self.deps.query.load_rows(outcome.evidence_ref)


# ------------------------------------------------------------------ argument models


class EsqlArgs(BaseModel):
    query: str = Field(description="Full ES|QL query starting with FROM <allowed index pattern>.")


class FindFieldsArgs(BaseModel):
    contains: str = Field(description="Substring of the field name, e.g. 'dns.question'.")
    dataset: str | None = Field(
        default=None,
        description="If set, also count documents with a value per field in this dataset "
        "(fields that are mapped but empty are marked EMPTY).",
    )


class FilterArg(BaseModel):
    field: str = Field(description="Exact field name, e.g. 'process.name'.")
    op: Op = Field(
        default="eq",
        description="eq / ne; contains, starts_with, ends_with (text, case-insensitive); "
        "gt, gte, lt, lte (numbers); exists, missing (no values).",
    )
    values: list[str] = Field(
        default_factory=list,
        max_length=20,
        description="One or more values, any of them matches. IP fields also take a CIDR "
        "such as '10.0.0.0/8'. Plain text: no quotes, no wildcards, no escaping.",
    )


class EventsArgs(BaseModel):
    dataset: str = Field(description="event.dataset value, e.g. 'zeek.http'.")
    filters: list[FilterArg] = Field(
        default_factory=list, max_length=8, description="Conditions; all must hold."
    )
    group_by: list[str] = Field(
        default_factory=list,
        max_length=3,
        description="If set: count events per value of these fields (stacking) instead of "
        "listing events.",
    )
    show: list[str] = Field(
        default_factory=list, max_length=12, description="Fields to show when listing events."
    )
    rare: bool = Field(default=False, description="With group_by: least frequent first.")
    clusters: list[str] = Field(
        default_factory=list,
        max_length=10,
        description="Limit to these clusters/sensors (names from the CLUSTERS line; "
        "'(local)' = the central cluster). Empty = everything in scope.",
    )


class BeaconArgs(BaseModel):
    dataset: str = Field(description="Connection-level dataset, e.g. 'zeek.connection'.")
    where: str | None = Field(default=None, description="Optional extra ES|QL condition.")


class DnsArgs(BaseModel):
    dataset: str = Field(description="DNS dataset, e.g. 'zeek.dns'.")


class LongConnArgs(BaseModel):
    dataset: str = Field(description="Connection-level dataset.")
    min_seconds: int = Field(default=600, ge=1)


class TimelineArgs(BaseModel):
    host: str = Field(description="host.name value.")
    timestamp: str = Field(description="ISO 8601 timestamp to centre on.")
    window_minutes: int = Field(default=5, ge=1, le=120)


class ProcessTreeArgs(BaseModel):
    entity_id: str = Field(description="process.entity_id of the process of interest.")


class FirstSeenArgs(BaseModel):
    dataset: str
    field: str
    value: str


class AssetProfileArgs(BaseModel):
    entity: str = Field(description="An IP address (e.g. 10.0.0.5) or a host.name value.")


class PivotArgs(BaseModel):
    community_id: str | None = Field(
        default=None, description="network.community_id of the flow, e.g. '1:abc...='."
    )
    source_ip: str | None = Field(default=None, description="Only if no community_id is known.")
    source_port: int | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    protocol: Literal["tcp", "udp"] = "tcp"


class ArkimeSessionsArgs(BaseModel):
    expression: str = Field(
        description="Arkime expression, e.g. ip.dst == 203.0.113.7 && port.dst == 80"
    )
    fields: list[str] = Field(default_factory=list, description="Extra Arkime fields to show.")
    limit: int = Field(default=20, ge=1, le=100)


class ArkimeUniqueArgs(BaseModel):
    field: str = Field(description="Arkime field to count values of, e.g. host.dns.")
    expression: str = Field(default="", description="Optional Arkime expression filter.")


class ArkimeSessionArgs(BaseModel):
    node: str
    session_id: str


class ArkimePayloadArgs(BaseModel):
    node: str
    session_id: str
    max_bytes: int = Field(default=600, ge=1, le=4000)


# Length caps on what a worker writes. Generating text is where a mission's time goes (queries
# take seconds, the model minutes), and unbounded fields grew to 3-4x what the prompt asked for,
# each level restating the one below (observation -> finding -> outcome). The description
# names the target; the cap is deliberately looser, so a retry is rare.
OBSERVATION_CHARS = 600
FINDING_CHARS = 1500
NOTE_CHARS = 450
OUTCOME_CHARS = 600


class ObservationArgs(BaseModel):
    text: str = Field(
        max_length=OBSERVATION_CHARS,
        description="What the data shows, with concrete values: 1-2 sentences, about 350 "
        "characters. One fact per observation; no reasoning, no restating of the hypothesis. "
        "Numbers and times must come from the result (see DATA after recording).",
    )
    ledger_id: str = Field(description="ledger_id printed by the query that shows it.")
    stance: Literal["supports", "refutes", "neutral"] = Field(
        description="Relation to the hypothesis."
    )


class FindingArgs(BaseModel):
    title: str
    description: str = Field(
        max_length=FINDING_CHARS,
        description="What happened, where, when; cite concrete values. About 900 characters: "
        "the observations hold the detail, do not repeat them in full.",
    )
    severity: Literal["info", "low", "medium", "high", "critical"]
    technique_ids: list[str] = Field(default_factory=list, description="ATT&CK IDs like T1071.004.")
    observation_ids: list[str] = Field(description="Ids returned by record_observation.")
    entities: list[str] = Field(
        default_factory=list, description="Key IPs, domains, hosts, users, process names."
    )
    link_observation: str | None = Field(
        default=None,
        description="Only when the text says one event caused or enabled another, or that an "
        "account or host was compromised: the id of the observation that shows that link.",
    )


def finding_args_for(allowed: AllowedTechniques | None) -> type[BaseModel]:
    """``FindingArgs`` whose ``technique_ids`` is limited to the closed list of the intent's
    hypothesis: an enum in the JSON schema while the list is short, the list in the description
    otherwise. The service enforces the list either way."""
    if allowed is None:
        return FindingArgs
    if not allowed.ids:
        text = "Leave empty: this hypothesis names no technique."
        return create_model(
            "FindingArgs",
            __base__=FindingArgs,
            technique_ids=(list[str], Field(default_factory=list, description=text)),
        )
    enum = allowed.enum()
    extra: dict[str, Any] | None = {"items": {"type": "string", "enum": enum}} if enum else None
    return create_model(
        "FindingArgs",
        __base__=FindingArgs,
        technique_ids=(
            list[str],
            Field(
                default_factory=list,
                description="ATT&CK IDs, only from the allowed list: " + allowed.describe(),
                json_schema_extra=extra,
            ),
        ),
    )


class LeadArgs(BaseModel):
    text: str = Field(
        max_length=NOTE_CHARS,
        description="Something worth a separate look, outside this intent. 1-2 sentences.",
    )
    technique_id: str | None = Field(
        default=None,
        description="ATT&CK ID the lead is about, e.g. T1047 when you saw its evidence "
        "outside this intent's techniques.",
    )


class GapArgs(BaseModel):
    description: str = Field(
        max_length=NOTE_CHARS, description="What is missing and what it prevents. 1-2 sentences."
    )
    missing: Literal[
        "data_source", "sensor_visibility", "host_coverage", "field", "retention", "other"
    ]
    subject: str | None = Field(
        default=None,
        description="For data_source: the dataset name discovery does not have. For "
        "host_coverage: the host that does not report. For sensor_visibility: the network "
        "sensor, not an endpoint dataset.",
    )


class TraceSearchArgs(BaseModel):
    query: str = Field(description="Text to look for in other workers' steps.")


class TraceGetArgs(BaseModel):
    intent_id: str = Field(description="Intent id (8 hex chars) from search_worker_traces.")


class FinishArgs(BaseModel):
    outcome: str = Field(
        max_length=OUTCOME_CHARS,
        description="1-2 sentences, about 300 characters: the answer to the intent. Everything "
        "you recorded is already saved; do not repeat observations or findings.",
    )


# ------------------------------------------------------------------ asset profile rendering

ASSET_PROFILE_MAX_CHARS = 1500
_KEY_CHARS = 48


def _clip(text: str, n: int) -> str:
    return text if len(text) <= n else text[: n - 1] + "…"


def _keys(rows: list[tuple[str, int]], n: int) -> str:
    return ", ".join(f"{_clip(k, _KEY_CHARS)} x{c}" for k, c in rows[:n])


def _day(iso: str) -> str:
    return iso[:16]  # minutes: windows of re-runs can be shorter than a day


def render_asset_profile(
    measured: Measured,
    reference: AssetProfile | None,
    *,
    primary: str,
    diff: ProfileDiff | None = None,
    top: int = 8,
) -> str:
    """Compact text of a fresh profile, with the comparison when a reference exists.

    Without a reference it only lists what the asset did and says so - the tool never calls
    anything "new" or "normal" then. ``top`` is lowered by the caller until the text fits."""
    p = measured.profile

    def pre(src: str) -> str:
        return "" if src == primary else f"[{src}] "

    first = next(iter(measured.ledger.values()), "none")
    lines = [
        f"ledger_id: {first} | {p.entity_kind} {p.entity} | window {_day(p.window_from)}.."
        f"{_day(p.window_to)} | each line ends with the ledger_id of its query"
    ]
    if diff is None:
        for src, facets in p.sources.items():
            for facet, rows in facets.items():
                key = f"{src}/{facet}"
                cut = " (TRUNCATED at row limit: list is cut)" if key in p.truncated else ""
                lines.append(
                    f"{pre(src)}{facet}: {len(rows)} keys{cut}"
                    + (
                        f", top: {_keys(rows, top)}"
                        if rows
                        else " (no events matched, not proof of absence)"
                    )
                    + f" [{measured.ledger.get(key, '?')}]"
                )
    else:
        assert reference is not None
        win = f"{_day(reference.window_from)}..{_day(reference.window_to)}"
        for d in diff.facets:
            key = f"{d.source}/{d.facet}"
            line = (
                f"{pre(d.source)}{d.facet}: {d.keys_now} keys now, {len(d.new)} new vs reference "
                f"(window {win})" + (f": {_keys(d.new, top)}" if d.new else "")
            )
            if d.possibly_new:
                line += f"; possibly new (reference cut, not proven): {_keys(d.possibly_new, top)}"
            if d.gone:
                line += f"; {len(d.gone)} gone, e.g. {_keys(d.gone, 3)}"
            lines.append(f"{line} [{measured.ledger.get(key, '?')}]")
        for key, why in diff.uncertain.items():
            lines.append(f"uncertain {key}: {_clip(why, 110)}")
        for key, why in diff.not_compared.items():
            lines.append(f"not compared {key}: {_clip(why, 110)}")
    for key, why in p.skipped.items():
        if diff is not None and key != "*":
            continue  # per-facet and per-source skips are "not compared" / "uncertain" lines
        lines.append(f"skipped {key}: {_clip(why, 110)}")
    if reference is None:
        lines.append(
            f"NO REFERENCE PROFILE for {p.entity}: this shows what the asset did in the window, "
            'not whether it is usual. Do not call anything "new" or "normal" from it.'
        )
    return "\n".join(lines)


def fit_asset_profile(measured: Measured, reference: AssetProfile | None, *, primary: str) -> str:
    diff = compare_profiles(reference, measured.profile) if reference is not None else None
    text = ""
    for top in (8, 6, 4, 3):
        text = render_asset_profile(measured, reference, primary=primary, diff=diff, top=top)
        if len(text) <= ASSET_PROFILE_MAX_CHARS:
            return text
    tail = text.splitlines()[-1] if reference is None else ""
    room = ASSET_PROFILE_MAX_CHARS - len(tail) - 40
    body = text[: room if tail else ASSET_PROFILE_MAX_CHARS - 40].rsplit("\n", 1)[0]
    return body + "\n(output cut at the size limit)" + (f"\n{tail}" if tail else "")


# ------------------------------------------------------------------ tool builders


#: tools whose result carries no environment data (or is the worker's own bookkeeping)
NO_KNOWN_ASSETS = frozenset({"finish", "search_worker_traces", "get_worker_trace"})


def build_worker_tools(ctx: WorkerContext, profile: str) -> list[Tool]:
    hunt = ctx.deps.hunt

    def A(model: type[BaseModel]) -> type[BaseModel]:
        """Argument model of a tool: gets the optional ``source`` only on multi-source scopes."""
        return with_source(model) if ctx.multi else model

    #: the Arkime tools take a ``cluster`` only when some in-scope source has a sensor Arkime
    has_sensor_arkime = any(ctx.sensor_clusters(s) for s in ctx.sources)

    def AN(model: type[BaseModel]) -> type[BaseModel]:
        """Argument model of an Arkime tool: ``A`` plus ``cluster`` when sensor Arkimes exist."""
        return A(with_cluster(model) if has_sensor_arkime else model)

    async def esql_query(args: EsqlArgs) -> str:
        src = await ctx.pick_source(None, _src(args))
        try:
            named = ", ".join(esql_inspect.inspect(args.query).targets)
        except esql_inspect.EsqlSyntaxError:
            named = ""  # the guard rejects it with the syntax error
        if named and await ctx.uses_search(src, named):
            if (
                await ctx.deps.events.esql_unavailable_on(ctx.query_ctx, src, named)
                == NO_ESQL_BACKEND
            ):
                raise ToolError(
                    "ES|QL is not available on this backend. Use find_events and the analytic "
                    "tools - they work here."
                )
            raise ToolError(
                "ES|QL is not available on the remote cluster(s) this query names (licence). "
                "Use find_events and the analytic tools - they work there - or name only "
                "local indices."
            )
        return render_outcome(await ctx.esql(args.query, source=src), ctx.label(src))

    async def find_fields(args: FindFieldsArgs) -> str:
        src = await ctx.pick_source(_dataset(args.dataset) if args.dataset else None, _src(args))
        fields = await ctx.fields(src)
        needle = args.contains.lower()
        matches = sorted(n for n, info in fields.items() if needle in n.lower() and queryable(info))
        if not matches:
            return f"no field name contains {args.contains!r}"
        if args.dataset is None:
            return "\n".join(_typed(n, fields) for n in matches[:40])
        populated = set(await ctx.populated(_dataset(args.dataset)))
        if populated:  # discovery sampled this dataset: no query needed
            have = [n for n in matches if n in populated]
            empty = [n for n in matches if n not in populated]
            lines = [f"dataset {args.dataset}, fields WITH data matching {args.contains!r}:"]
            lines += [f"  {_typed(n, fields)}" for n in have[:40]] or ["  (none)"]
            if empty:
                lines.append(
                    f"{len(empty)} more are mapped but EMPTY in this dataset (do not query them)"
                    + (": " + ", ".join(empty[:8]) if not have else "")
                )
            return "\n".join(lines)
        listing = "\n".join(_typed(n, fields) for n in matches[:40])
        if await ctx.uses_search(src, ctx.from_for(src)):
            return f"{listing}\n(population unknown: run discovery to sample this dataset)"
        counted = matches[:15]
        stats = ", ".join(f"c{i} = COUNT({f})" for i, f in enumerate(counted))
        outcome = await ctx.esql(
            f"FROM {ctx.from_for(src)} | WHERE event.dataset == {_quote(_dataset(args.dataset))} "
            f"| STATS total = COUNT(*), {stats}",
            source=src,
        )
        try:
            columns, rows = ctx.rows(outcome)
        except ToolError as exc:
            return f"{listing}\n(population unknown: {exc})"
        row = dict(zip(columns, rows[0], strict=False)) if rows else {}
        total = row.get("total", 0)
        lines = [f"dataset {args.dataset}: {total} documents; documents with a value per field:"]
        for i, f in enumerate(counted):
            n = row.get(f"c{i}", 0)
            mark = "  EMPTY (mapped but never populated - do not query it)" if not n else ""
            lines.append(f"  {_typed(f, fields)}: {n}{mark}")
        lines += [f"  {_typed(f, fields)}: population not checked" for f in matches[15:40]]
        return "\n".join(lines)

    async def find_events(args: EventsArgs) -> str:
        src = await ctx.pick_source(_dataset(args.dataset), _src(args))
        fields = await ctx.fields(src)
        populated = await ctx.populated(_dataset(args.dataset))
        show = (
            args.show
            or [
                # nothing asked for: the filter fields plus the usual pivots this dataset carries
                name
                for name in dict.fromkeys([*(f.field for f in args.filters), *PIVOT_FIELDS])
                if name in fields and name != "@timestamp" and (not populated or name in populated)
            ][:10]
        )
        source = await ctx.source_for(args.clusters, src)
        filters = [Filter(field=f.field, op=f.op, values=f.values) for f in args.filters]
        query = EventQuery(
            dataset=args.dataset,
            filters=filters,
            group_by=list(args.group_by),
            show=list(show),
            rare=args.rare,
        )
        try:
            text = build_events_query(
                source=source,
                dataset=args.dataset,
                filters=filters,
                fields=fields,
                populated=populated or None,
                group_by=args.group_by,
                show=show,
                rare=args.rare,
            )
        except BuildError as exc:
            raise ToolError(str(exc)) from exc
        outcome, _ = await ctx.events(
            query, text, source=src, targets=source, dataset=_dataset(args.dataset)
        )
        rendered = render_outcome(outcome, ctx.label(src))
        used = [f.field for f in args.filters] + list(args.group_by)
        empty = sorted({n for n in used if populated and n not in populated})
        if empty:
            # an empty answer over a field that never carries data proves nothing
            rendered += (
                f"\nNOTE: {', '.join(empty)} had no values in the discovery sample of "
                f"{args.dataset}; if this result is empty it does not show absence - pick a "
                "field that has data (find_fields) or record a gap."
            )
        return rendered

    async def beacon_stats(args: BeaconArgs) -> str:
        src = await ctx.pick_source(_dataset(args.dataset), _src(args))
        known = await ctx.fields(src)
        role_fields = [name for name in ("event.action", "event.code") if name in known]
        kept = ", ".join(
            ["@timestamp", "source.ip", "destination.ip", "destination.port", *role_fields]
        )
        where = f" AND ({args.where})" if args.where else ""
        targets = ctx.from_for(src)
        text = (
            f"FROM {targets} | WHERE event.dataset == {_quote(_dataset(args.dataset))}{where} "
            f"| KEEP {kept} | SORT @timestamp ASC"
        )
        if args.where:  # a free-text condition exists only in ES|QL
            if await ctx.uses_search(src, targets):
                where = await ctx.deps.events.esql_unavailable_on(ctx.query_ctx, src, targets)
                place = (
                    where
                    if where == NO_ESQL_BACKEND
                    else "the remote cluster(s) in scope (licence)"
                )
                raise ToolError(
                    f"`where` is ES|QL, which is not available on {place}; "
                    "call beacon_stats without `where`"
                )
            outcome = await ctx.esql(text, analytic=True, source=src)
        else:
            query = EventQuery(
                dataset=args.dataset,
                filters=[
                    Filter(field="source.ip", op="exists"),
                    Filter(field="destination.ip", op="exists"),
                ],
                show=["source.ip", "destination.ip", "destination.port", *role_fields],
                sort=("@timestamp", "asc"),
                limit=ctx.operation.scope.limits.max_rows_analytics,
            )
            outcome, _ = await ctx.events(
                query,
                text,
                source=src,
                targets=targets,
                dataset=_dataset(args.dataset),
                analytic=True,
            )
        columns, rows = ctx.rows(outcome)
        idx = {name: i for i, name in enumerate(columns)}

        def _cell(row: list[Any], name: str) -> Any:
            return row[idx[name]] if name in idx else None

        events = [
            (
                r[idx["@timestamp"]],
                str(r[idx["source.ip"]]),
                str(r[idx["destination.ip"]]),
                r[idx["destination.port"]],
                primitives.event_role(_cell(r, "event.action"), _cell(r, "event.code")),
            )
            for r in rows
            if r[idx["source.ip"]] and r[idx["destination.ip"]]
        ]
        found = primitives.beacon_stats(events)
        head = (
            f"ledger_id: {short_id(outcome.ledger_id)}{ctx.label(src)} | "
            f"{primitives.beacon_head(len(events), found)}"
        )
        if outcome.summary and outcome.summary.truncated:
            head += " (TRUNCATED: narrow with `where`)"
        ctx.note_analytic(
            short_id(outcome.ledger_id),
            [primitives.beacon_head(len(events), found)]
            + [
                f"{c.source} -> {c.destination}:{c.port} {primitives.beacon_count(c)} "
                f"median_interval={c.median_interval_s}s jitter_cv={c.jitter_cv} "
                f"over={c.duration_s}s score={c.score}"
                for c in found
            ],
        )
        if not found:
            return head + "\nno source/destination pair with >= 8 connections"
        lines = [head, "score 0..1 (1 = perfectly regular and persistent):"]
        lines += [
            f"  score={c.score} {c.source} -> {c.destination}:{c.port} "
            f"{primitives.beacon_count(c)} "
            f"median_interval={c.median_interval_s}s jitter_cv={c.jitter_cv} "
            f"over={c.duration_s}s"
            for c in found
        ]
        return "\n".join(lines)

    async def dns_stats(args: DnsArgs) -> str:
        src = await ctx.pick_source(_dataset(args.dataset), _src(args))
        known = await ctx.fields(src)
        reg = "dns.question.registered_domain"
        by = f"dns.question.name, {reg}" if reg in known else "dns.question.name"
        targets = ctx.from_for(src)
        outcome, _ = await ctx.events(
            EventQuery(
                dataset=args.dataset,
                filters=[Filter(field="dns.question.name", op="exists")],
                group_by=by.split(", "),
                limit=ctx.operation.scope.limits.max_rows_analytics,
            ),
            f"FROM {targets} | WHERE event.dataset == {_quote(_dataset(args.dataset))} "
            f"AND dns.question.name IS NOT NULL | STATS count = COUNT(*) BY {by} | SORT count DESC",
            source=src,
            targets=targets,
            dataset=_dataset(args.dataset),
            analytic=True,
        )
        columns, rows = ctx.rows(outcome)
        idx = {name: i for i, name in enumerate(columns)}
        names = [
            (
                str(r[idx["dns.question.name"]]),
                int(r[idx["count"]]),  # type: ignore[call-overload]
                str(r[idx[reg]]) if reg in idx and r[idx[reg]] else None,
            )
            for r in rows
        ]
        found = primitives.dns_stats(names)
        head = (
            f"ledger_id: {short_id(outcome.ledger_id)}{ctx.label(src)} | "
            f"distinct query names: {len(names)}"
        )
        ctx.note_analytic(
            short_id(outcome.ledger_id),
            [f"distinct query names: {len(names)}"]
            + [
                f"{mark_untrusted('dns.question.name', d.domain)} queries={d.queries} "
                f"unique_names={d.unique_names} "
                f"avg_subdomain_len={d.avg_subdomain_len} max_label_len={d.max_label_len} "
                f"entropy={d.avg_entropy} score={d.score}"
                for d in found
            ],
        )
        if not found:
            return head + "\nno domain with >= 10 queries"
        lines = [head, "score 0..1 (1 = many unique, long, high-entropy subdomains):"]
        lines += [
            f"  score={d.score} {mark_untrusted('dns.question.name', d.domain)} "
            f"queries={d.queries} unique_names={d.unique_names} "
            f"avg_subdomain_len={d.avg_subdomain_len} max_label_len={d.max_label_len} "
            f"entropy={d.avg_entropy}"
            + (f" e.g. {mark_untrusted('dns.question.name', d.examples[-1])}" if d.examples else "")
            for d in found
        ]
        return "\n".join(lines)

    async def long_connections(args: LongConnArgs) -> str:
        src = await ctx.pick_source(_dataset(args.dataset), _src(args))
        nanos = args.min_seconds * 1_000_000_000
        targets = ctx.from_for(src)
        known = await ctx.fields(src)
        wanted = (
            "source.ip",
            "destination.ip",
            "destination.port",
            "event.duration",
            "network.bytes",
            "network.community_id",
        )
        outcome, searched = await ctx.events(
            EventQuery(
                dataset=args.dataset,
                filters=[Filter(field="event.duration", op="gte", values=[str(nanos)])],
                show=[f for f in wanted if f in known],
                sort=("event.duration", "desc"),
            ),
            f"FROM {targets} | WHERE event.dataset == {_quote(_dataset(args.dataset))} "
            f"AND event.duration >= {nanos} "
            "| EVAL seconds = event.duration / 1000000000 "
            "| KEEP @timestamp, source.ip, destination.ip, destination.port, seconds, "
            "network.bytes, network.community_id | SORT seconds DESC | LIMIT 25",
            source=src,
            targets=targets,
            dataset=_dataset(args.dataset),
            max_show=len(wanted),
        )
        note = "\nNOTE: event.duration is in nanoseconds (1 s = 1000000000)" if searched else ""
        return render_outcome(outcome, ctx.label(src)) + note

    async def timeline_around(args: TimelineArgs) -> str:
        src = await ctx.pick_source(None, _src(args))
        try:
            centre = datetime.fromisoformat(args.timestamp.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ToolError(f"timestamp is not ISO 8601: {args.timestamp}") from exc
        if centre.tzinfo is None:
            raise ToolError("timestamp needs a timezone, e.g. 2026-11-25T18:30:00Z")
        delta = timedelta(minutes=args.window_minutes)
        scope = ctx.operation.scope
        window = TimeRange(
            start=max(centre - delta, scope.time_from), end=min(centre + delta, scope.time_to)
        )
        targets = ctx.from_for(src)
        known = await ctx.fields(src)
        wanted = (
            "event.dataset",
            "event.action",
            "process.name",
            "process.command_line",
            "process.parent.name",
            "user.name",
            "destination.ip",
            "file.path",
        )
        outcome, _ = await ctx.events(
            EventQuery(
                filters=[Filter(field="host.name", op="eq", values=[args.host])],
                show=[f for f in wanted if f in known],
                sort=("@timestamp", "asc"),
                limit=200,
            ),
            f"FROM {targets} | WHERE host.name == {_quote(args.host)} "
            "| KEEP @timestamp, event.dataset, event.action, process.name, process.command_line, "
            "process.parent.name, user.name, destination.ip, file.path "
            "| SORT @timestamp ASC | LIMIT 200",
            source=src,
            targets=targets,
            time_range=window,
            max_show=len(wanted),
        )
        return render_outcome(outcome, ctx.label(src))

    async def process_tree(args: ProcessTreeArgs) -> str:
        src = await ctx.pick_source(None, _src(args))
        eid = _quote(args.entity_id)
        targets = ctx.from_for(src)
        known = await ctx.fields(src)
        wanted = (
            "host.name",
            "process.entity_id",
            "process.parent.entity_id",
            "process.name",
            "process.command_line",
            "process.parent.name",
            "user.name",
            "event.action",
        )
        outcome, _ = await ctx.events(
            EventQuery(
                any_of=[
                    Filter(field="process.entity_id", op="eq", values=[args.entity_id]),
                    Filter(field="process.parent.entity_id", op="eq", values=[args.entity_id]),
                ],
                show=[f for f in wanted if f in known],
                sort=("@timestamp", "asc"),
                limit=100,
            ),
            f"FROM {targets} | WHERE process.entity_id == {eid} "
            f"OR process.parent.entity_id == {eid} "
            "| KEEP @timestamp, host.name, process.entity_id, process.parent.entity_id, "
            "process.name, process.command_line, process.parent.name, user.name, event.action "
            "| SORT @timestamp ASC | LIMIT 100",
            source=src,
            targets=targets,
            max_show=len(wanted),
        )
        return render_outcome(outcome, ctx.label(src))

    async def first_seen(args: FirstSeenArgs) -> str:
        src = await ctx.pick_source(_dataset(args.dataset), _src(args))
        targets = ctx.from_for(src)
        flt = Filter(field=_field(args.field), op="eq", values=[args.value])
        try:
            cond = esql_condition([flt], await ctx.fields(src))
        except BuildError as exc:
            raise ToolError(str(exc)) from exc
        outcome, _ = await ctx.events(
            EventQuery(dataset=args.dataset, filters=[flt], stats_only=True),
            f"FROM {targets} | WHERE event.dataset == {_quote(_dataset(args.dataset))} "
            f"AND {cond} "
            "| STATS first_seen = MIN(@timestamp), last_seen = MAX(@timestamp), count = COUNT(*)",
            source=src,
            targets=targets,
            dataset=_dataset(args.dataset),
        )
        return render_outcome(outcome, ctx.label(src))

    async def asset_profile(args: AssetProfileArgs) -> str:
        try:
            entity, _ = normalize_entity(args.entity)
            # the current window is measured, not stored: it must never become the reference
            measured = await measure_asset(
                ctx.deps,
                ctx.operation,
                entity,
                ctx.query_ctx,
                label="current",
                window=ctx.window,
                refused=ctx._search_only,
            )
        except (ValueError, SourceError) as exc:
            raise ToolError(str(exc)) from exc
        reference = await load_profile(ctx.deps, ctx.operation, entity)
        return fit_asset_profile(measured, reference, primary=ctx.primary)

    # ---------------------------------------------------------------- network evidence

    def _session_line(sess: NetSession) -> str:
        f = sess.fields
        extra = " ".join(
            f"{k}={mark_untrusted(k, render_cell(v))}"
            for k, v in f.items()
            if not k.startswith(("source.", "destination.", "network.", "client.", "server."))
            and k not in ("firstPacket", "lastPacket", "ipProtocol", "nodehost")
        )
        return (
            f"  {sess.node}/{sess.id} first={f.get('firstPacket')} "
            f"{f.get('source.ip')}:{f.get('source.port')} -> "
            f"{f.get('destination.ip')}:{f.get('destination.port')} "
            f"bytes={f.get('network.bytes')} community_id={f.get('network.community_id')} {extra}"
        ).rstrip()

    def _ref_dict(sess: NetSession, deep_link: str | None, cluster: str | None) -> dict[str, Any]:
        ref = session_ref(sess, deep_link).model_dump()
        if cluster:  # which sensor's PCAP holds the session
            ref["cluster"] = cluster
        return ref

    def _net() -> NetworkService:
        if ctx.deps.net is None:
            raise ToolError("no network-evidence backend (Arkime) is configured")
        return ctx.deps.net

    def _which(src: str, args: BaseModel) -> str | None:
        """Cluster whose Arkime a call asks. Without ``cluster`` the source's own Arkime is
        used; when the source has none but its sensors do, the model must choose one."""
        cluster = _clu(args)
        if cluster is not None:
            return cluster
        sensors = ctx.sensor_clusters(src)
        net = ctx.deps.net
        if sensors and (net is None or src not in net.sources_with_network(ctx.operation)):
            raise ToolError(
                f"source {src!r} has no Arkime of its own; give cluster= one of: "
                f"{', '.join(sensors)}"
            )
        return None

    def _where(src: str, cluster: str | None) -> str:
        return ctx.label(src) + (f" | cluster: {cluster}" if cluster else "")

    def _net_fail(outcome: NetOutcome) -> ToolError:
        return ToolError(f"ledger_id: {short_id(outcome.ledger_id)} REJECTED: {outcome.reason}")

    async def arkime_sessions(args: ArkimeSessionsArgs) -> str:
        src = await ctx.pick_source(None, _src(args))
        cluster = _which(src, args)
        outcome = await _net().sessions(
            ctx.query_ctx,
            args.expression,
            fields=args.fields,
            limit=args.limit,
            source=src,
            cluster=cluster,
        )
        if not outcome.ok:
            raise _net_fail(outcome)
        key = short_id(outcome.ledger_id)
        ctx.net_refs[key] = [
            _ref_dict(s, outcome.deep_link, cluster) for s in outcome.sessions[:10]
        ]
        lines = [f"ledger_id: {key}{_where(src, cluster)} | sessions: {len(outcome.sessions)}"]
        lines += [_session_line(s) for s in outcome.sessions[:20]]
        return "\n".join(lines)

    async def arkime_unique(args: ArkimeUniqueArgs) -> str:
        src = await ctx.pick_source(None, _src(args))
        cluster = _which(src, args)
        outcome = await _net().unique(
            ctx.query_ctx, args.field, args.expression, source=src, cluster=cluster
        )
        if not outcome.ok:
            raise _net_fail(outcome)
        lines = [
            f"ledger_id: {short_id(outcome.ledger_id)}{_where(src, cluster)} | "
            f"distinct values: {len(outcome.unique)}"
        ]
        lines += [f"  {v.value} x{v.count}" for v in outcome.unique]
        return "\n".join(lines)

    async def arkime_session_detail(args: ArkimeSessionArgs) -> str:
        src = await ctx.pick_source(None, _src(args))
        cluster = _which(src, args)
        outcome = await _net().session_detail(
            ctx.query_ctx, args.node, args.session_id, source=src, cluster=cluster
        )
        if not outcome.ok:
            raise _net_fail(outcome)
        fields = outcome.sessions[0].fields
        body = "\n".join(
            f"  {k}: {mark_untrusted(k, render_cell(v))}" for k, v in sorted(fields.items())
        )
        return f"ledger_id: {short_id(outcome.ledger_id)}{_where(src, cluster)}\n{body}"[:4000]

    async def arkime_payload_preview(args: ArkimePayloadArgs) -> str:
        src = await ctx.pick_source(None, _src(args))
        cluster = _which(src, args)
        outcome = await _net().payload_preview(
            ctx.query_ctx, args.node, args.session_id, args.max_bytes, source=src, cluster=cluster
        )
        if not outcome.ok or outcome.payload is None:
            raise _net_fail(outcome)
        text = "".join(chr(b) if 32 <= b < 127 or b in (10, 13) else "." for b in outcome.payload)
        return (
            f"ledger_id: {short_id(outcome.ledger_id)}{_where(src, cluster)} | first {len(outcome.payload)} bytes "
            f"(client side, non-printable shown as '.'):\n{text}"
        )

    async def pivot_community_id(args: PivotArgs) -> str:
        src = await ctx.pick_source(None, _src(args))
        tuple_given = all(
            v is not None
            for v in (args.source_ip, args.source_port, args.destination_ip, args.destination_port)
        )
        cid = args.community_id
        if cid is None:
            if not tuple_given:
                raise ToolError("give community_id, or the full 5-tuple if no community_id exists")
            try:
                cid = community_id_v1(
                    args.source_ip or "",
                    args.destination_ip or "",
                    args.source_port or 0,
                    args.destination_port or 0,
                    args.protocol,
                )
            except ValueError as exc:
                raise ToolError(f"invalid address: {exc}") from exc
        known = await ctx.fields(src)
        keep = [f for f in PIVOT_FIELDS if f in known]
        cond = f"network.community_id == {_quote(cid)}"
        if tuple_given:  # fallback for sources that do not carry a community id
            parts = {
                "source.ip": _quote(args.source_ip or ""),
                "destination.ip": _quote(args.destination_ip or ""),
                "source.port": str(args.source_port),
                "destination.port": str(args.destination_port),
            }
            five = " AND ".join(f"{f} == {v}" for f, v in parts.items() if f in known)
            if five:
                cond = f"({cond}) OR ({five})"
        targets = ctx.from_for(src)
        show = [f for f in keep if f != "@timestamp"]
        five_tuple = [
            Filter(field=f, op="eq", values=[str(v)])
            for f, v in (
                ("source.ip", args.source_ip),
                ("destination.ip", args.destination_ip),
                ("source.port", args.source_port),
                ("destination.port", args.destination_port),
            )
            if tuple_given and f in known
        ]
        by_cid = [Filter(field="network.community_id", op="eq", values=[cid])]
        # plain search has no OR of AND-groups: there the 5-tuple is a second query, sent only
        # when the community id finds nothing (or the source does not carry one)
        first = by_cid if "network.community_id" in known or not five_tuple else five_tuple
        # with remote clusters in scope the hits also say which cluster (sensor) saw the flow
        remote = ctx.has_remote(src)
        columns_kept = [*keep, INDEX_COLUMN] if remote else keep
        meta = f" METADATA {INDEX_COLUMN}" if remote else ""
        outcome, searched = await ctx.events(
            EventQuery(
                filters=first,
                show=show,
                sort=("@timestamp", "asc"),
                limit=200,
                with_index=remote,
            ),
            f"FROM {targets}{meta} | WHERE {cond} | KEEP {', '.join(columns_kept)} "
            "| SORT @timestamp ASC | LIMIT 200",
            source=src,
            targets=targets,
            max_show=len(show),
        )
        columns, rows = ctx.rows(outcome)
        if searched and not rows and five_tuple and first is by_cid:
            outcome = await ctx.search(
                EventQuery(
                    filters=five_tuple,
                    show=show,
                    sort=("@timestamp", "asc"),
                    limit=200,
                    with_index=remote,
                ),
                source=src,
                targets=targets,
                max_show=len(show),
            )
            columns, rows = ctx.rows(outcome)
        docs = [dict(zip(columns, row, strict=False)) for row in rows]
        seen_on: list[str | None] = []
        if remote:
            # None = the central cluster's own data; local first, then the sensors by name
            # only a network sensor's own record says where the packets were captured: an
            # endpoint event with the same community id says nothing about any Arkime
            found_on = {
                cluster_of(index)
                for d in docs
                if (index := d.pop(INDEX_COLUMN, None)) is not None
                and str(d.get("event.dataset") or "").startswith(_SENSOR_DATASETS)
            }
            seen_on = sorted(found_on, key=lambda c: (c is not None, c or ""))
        key = short_id(outcome.ledger_id)
        lines = [
            f"ledger_id: {key}{ctx.label(src)} | community_id: {cid} | "
            f"correlated log events: {len(docs)}"
        ]
        if seen_on:
            lines.append("flow seen on: " + ", ".join(c or LOCAL_CLUSTER for c in seen_on))
        by_dataset: dict[str, list[dict[str, Any]]] = {}
        for doc in docs:
            by_dataset.setdefault(str(doc.get("event.dataset")), []).append(doc)
        for dataset, items in sorted(by_dataset.items()):
            lines.append(f"{dataset}: {len(items)} event(s)")
            for doc in items[:3]:
                shown = {k: v for k, v in doc.items() if v is not None and k != "event.dataset"}
                lines.append(
                    "  "
                    + " | ".join(
                        f"{k}={mark_untrusted(k, render_cell(v))}" for k, v in shown.items()
                    )
                )
        owners = sorted(
            {
                f"host={d.get('host.name')} process={d.get('process.name')} "
                f"pid={d.get('process.pid')} entity_id={d.get('process.entity_id')} "
                f"user={d.get('user.name')}"
                for d in docs
                if d.get("process.name")
            }
        )
        if owners:
            lines.append("PROCESS RESPONSIBLE FOR THIS FLOW (from endpoint telemetry):")
            lines += [f"  {o}" for o in owners[:5]]
        else:
            lines.append("no endpoint event carries this flow: process attribution not possible")
        refs: list[dict[str, Any]] = []
        net = ctx.deps.net

        async def lookup(cluster: str | None, prefix: str) -> None:
            """Sessions (and PCAP) of this flow in the Arkime of one cluster. ``prefix``
            labels the output lines with the cluster when there are several to tell apart."""
            assert net is not None
            exp = await net.community_id_expression(ctx.operation, src, cluster)
            if exp is not None:
                expression = f'{exp} == "{cid}"'
            elif tuple_given:
                expression = (
                    f"ip.src == {args.source_ip} && ip.dst == {args.destination_ip} && "
                    f"port.src == {args.source_port} && port.dst == {args.destination_port}"
                )
            else:
                expression = ""
            if not expression:
                return
            found = await net.sessions(
                ctx.query_ctx, expression, limit=10, source=src, cluster=cluster
            )
            if not found.ok:
                lines.append(f"{prefix}Arkime lookup rejected: {found.reason}")
                return
            sessions = found.sessions
            pcap_ref = None
            if sessions:
                node = sessions[0].node
                ids = [s.id for s in sessions if s.node == node][:5]
                pcap = await net.export_pcap(
                    ctx.query_ctx, node, ids, max_bytes=5_000_000, source=src, cluster=cluster
                )
                pcap_ref = pcap.evidence_ref if pcap.ok else None
            for sess in sessions:
                ref = session_ref(sess, found.deep_link)
                ref.pcap_evidence_ref = pcap_ref
                refs.append(_with_cluster(ref.model_dump(), cluster))
            lines.append(
                f"{prefix}Arkime sessions: {len(sessions)} (arkime ledger_id "
                f"{short_id(found.ledger_id)})"
                + (f", PCAP stored sha256 {pcap_ref[:16]}…" if pcap_ref else "")
            )
            lines.extend(f"{prefix}{_session_line(s)}" for s in sessions[:5])
            if found.deep_link:
                lines.append(f"{prefix}  Arkime UI: {found.deep_link}")

        def _with_cluster(ref: dict[str, Any], cluster: str | None) -> dict[str, Any]:
            return {**ref, "cluster": cluster} if cluster else ref

        if not remote:
            # one Arkime per source, as before sensors existed
            if net is not None and src not in net.sources_with_network(ctx.operation):
                lines.append(f"Arkime is not configured for source {src}: no PCAP-level evidence")
            elif net is not None:
                await lookup(None, "")
            else:
                lines.append("Arkime is not configured: no PCAP-level evidence")
        elif net is None:
            lines.append("Arkime is not configured: no PCAP-level evidence")
        elif not seen_on:
            # no event says which sensor saw the flow: asking any Arkime would prove nothing
            hint = (
                " arkime_sessions with cluster=<alias> can search one sensor's PCAP "
                f"(PCAP available for: {', '.join(ctx.sensor_clusters(src)) or 'none'})."
                if ctx.sensor_clusters(src)
                else ""
            )
            lines.append(
                "no network-sensor event carries this flow, so the sensor that saw it is unknown: "
                "no Arkime was queried." + hint
            )
        else:
            for cluster in seen_on[:MAX_PIVOT_CLUSTERS]:
                name = cluster or LOCAL_CLUSTER
                prefix = f"[{name}] "
                if cluster is None:
                    if src in net.sources_with_network(ctx.operation):
                        await lookup(None, prefix)
                    else:
                        lines.append(
                            f"{prefix}Arkime is not configured for source {src}: "
                            "no PCAP-level evidence for the flow seen there"
                        )
                elif cluster in ctx.sensor_clusters(src):
                    await lookup(cluster, prefix)
                else:
                    lines.append(
                        f"no Arkime is configured for cluster {cluster}: no PCAP-level "
                        "evidence for the flow seen there"
                    )
            skipped = seen_on[MAX_PIVOT_CLUSTERS:]
            if skipped:
                lines.append(
                    f"flow also seen on {len(skipped)} more cluster(s), not looked up: "
                    + ", ".join(c or LOCAL_CLUSTER for c in skipped)
                )
        ctx.net_refs[key] = refs
        return "\n".join(lines)

    async def record_observation(args: ObservationArgs) -> str:
        key = args.ledger_id.strip().lower()[:8]
        try:
            node_id = await hunt.record_observation(
                ctx.mission_id,
                intent_id=ctx.intent_id,
                text=args.text,
                ledger_ref=args.ledger_id,
                stance=args.stance,
                actor=ctx.actor,
                net_session_refs=ctx.net_refs.get(key),
                analytic=ctx.analytic.get(key),
                challenge=ctx.may_challenge("observation", args.text),
            )
        except EvidenceChallenge as exc:
            ctx.mark_challenged("observation", args.text)
            raise ToolError(str(exc)) from exc
        except HuntError as exc:
            raise ToolError(str(exc)) from exc
        line = await hunt.observation_line(node_id)
        stored = f"stored. {line}\n" if line else ""
        return f"{stored}observation recorded, id: {short(node_id)}"

    async def record_finding(args: FindingArgs) -> str:
        # which analyst facts apply to the finding's entities is decided here, by code
        try:
            # a finding recorded without entities is still about the hosts its hypothesis
            # names (an alert triage is scoped to the alerting host): match facts on those
            subjects = args.entities or ctx.hypothesis_hosts
            matched = await ctx.deps.knowledge.facts_for(ctx.operation.environment, subjects)
        except Exception:
            log.warning("known-assets lookup failed for a finding", exc_info=True)
            matched = []
        # ...and which of them explain it: every technique of the finding covered by the fact's
        # explains_techniques (ADR-023). Needs valid, normalised technique ids.
        techniques = [t.strip().upper() for t in args.technique_ids if t.strip()]
        said = f"{args.title}\n{args.description}"
        try:
            node_id = await hunt.record_finding(
                ctx.mission_id,
                title=args.title,
                description=args.description,
                severity=args.severity,
                technique_ids=args.technique_ids,
                observation_refs=args.observation_ids,
                entities=args.entities,
                actor=ctx.actor,
                intent_id=ctx.intent_id,
                context_facts=[m.fact_id for m in matched],
                explained_by=explaining_facts(techniques, matched),
                link_observation=args.link_observation,
                challenge=ctx.may_challenge("finding", said),
                suggested_techniques=[t for t in ctx.dropped_techniques if t not in techniques],
            )
        except EvidenceChallenge as exc:
            ctx.mark_challenged("finding", said)
            raise ToolError(str(exc)) from exc
        except TechniqueNotAllowed as exc:
            ctx.dropped_techniques = list(dict.fromkeys([*ctx.dropped_techniques, *exc.outside]))
            raise ToolError(str(exc)) from exc
        except HuntError as exc:
            raise ToolError(str(exc)) from exc
        ctx.dropped_techniques = []
        return f"finding recorded, id: {short(node_id)}"

    async def record_lead(args: LeadArgs) -> str:
        try:
            node_id = await hunt.record_lead(
                ctx.mission_id,
                text=args.text,
                actor=ctx.actor,
                source=f"intent:{short(ctx.intent_id)}",
                technique_id=args.technique_id,
            )
        except HuntError as exc:
            raise ToolError(str(exc)) from exc
        return f"lead recorded, id: {short(node_id)}"

    async def record_gap(args: GapArgs) -> str:
        try:
            node_id = await hunt.record_gap(
                ctx.mission_id,
                description=args.description,
                missing=args.missing,
                technique_ids=[],
                subject=args.subject,
                actor=ctx.actor,
                intent_id=ctx.intent_id,
            )
        except HuntError as exc:
            raise ToolError(str(exc)) from exc
        return f"gap recorded, id: {short(node_id)}"

    async def search_worker_traces(args: TraceSearchArgs) -> str:
        async with ctx.deps.sessions() as session:
            rows = (
                (
                    await session.execute(
                        select(AgentStepRow)
                        .where(
                            AgentStepRow.mission_id == ctx.mission_id,
                            AgentStepRow.role == "worker",
                            AgentStepRow.kind == "tool",
                            AgentStepRow.intent_id != ctx.intent_id,
                            AgentStepRow.text.ilike(f"%{args.query}%"),
                        )
                        .order_by(AgentStepRow.id.desc())
                        .limit(8)
                    )
                )
                .scalars()
                .all()
            )
        if not rows:
            return "no other worker step mentions that"
        return "\n".join(
            f"intent {short(r.intent_id or uuid.UUID(int=0))} step {r.id} {r.tool_name}: "
            f"{' '.join(r.text.split())[:240]}"
            for r in rows
        )

    async def get_worker_trace(args: TraceGetArgs) -> str:
        async with ctx.deps.sessions() as session:
            intents = (
                (
                    await session.execute(
                        select(GraphNodeRow).where(
                            GraphNodeRow.scope == str(ctx.mission_id), GraphNodeRow.kind == "intent"
                        )
                    )
                )
                .scalars()
                .all()
            )
            ref = args.intent_id.lower().replace("-", "")
            match = [i for i in intents if i.id.hex.startswith(ref)]
            if len(match) != 1:
                raise ToolError(f"intent {args.intent_id!r} not found")
            steps = (
                (
                    await session.execute(
                        select(AgentStepRow)
                        .where(AgentStepRow.intent_id == match[0].id, AgentStepRow.kind == "tool")
                        .order_by(AgentStepRow.id)
                    )
                )
                .scalars()
                .all()
            )
        lines = [f"intent {short(match[0].id)}: {match[0].props['description']}"]
        lines += [f"- {s.tool_name} {s.tool_args}: {' '.join(s.text.split())[:400]}" for s in steps]
        return "\n".join(lines)[:5000]

    async def finish(args: FinishArgs) -> str:
        if ctx.may_challenge("outcome", args.outcome):
            message = await hunt.outcome_challenge(ctx.mission_id, ctx.intent_id, args.outcome)
            if message:
                ctx.mark_challenged("outcome", args.outcome)
                raise ToolError(message)
        return args.outcome

    common_head = [
        Tool(
            "esql_query",
            "Run one ES|QL query (read-only, scope enforced).",
            A(EsqlArgs),
            esql_query,
        ),
        Tool(
            "find_fields",
            "Find field names; with dataset, shows which ones actually have data there.",
            A(FindFieldsArgs),
            find_fields,
        ),
        Tool(
            "find_events",
            "List events of a dataset matching structured filters, or count them per value "
            "(group_by). Builds the query for you.",
            A(EventsArgs),
            find_events,
        ),
    ]
    network = [
        Tool(
            "beacon_stats",
            "Rank source->destination pairs by timing regularity (C2 beaconing).",
            A(BeaconArgs),
            beacon_stats,
        ),
        Tool(
            "dns_stats",
            "Per-domain DNS statistics: volume, unique names, label length, entropy (tunnelling).",
            A(DnsArgs),
            dns_stats,
        ),
        Tool(
            "long_connections",
            "Longest connections in a dataset.",
            A(LongConnArgs),
            long_connections,
        ),
        Tool(
            "asset_profile",
            "What one IP address or host talked to / ran, and what is new compared with its "
            "stored reference profile.",
            AssetProfileArgs,
            asset_profile,
        ),
    ]
    host = [
        Tool(
            "timeline_around",
            "Events on one host around a timestamp.",
            A(TimelineArgs),
            timeline_around,
        ),
        Tool(
            "process_tree",
            "A process, and its children, by process.entity_id.",
            A(ProcessTreeArgs),
            process_tree,
        ),
        Tool("first_seen", "First/last time a field value was seen.", A(FirstSeenArgs), first_seen),
        Tool(
            "asset_profile",
            "What one IP address or host talked to / ran, and what is new compared with its "
            "stored reference profile.",
            AssetProfileArgs,
            asset_profile,
        ),
    ]
    common_tail = [
        Tool(
            "search_worker_traces",
            "Search what other workers of this mission already saw.",
            TraceSearchArgs,
            search_worker_traces,
        ),
        Tool(
            "get_worker_trace", "Steps of another worker's intent.", TraceGetArgs, get_worker_trace
        ),
        Tool(
            "record_observation",
            "Record what a query showed. Needs the ledger_id of that query.",
            ObservationArgs,
            record_observation,
        ),
        Tool(
            "record_finding",
            "Record confirmed malicious/suspicious activity. Needs observation ids.",
            finding_args_for(ctx.allowed_techniques),
            record_finding,
        ),
        Tool("record_lead", "Record something worth a separate hunt.", LeadArgs, record_lead),
        Tool("record_gap", "Record missing telemetry/visibility.", GapArgs, record_gap),
        Tool("finish", "End this intent with a short outcome.", FinishArgs, finish, terminal=True),
    ]
    pivot = Tool(
        "pivot_community_id",
        "Correlate one flow across Zeek, Suricata, endpoint events and Arkime (with PCAP).",
        A(PivotArgs),
        pivot_community_id,
    )
    pcap = [
        Tool(
            "arkime_sessions",
            "Search Arkime sessions (full packet capture index).",
            AN(ArkimeSessionsArgs),
            arkime_sessions,
        ),
        Tool(
            "arkime_unique", "Count values of an Arkime field.", AN(ArkimeUniqueArgs), arkime_unique
        ),
        Tool(
            "arkime_session_detail",
            "All decoded fields of one Arkime session.",
            AN(ArkimeSessionArgs),
            arkime_session_detail,
        ),
        Tool(
            "arkime_payload_preview",
            "First bytes the client sent in one session.",
            AN(ArkimePayloadArgs),
            arkime_payload_preview,
        ),
    ]
    if profile == "network":
        tools = [*common_head, *network, pivot, *common_tail]
    elif profile == "pcap":
        tools = [common_head[0], *pcap, pivot, *common_tail]
    elif profile == "host":
        tools = [*common_head, *host, pivot, *common_tail]
    else:
        tools = [*common_head, *common_tail]

    async def known_assets(text: str) -> list[MatchedFact]:
        return await ctx.deps.knowledge.facts_in_text(ctx.operation.environment, text)

    async def address_map(text: str) -> list[HostMention]:
        return await ctx.deps.knowledge.hosts_in_text(ctx.operation.environment, text)

    def noting(tool: Tool) -> Tool:
        inner = tool.handler

        async def handler(args: Any) -> str:
            text = await inner(args)
            ctx.note_text(text)
            return text

        return replace(tool, handler=handler)

    # the address map goes on last so that it ends up first, before KNOWN ASSETS
    return [
        t
        if t.name in NO_KNOWN_ASSETS or t.name.startswith("record_")
        else with_address_map(
            with_known_assets(noting(t) if t.name in NOTED_TOOLS else t, known_assets),
            address_map,
        )
        for t in tools
    ]
