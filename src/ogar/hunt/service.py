"""Hunt graph service: the only writer of mission state.

Every rule that must hold regardless of what a model says lives here, not in a prompt:

* technique IDs must be valid in the local ATT&CK bundle;
* an observation must point at a successful ledger row with stored evidence;
* a finding must point at observations of the same mission;
* a hypothesis cannot be ``refuted`` when its telemetry is missing, no sensor can see the
  traffic it is about, or some hosts it is about send no endpoint telemetry - only
  ``inconclusive``, and a ``gap`` is recorded (ADR-011);
* a gap the caller asserts needs a discovery result or a ledger row. A sentence is not
  one. A sensor-visibility gap the program computes itself is unchanged (ADR-029);
* an endpoint dataset discovery already has is not a missing sensor. The caller cannot
  record a sensor gap for it, and the first ``inconclusive`` on a visible endpoint
  hypothesis is sent back (ADR-031);
* a hypothesis host list cannot replace the request's population, and a ``refuted``
  verdict cannot rest on queries that only constrained ``host.name`` to part of that
  population. The verdict records which hosts were searched (ADR-030);
* a hypothesis statement is in the output language. Chinese characters are refused.

Agents refer to nodes and ledger rows by the first 8 hex characters of their id.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ogar.attack.stix_loader import TechniqueStatus, validate_technique_id
from ogar.audit import log as audit
from ogar.backends.warnings import rows_may_be_missing
from ogar.db.models import (
    GraphNodeRow,
    MissionEventRow,
    MissionRow,
    OperationRow,
    PlannerTodoRow,
    QueryLedgerRow,
    as_utc,
)
from ogar.db.session import SessionFactory
from ogar.dco.inventory import find_inventory_node
from ogar.domain.models import SYSTEM, Actor, Operation, OperationArchivedError, TimeRange
from ogar.evidence.data import render_data_line
from ogar.evidence.redact import clean_entities, clean_text
from ogar.evidence.store import EvidenceStore
from ogar.graphs import store
from ogar.graphs.kinds import (
    GLOBAL_SCOPE,
    Finding,
    Gap,
    Graph,
    HostInventory,
    Hypothesis,
    Intent,
    Lead,
    Note,
    Observation,
    Props,
    Sensor,
    Traffic,
    normalise_host,
    technique_covered,
)
from ogar.hunt.events import EventBus, emit
from ogar.hunt.evidence_check import ClaimChecker, ClaimReport, HostsLookup
from ogar.hunt.searched import HostSearch, combine_host_search, searched_sentence
from ogar.hunt.techniques import AllowedTechniques, allowed_techniques

Verdict = Literal["supported", "refuted", "inconclusive"]
CLOSED = ("supported", "refuted", "inconclusive")
GapKind = Literal[
    "data_source", "sensor_visibility", "host_coverage", "field", "retention", "other"
]
_NAME_LIST_CAP = 20
_OVERVIEW_MISSING_CAP = 10
#: caps that keep the environment overview short with dozens of sensors (ADR-015)
_OVERVIEW_CLUSTER_CAP = 40
_OVERVIEW_PER_CLUSTER_CAP = 5
_OVERVIEW_SENSOR_CAP = 8


@dataclass(frozen=True)
class VisibilityProblem:
    message: str
    gap_kind: GapKind
    #: missing host names for ``host_coverage``
    hosts: tuple[str, ...] = ()
    #: what the gap is about when it is not the hypothesis' data sources (cluster aliases)
    subject: str | None = None


#: a dataset name (``zeek.smb``, ``endpoint.events.process``), not an ATT&CK id (``T1110.003``)
_DATASET_TOKEN = re.compile(r"\b(?!t\d+\b)[a-z][a-z0-9_]*\.[a-z][a-z0-9_.]*\b", re.IGNORECASE)
#: CJK ideographs. A local model sometimes writes the statement in Chinese; Polish and
#: English (Latin, including diacritics) are the output languages.
_CJK = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")


def _dataset_mentions(text: str) -> list[str]:
    out: list[str] = []
    for raw in _DATASET_TOKEN.findall(text):
        name = raw.lower().rstrip(".")
        if name not in out:
            out.append(name)
    return out


def _families(sources: list[GraphNodeRow]) -> dict[str, object]:
    return {
        str(node.props.get("dataset", "")).lower(): node.props.get("family") for node in sources
    }


def _endpoint_named(sources: list[GraphNodeRow], text: str) -> list[str]:
    """Endpoint datasets named in ``text`` that discovery has."""
    family = _families(sources)
    return [name for name in _dataset_mentions(text) if family.get(name) == "endpoint"]


def _endpoint_sources_of(sources: list[GraphNodeRow], names: list[str]) -> list[str]:
    family = _families(sources)
    return [name for name in names if family.get(name.lower()) == "endpoint"]


async def _endpoint_only_hypothesis(
    session: AsyncSession, intent_id: uuid.UUID, sources: list[GraphNodeRow]
) -> list[str]:
    """Data sources of the intent's hypothesis, when every one of them is endpoint telemetry."""
    intent = await store.get_node(session, intent_id)
    raw = intent.props.get("hypothesis_id") if intent is not None else None
    if not raw:
        return []
    hyp = await store.get_node(session, uuid.UUID(str(raw)))
    if hyp is None:
        return []
    datasets = [str(name) for name in hyp.props.get("data_sources") or []]
    endpoint = _endpoint_sources_of(sources, datasets)
    return endpoint if endpoint and len(endpoint) == len(datasets) else []


def _absent_dataset(sources: list[GraphNodeRow], text: str) -> str:
    """Dataset discovery does not have, or one whose document count is 0.

    ``text`` must name it. A description of the events is not evidence the telemetry is
    absent, and an operation with no discovery result is not an empty environment (ADR-029).
    """
    if not sources:
        raise HuntError(
            "discovery has recorded no data source for this operation. Do not declare the "
            "telemetry missing; run discovery, then name a dataset from its result."
        )
    counts = {
        str(node.props.get("dataset", "")).lower(): int(node.props.get("doc_count") or 0)
        for node in sources
    }
    mentions = _dataset_mentions(text)
    if not mentions:
        known = ", ".join(sorted(name for name in counts if name)[:14])
        raise HuntError(
            "a missing-telemetry gap must name a dataset discovery does not have, or one "
            f"whose document count is 0 (discovery has: {known}). A description of the events "
            "is not evidence that the telemetry is absent."
        )
    absent = [name for name in mentions if counts.get(name, 0) == 0]
    if not absent:
        raise HuntError(
            "every dataset named in the claim has documents in discovery: "
            f"{', '.join(mentions)}. Query one of them; do not record it as missing."
        )
    return absent[0]


def _host_reports(sources: list[GraphNodeRow], subject: str | None, description: str) -> None:
    """Refuse a coverage gap for a host discovery already lists as reporting."""
    if not (subject or "").strip():
        raise HuntError("a host_coverage gap must name the host that does not report")
    reporting = {
        normalise_host(str(host))
        for node in sources
        if node.props.get("family") == "endpoint"
        for host in (node.props.get("reporting_hosts") or [])
    }
    named = {
        normalise_host(token)
        for token in re.findall(r"[A-Za-z0-9_.-]+", f"{subject or ''} {description}")
    }
    covered = sorted(host for host in reporting if len(host) >= 2 and host in named)
    if covered:
        raise HuntError(
            f"{', '.join(covered)} reports endpoint telemetry in discovery. Do not record a "
            "coverage gap for a host that already reports."
        )


def _names(items: list[str] | tuple[str, ...] | set[str], cap: int = _NAME_LIST_CAP) -> str:
    ordered = sorted(items)
    more = f", ... (+{len(ordered) - cap} more)" if len(ordered) > cap else ""
    return ", ".join(ordered[:cap]) + more


def _mentioned(request: str, host: str) -> bool:
    """True when ``host`` (already normalised) is a whole word in the mission request."""
    return re.search(rf"(?<![\w-]){re.escape(host)}(?![\w-])", request.lower()) is not None


def _hosts_for_request(
    request: str,
    caller: list[str],
    known: set[str],
    *,
    expand: bool,
) -> tuple[list[str], str]:
    """Hosts a hypothesis may be limited to, and a note when the caller's list was changed.

    An empty caller list stays empty: that is the whole environment. A non-empty list keeps
    only hosts the request names. When ``expand`` is set, a list that is a proper subset of
    the known hosts the request names is replaced by that full set (ADR-030).
    """
    caller_norm = sorted({normalise_host(h) for h in caller if h.strip()})
    if not caller_norm:
        return [], ""
    named = [h for h in caller_norm if _mentioned(request, h)]
    if expand:
        named_known = [h for h in sorted(known) if _mentioned(request, h)]
        population = sorted(set(named_known) | set(named)) if named_known else named
    else:
        population = named
    if population == caller_norm:
        return population, ""
    if not population:
        return [], (
            " Hosts were dropped: the request does not name them, so the hypothesis covers "
            "the whole environment."
        )
    extra = [h for h in caller_norm if h not in population]
    missing = [h for h in population if h not in caller_norm]
    bits: list[str] = []
    if extra:
        bits.append(f"dropped {', '.join(extra)} (not named in the request)")
    if missing:
        bits.append(f"added {', '.join(missing)} (the request names them)")
    return population, " Hosts changed: " + "; ".join(bits) + "."


class HuntError(Exception):
    """A rule was violated. The message is written for the agent that caused it."""


class TechniqueNotAllowed(HuntError):
    """A finding tagged with techniques outside the closed list of its hypothesis."""

    def __init__(self, message: str, outside: list[str]) -> None:
        super().__init__(message)
        self.outside = outside


class ConclusionChallenge(HuntError):
    """A verdict the caller should reconsider once; repeating it is accepted."""


class EvidenceChallenge(HuntError):
    """A text whose numbers, times or causal wording the cited evidence does not support. The
    caller sends it back once; repeating the same text is accepted with the problem stored on
    the node (``unsupported_numbers``, ``unlinked_causal_claim``)."""


def mission_window(mission: MissionRow) -> TimeRange | None:
    """The mission's own time window, or ``None`` when it runs over the operation window."""
    if mission.window_from and mission.window_to:
        return TimeRange(start=as_utc(mission.window_from), end=as_utc(mission.window_to))
    return None


def short(node_id: uuid.UUID | str) -> str:
    return str(node_id).replace("-", "")[:8]


_DIRECTIONS = frozenset({"north-south", "east-west"})


def directions_seen(sensor: Sensor, traffic: Traffic) -> frozenset[str]:
    """Traffic directions this sensor is known to see for this kind of traffic.

    Visibility is a model: ``unknown`` never counts as seeing.
    """
    if traffic.needs_decryption and sensor.tls_visibility != "decrypted":
        return frozenset()
    if sensor.direction == "both":
        return _DIRECTIONS
    return frozenset({sensor.direction}) & _DIRECTIONS


def sensors_see(sensors: list[Sensor], traffic: Traffic) -> bool:
    """Do these sensors together cover the traffic? Direction ``any`` means the behaviour may
    occur in either direction, so both must be covered - not that any one direction will do."""
    needed = _DIRECTIONS if traffic.direction == "any" else frozenset({traffic.direction})
    seen: frozenset[str] = frozenset()
    for sensor in sensors:
        seen |= directions_seen(sensor, traffic)
    return needed <= seen


def sensor_sees(sensor: Sensor, traffic: Traffic) -> bool:
    return sensors_see([sensor], traffic)


@dataclass
class Snapshot:
    mission: MissionRow
    nodes: dict[str, list[GraphNodeRow]] = field(default_factory=dict)
    edges: list[tuple[uuid.UUID, uuid.UUID, str]] = field(default_factory=list)
    todos: list[PlannerTodoRow] = field(default_factory=list)

    def of(self, kind: str) -> list[GraphNodeRow]:
        return self.nodes.get(kind, [])


@dataclass
class EnvOverview:
    sources: list[dict[str, Any]]
    sensors: list[dict[str, Any]]
    inventory: list[str] | None = None
    #: remote clusters of the source (ADR-013): alias, connected, ...
    clusters: list[dict[str, Any]] = field(default_factory=list)
    #: configured sources of a multi-source operation: name, kind, primary (empty = one source,
    #: nothing about sources is rendered)
    source_infos: list[dict[str, Any]] = field(default_factory=list)
    #: which clusters have PCAP (one Arkime per sensor, ADR-015); None = not rendered
    pcap_line: str | None = None

    @property
    def _multi_source(self) -> bool:
        return len(self.source_infos) > 1

    def _primary(self) -> str:
        return next((i["name"] for i in self.source_infos if i.get("primary")), "")

    def _sources_line(self) -> str | None:
        if not self._multi_source:
            return None
        parts = [
            f"{i['name']} ({i['kind']}{', primary' if i.get('primary') else ''})"
            for i in self.source_infos
        ]
        return "SOURCES: " + ", ".join(parts) + " - each query goes to exactly one source"

    def _held_by(self, source: dict[str, Any]) -> str:
        docs = source.get("source_docs") or {}
        if docs:
            return ", ".join(f"{name}={n}" for name, n in docs.items())
        return self._primary()  # discovered before multi-source support

    def _clusters_line(self) -> str | None:
        """Remote clusters, written for dozens of them: every alias once (workers need the names
        to narrow a query), states only where they differ from "connected and queryable"."""
        if not self.clusters:
            return None

        def name(c: dict[str, Any]) -> str:
            return (f"{c['source']}/" if c.get("source") else "") + str(c["alias"])

        ordered = sorted(self.clusters, key=name)
        names = [name(c) for c in ordered]
        shown = ", ".join(names[:_OVERVIEW_CLUSTER_CAP])
        if len(names) > _OVERVIEW_CLUSTER_CAP:
            shown += f", ... (+{len(names) - _OVERVIEW_CLUSTER_CAP} more)"
        lines = [f"CLUSTERS: (local) and {len(names)} remote: {shown}"]
        down = [name(c) for c in ordered if not c.get("connected", True)]
        if down:
            lines.append(
                f"DISCONNECTED: {', '.join(down)} - expect gaps: no data comes from a "
                "DISCONNECTED cluster"
            )
        blocked = [c for c in ordered if c.get("esql") == "blocked" and c.get("connected", True)]
        usable = [name(c) for c in blocked if c.get("search") == "ok"]
        dead = [name(c) for c in blocked if c.get("search") != "ok"]
        if usable:
            lines.append(
                f"ES|QL BLOCKED (licence) on {', '.join(usable)}: find_events and the analytic "
                "tools still work there (they switch to plain search by themselves); only "
                "esql_query is rejected - do not retry it on these clusters."
            )
        if dead:
            lines.append(
                f"ES|QL BLOCKED (licence) on {', '.join(dead)} and no other query path is "
                "confirmed: data living only there cannot be queried - record a gap instead of "
                "retrying."
            )
        return "\n".join(lines)

    @staticmethod
    def _per_cluster(source: dict[str, Any]) -> str:
        counts = source.get("clusters") or {}
        top = sorted(counts.items(), key=lambda kv: (-int(kv[1]), kv[0]))
        text = ", ".join(f"{alias}={n}" for alias, n in top[:_OVERVIEW_PER_CLUSTER_CAP])
        if len(top) > _OVERVIEW_PER_CLUSTER_CAP:
            text += f", +{len(top) - _OVERVIEW_PER_CLUSTER_CAP} more clusters"
        return text

    def _sensor_lines(self, multi: bool, msrc: bool) -> list[str]:
        """One line per sensor, or - past a handful - one line per distinct description, so
        thirty identically described sensors do not cost thirty lines of context."""

        def where(s: dict[str, Any]) -> str:
            return (f"{s.get('source')}/" if msrc and s.get("source") else "") + str(
                s.get("cluster") or "(local)"
            )

        if len(self.sensors) <= _OVERVIEW_SENSOR_CAP:
            return [
                f"- {s['name']} | {s['sensor_kind']} | {s['direction']} | {s['tls_visibility']} | "
                f"{s['segment'] or '?'}"
                + (f" | {s.get('cluster') or '(local)'}" if multi else "")
                + (f" | {s.get('source') or self._primary()}" if msrc else "")
                for s in self.sensors
            ]
        groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}
        for s in self.sensors:
            key = (s["sensor_kind"], s["direction"], s["tls_visibility"], s["segment"] or "?")
            groups.setdefault(key, []).append(s)
        lines = []
        for (kind, direction, tls, segment), members in sorted(groups.items()):
            names = sorted(f"{m['name']}@{where(m)}" if multi else str(m["name"]) for m in members)
            shown = ", ".join(names[:_OVERVIEW_SENSOR_CAP])
            if len(names) > _OVERVIEW_SENSOR_CAP:
                shown += f", ... (+{len(names) - _OVERVIEW_SENSOR_CAP} more)"
            lines.append(
                f"- {len(members)} sensors | {kind} | {direction} | {tls} | {segment} : {shown}"
            )
        return lines

    def _coverage_lines(self) -> list[str]:
        lines = []
        for s in self.sources:
            if s.get("family") != "endpoint":
                continue
            reporting = set(s.get("reporting_hosts", []))
            count = int(s.get("reporting_host_count", 0))
            if self.inventory is None:
                lines.append(
                    f"HOST COVERAGE: {s['dataset']} {count} hosts reporting, inventory unknown"
                )
                continue
            inventory = set(self.inventory)
            missing = sorted(inventory - reporting)
            shown = ", ".join(missing[:_OVERVIEW_MISSING_CAP])
            more = "..." if len(missing) > _OVERVIEW_MISSING_CAP else ""
            tail = f" (missing: {shown}{more})" if missing else ""
            lines.append(
                f"HOST COVERAGE: {s['dataset']} {len(inventory & reporting)}/{len(inventory)} "
                f"inventoried hosts{tail}"
            )
        return lines

    def render(self) -> str:
        lines = []
        sources_line = self._sources_line()
        if sources_line:
            lines.append(sources_line)
        clusters_line = self._clusters_line()
        if clusters_line:
            lines.append(clusters_line)
        if self.pcap_line:
            lines.append(self.pcap_line)
        multi = bool(self.clusters) or any(
            # "<source>/(local)" is another source's own cluster, not a remote one
            len([k for k in (s.get("clusters") or {}) if not k.endswith("/(local)")]) > 1
            for s in self.sources
        )
        msrc = self._multi_source
        lines.append(
            "DATA SOURCES (dataset | family | docs | community_id"
            + (" | docs per cluster" if multi else "")
            + (" | docs per source" if msrc else "")
            + "):"
        )
        lines += [
            f"- {s['dataset']} | {s['family']} | {s['doc_count']} | "
            f"{'yes' if s['community_id'] else 'no'}"
            + (f" | {self._per_cluster(s)}" if multi and s.get("clusters") else "")
            + (f" | {self._held_by(s)}" if msrc else "")
            for s in self.sources
        ] or ["- (none discovered: run discovery)"]
        lines.append(
            "SENSORS (name | kind | direction | tls | segment"
            + (" | cluster" if multi else "")
            + (" | source" if msrc else "")
            + "):"
        )
        lines += self._sensor_lines(multi, msrc) or ["- (none)"]
        lines += self._coverage_lines()
        return "\n".join(lines)


class HuntService:
    def __init__(self, sessions: SessionFactory, bus: EventBus | None = None) -> None:
        self._sessions = sessions
        self._bus = bus or EventBus()
        self._checker = ClaimChecker()

    def attach_evidence(self, evidence: EvidenceStore, hosts: HostsLookup | None = None) -> None:
        """Give the service the means to read the results observations cite: the evidence store,
        and the asset-inventory lookup that maps addresses to hosts. Without it an observation
        carries only what its ledger row says and no text is compared with a result."""
        self._checker.attach(evidence, hosts)

    @property
    def bus(self) -> EventBus:
        return self._bus

    # ------------------------------------------------------------------ helpers

    async def _mission(self, session: AsyncSession, mission_id: uuid.UUID) -> MissionRow:
        mission = await session.get(MissionRow, mission_id)
        if mission is None:
            raise HuntError(f"mission {mission_id} not found")
        return mission

    async def _writable_mission(self, session: AsyncSession, mission_id: uuid.UUID) -> MissionRow:
        """The mission, for a write by a human: refused when its operation is archived."""
        mission = await self._mission(session, mission_id)
        archived_at = (
            await session.execute(
                select(OperationRow.archived_at, OperationRow.name).where(
                    OperationRow.id == mission.operation_id
                )
            )
        ).one_or_none()
        if archived_at is not None and archived_at[0] is not None:
            raise OperationArchivedError(archived_at[1])
        return mission

    async def assert_writable(self, mission_id: uuid.UUID) -> None:
        """Raise ``OperationArchivedError`` when the mission's operation is archived."""
        async with self._sessions() as session:
            await self._writable_mission(session, mission_id)

    async def _resolve(
        self, session: AsyncSession, mission_id: uuid.UUID, kind: str, ref: str
    ) -> GraphNodeRow:
        ref = ref.strip().lower().replace("-", "")
        rows = await store.nodes(session, graph=Graph.HUNT, scope=str(mission_id), kind=kind)
        matches = [r for r in rows if r.id.hex.startswith(ref)] if len(ref) >= 6 else []
        if len(matches) != 1:
            known = ", ".join(short(r.id) for r in rows) or "(none yet)"
            raise HuntError(
                f"{kind} id {ref!r} not found in this mission. Known {kind} ids: {known}"
            )
        return matches[0]

    async def _put(
        self,
        session: AsyncSession,
        mission: MissionRow,
        kind: str,
        props: Props,
        actor: Actor,
    ) -> uuid.UUID:
        return await store.upsert_node(
            session,
            graph=Graph.HUNT,
            scope=str(mission.id),
            kind=kind,
            props=props,
            classification=mission.classification,
            actor=actor,
            mission_id=mission.id,
        )

    async def _check_techniques(self, session: AsyncSession, technique_ids: list[str]) -> list[str]:
        out = []
        for tid in technique_ids:
            status = await validate_technique_id(session, tid)
            if status is not TechniqueStatus.VALID:
                raise HuntError(
                    f"technique id {tid!r} is {status.value} in the local ATT&CK bundle; "
                    "correct it or leave technique_ids empty"
                )
            out.append(tid.strip().upper())
        return out

    async def _allowed_for_hypothesis(
        self, session: AsyncSession, hypothesis_id: str | None, playbook_techniques: list[str]
    ) -> AllowedTechniques | None:
        """The closed list of finding techniques of a hypothesis; ``None`` without one."""
        if not hypothesis_id:
            return None
        node = await store.get_node(session, uuid.UUID(hypothesis_id))
        if node is None:
            return None
        return await allowed_techniques(session, node.props, playbook_techniques)

    async def allowed_techniques_for(
        self, mission_id: uuid.UUID, intent_id: uuid.UUID
    ) -> AllowedTechniques | None:
        """What a worker of this intent may tag a finding with (for its prompt and tool schema)."""
        async with self._sessions() as session:
            node = await store.get_node(session, intent_id)
            if node is None or node.mission_id != mission_id:
                return None
            return await self._allowed_for_hypothesis(
                session,
                node.props.get("hypothesis_id"),
                list(node.props.get("playbook_techniques") or []),
            )

    @staticmethod
    def _finding_techniques(techniques: list[str], allowed: AllowedTechniques | None) -> list[str]:
        """Techniques of a finding: inside the hypothesis' closed list, or - when none are given
        and the hypothesis has one family - the hypothesis' own."""
        if allowed is None:
            return techniques
        outside = [t for t in techniques if t not in allowed.ids]
        if outside:
            listing = (
                f"Allowed: {allowed.describe()}. Choose from these"
                if allowed.ids
                else "This hypothesis names no technique: leave technique_ids empty"
            )
            raise TechniqueNotAllowed(
                f"technique(s) {', '.join(outside)} may not tag a finding of this hypothesis. "
                f"{listing}; if the evidence shows a different technique, record_lead it "
                "(a new hypothesis will test it) - do not tag it here.",
                outside,
            )
        if not techniques and allowed.single_family():
            return list(allowed.hypothesis_ids)
        return techniques

    def _event(
        self,
        session: AsyncSession,
        mission: MissionRow,
        kind: str,
        actor: Actor,
        **payload: Any,
    ) -> None:
        emit(
            session,
            kind=kind,
            actor=actor,
            mission_id=mission.id,
            operation_id=mission.operation_id,
            payload=payload,
        )
        audit.record(
            session,
            actor=actor,
            action=kind,
            outcome="ok",
            object_ref=f"mission:{mission.id}",
            operation_id=mission.operation_id,
            detail=payload,
        )

    def _notify(self, mission_id: uuid.UUID, kind: str) -> None:
        self._bus.publish(mission_id, kind)

    # ------------------------------------------------------------------ environment view

    async def env_overview(self, operation: Operation) -> EnvOverview:
        async with self._sessions() as session:
            sources = await store.nodes(
                session, graph=Graph.ENV, scope=str(operation.id), kind="data_source"
            )
            sensors = await store.nodes(
                session, graph=Graph.ENV, scope=str(operation.id), kind="sensor"
            )
            clusters = await store.nodes(
                session, graph=Graph.ENV, scope=str(operation.id), kind="remote_cluster"
            )
            inventory = await find_inventory_node(session, str(operation.id))
        return EnvOverview(
            sources=[s.props for s in sources if s.props.get("doc_count", 0) > 0],
            sensors=[s.props for s in sensors],
            clusters=[c.props for c in clusters],
            inventory=None if inventory is None else list(inventory.props.get("hosts", [])),
        )

    async def remote_cluster_aliases(
        self, operation: Operation, source: str | None = None
    ) -> list[str]:
        """Aliases of the remote clusters discovery found for this operation on one source
        (ADR-013). ``source`` is the stored tag: None = the primary source."""
        async with self._sessions() as session:
            nodes = await store.nodes(
                session, graph=Graph.ENV, scope=str(operation.id), kind="remote_cluster"
            )
        return sorted(
            str(n.props.get("alias", n.dedup_key)) for n in nodes if n.props.get("source") == source
        )

    async def esql_blocked_aliases(
        self, operation: Operation, source: str | None = None
    ) -> list[str]:
        """Aliases of the remote clusters of one source where discovery saw ES|QL refused."""
        async with self._sessions() as session:
            nodes = await store.nodes(
                session, graph=Graph.ENV, scope=str(operation.id), kind="remote_cluster"
            )
        return sorted(
            str(n.props.get("alias", n.dedup_key))
            for n in nodes
            if n.props.get("source") == source and n.props.get("esql") == "blocked"
        )

    async def dataset_sources(self, operation: Operation, dataset: str) -> list[str] | None:
        """Configured sources that hold ``dataset`` according to discovery. ``None`` = the
        dataset was never discovered; ``[]`` = discovered before multi-source support, which
        means the primary source."""
        async with self._sessions() as session:
            node = await store.find_node(
                session,
                graph=Graph.ENV,
                scope=str(operation.id),
                kind="data_source",
                dedup_key=dataset.lower(),
            )
        if node is None:
            return None
        return [str(x) for x in node.props.get("sources") or []]

    async def dataset_fields(
        self, operation: Operation, datasets: list[str]
    ) -> dict[str, list[str]]:
        """Populated field names per requested dataset (only those discovery sampled)."""
        wanted = {d.lower(): d for d in datasets}
        async with self._sessions() as session:
            sources = await store.nodes(
                session, graph=Graph.ENV, scope=str(operation.id), kind="data_source"
            )
        out: dict[str, list[str]] = {}
        for node in sources:
            fields = node.props.get("fields") or []
            name = str(node.props.get("dataset", node.dedup_key))
            if fields and name.lower() in wanted:
                out[wanted[name.lower()]] = [str(f) for f in fields]
        return out

    # ------------------------------------------------------------------ mission

    async def create_mission(
        self,
        operation: Operation,
        *,
        title: str,
        input_text: str,
        input_kind: str = "text",
        actor: Actor,
        window: TimeRange | None = None,
        parent_mission_id: uuid.UUID | None = None,
    ) -> MissionRow:
        operation.require_writable()
        scope = operation.scope
        if window is not None and (window.start < scope.time_from or window.end > scope.time_to):
            raise HuntError(
                f"mission window {window.start.isoformat()} .. {window.end.isoformat()} lies "
                f"outside the operation's time window ({scope.time_from.isoformat()} .. "
                f"{scope.time_to.isoformat()})"
            )
        async with self._sessions() as session, session.begin():
            mission = MissionRow(
                id=uuid.uuid4(),
                operation_id=operation.id,
                title=title[:300],
                input_kind=input_kind,
                input_text=input_text,
                status="open",
                window_from=window.start if window else None,
                window_to=window.end if window else None,
                parent_mission_id=parent_mission_id,
                classification=operation.classification,
                created_by=str(actor),
            )
            session.add(mission)
            await session.flush()
            self._event(session, mission, "mission.created", actor, title=title)
        return mission

    async def get_mission(self, mission_id: uuid.UUID) -> MissionRow:
        async with self._sessions() as session:
            return await self._mission(session, mission_id)

    async def set_status(
        self, mission_id: uuid.UUID, status: str, *, event: str | None = None
    ) -> None:
        """Set the mission status. ``event`` also records a mission event (the live feed of the
        UI refreshes on it): used for the ``queued`` <-> ``open`` moves of the mission gate."""
        async with self._sessions() as session, session.begin():
            mission = await self._mission(session, mission_id)
            mission.status = status
            if event is not None:
                self._event(session, mission, event, SYSTEM, status=status)

    async def close_mission(
        self,
        mission_id: uuid.UUID,
        summary: str,
        actor: Actor,
        *,
        link_observations: list[str] | None = None,
        challenge: bool = False,
    ) -> None:
        """Close the mission with its summary. The summary is compared with every observation of
        the mission (numbers, times, causal wording): a problem is sent back once
        (``EvidenceChallenge``, when ``challenge``) and recorded otherwise, in the payload of the
        ``mission.closed`` event (read back by :meth:`mission_claims`)."""
        async with self._sessions() as session, session.begin():
            mission = await self._mission(session, mission_id)
            hyps = await store.nodes(
                session, graph=Graph.HUNT, scope=str(mission_id), kind="hypothesis"
            )
            still_open = [short(h.id) for h in hyps if h.props["status"] not in CLOSED]
            if still_open:
                raise HuntError(
                    f"cannot close: hypotheses still open: {', '.join(still_open)}. "
                    "Conclude each one first."
                )
            summary = clean_text(summary)
            links = await self._valid_links(session, mission_id, link_observations or [])
            report = await self._claims(
                session,
                mission,
                summary,
                await self._observation_nodes(session, mission_id),
                causal=True,
            )
            unlinked = bool(report.causal) and not links
            if not unlinked:
                report.causal = []
            if challenge and (message := report.challenge(link_argument="link_observations")):
                raise EvidenceChallenge(message)
            mission.status = "closed"
            mission.summary = summary
            mission.closed_at = datetime.now(UTC)
            self._event(
                session,
                mission,
                "mission.closed",
                actor,
                summary=summary,
                unsupported_numbers=report.unsupported,
                unlinked_causal_claim=unlinked,
                causal_links=[short(link) for link in links],
            )
        self._notify(mission_id, "mission.closed")

    async def mission_claims(self, mission_id: uuid.UUID) -> dict[str, Any]:
        """What the check found in the mission's closing summary: ``unsupported_numbers``,
        ``unlinked_causal_claim`` and ``causal_links`` (empty values when it was clean or the
        mission is not closed). Read from the ``mission.closed`` event: ``MissionRow`` keeps no
        JSON properties."""
        async with self._sessions() as session:
            payload = (
                await session.execute(
                    select(MissionEventRow.payload)
                    .where(
                        MissionEventRow.mission_id == mission_id,
                        MissionEventRow.kind == "mission.closed",
                    )
                    .order_by(MissionEventRow.id.desc())
                    .limit(1)
                )
            ).scalar_one_or_none()
        payload = payload or {}
        return {
            "unsupported_numbers": list(payload.get("unsupported_numbers") or []),
            "unlinked_causal_claim": bool(payload.get("unlinked_causal_claim")),
            "causal_links": list(payload.get("causal_links") or []),
        }

    async def fail_mission(self, mission_id: uuid.UUID, summary: str, actor: Actor) -> None:
        """Mark a mission whose driver is gone as ``failed`` (audited). A closed mission stays
        closed: its result is already there."""
        async with self._sessions() as session, session.begin():
            mission = await self._mission(session, mission_id)
            if mission.status == "closed":
                return
            mission.status = "failed"
            mission.summary = clean_text(summary)
            self._event(session, mission, "mission.failed", actor, summary=mission.summary)
        self._notify(mission_id, "mission.failed")

    async def running_intents(self, mission_id: uuid.UUID) -> list[uuid.UUID]:
        """Intents a driver claimed and did not finish (nobody is running them if the mission
        has no driver)."""
        async with self._sessions() as session:
            nodes = await store.nodes(
                session, graph=Graph.HUNT, scope=str(mission_id), kind="intent"
            )
        return [n.id for n in nodes if n.props.get("status") == "running"]

    async def save_report(self, mission_id: uuid.UUID, report_md: str) -> None:
        async with self._sessions() as session, session.begin():
            (await self._mission(session, mission_id)).report_md = report_md

    # ------------------------------------------------------------------ hypotheses

    async def add_hypothesis(
        self,
        mission_id: uuid.UUID,
        *,
        statement: str,
        technique_ids: list[str],
        data_sources: list[str],
        traffic: Traffic | None = None,
        hosts: list[str] | None = None,
        missing_telemetry: str | None = None,
        actor: Actor,
    ) -> tuple[uuid.UUID, str]:
        """Create a hypothesis. Returns ``(node_id, note for the caller)``."""
        statement = statement.strip()
        if _CJK.search(statement):
            raise HuntError(
                "the statement contains Chinese characters. Rewrite it in the output language. "
                "Field names, dataset names and technique IDs stay as they are."
            )
        async with self._sessions() as session, session.begin():
            mission = await self._mission(session, mission_id)
            techniques = await self._check_techniques(session, technique_ids)
            env = {
                n.dedup_key: n
                for n in await store.nodes(
                    session, graph=Graph.ENV, scope=str(mission.operation_id), kind="data_source"
                )
            }
            wanted = [d.strip().lower() for d in data_sources if d.strip()]
            unknown = [d for d in wanted if d not in env]
            if unknown:
                raise HuntError(
                    f"data sources not present in this environment: {', '.join(unknown)}. "
                    f"Available: {', '.join(sorted(env)) or '(none)'}. If the telemetry you need "
                    "does not exist, pass data_sources=[] and name that dataset in "
                    "missing_telemetry."
                )
            populated = [d for d in wanted if env[d].props.get("doc_count", 0) > 0]
            if not populated and not missing_telemetry:
                raise HuntError(
                    "no usable data source given. Either list existing data_sources or set "
                    "missing_telemetry to the dataset name discovery does not have."
                )
            known_hosts: set[str] = set()
            for node in env.values():
                if node.props.get("family") == "endpoint":
                    known_hosts.update(
                        normalise_host(str(h)) for h in node.props.get("reporting_hosts") or []
                    )
            inventory = await find_inventory_node(session, str(mission.operation_id))
            if inventory is not None:
                known_hosts.update(
                    normalise_host(str(h)) for h in inventory.props.get("hosts") or []
                )
            kept_hosts, host_note = _hosts_for_request(
                mission.input_text or "",
                list(hosts or []),
                known_hosts,
                expand=mission.input_kind != "alert",
            )
            hyp = Hypothesis(
                statement=statement,
                technique_ids=techniques,
                data_sources=populated,
                traffic=traffic,
                hosts=kept_hosts,
            )
            note = "created, status=open"
            gap: Gap | None = None
            if not populated:
                # named sources with zero documents are a discovery result; an empty list is
                # a claim and has to name a dataset discovery does not have (ADR-029)
                subject = (
                    _absent_dataset(list(env.values()), missing_telemetry or "")
                    if not wanted
                    else missing_telemetry
                )
                hyp.status = "inconclusive"
                hyp.conclusion_reason = f"required telemetry is not available: {missing_telemetry}"
                gap = Gap(
                    description=f"No telemetry to test: {statement} (needed: {missing_telemetry})",
                    missing="data_source",
                    technique_ids=techniques,
                    subject=subject,
                )
                note = "created as INCONCLUSIVE: required telemetry is missing; gap recorded"
            node_id = await self._put(session, mission, "hypothesis", hyp, actor)
            for tid in techniques:
                tech = await store.find_node(
                    session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="technique", dedup_key=tid
                )
                if tech is not None:
                    await store.add_anchor(session, node_id, tech.id, "technique")
            for name in populated:
                await store.add_anchor(session, node_id, env[name].id, "telemetry")
            if gap is not None:
                gap.hypothesis_id = str(node_id)
                gap_id = await self._put(session, mission, "gap", gap, actor)
                await store.upsert_edges(session, [(gap_id, node_id, "derived_from")], actor=actor)
                self._event(session, mission, "gap.recorded", actor, gap=short(gap_id))
            self._event(
                session,
                mission,
                "hypothesis.created",
                actor,
                hypothesis=short(node_id),
                statement=hyp.statement,
                status=hyp.status,
            )
            note += host_note
        self._notify(mission_id, "hypothesis.created")
        return node_id, note

    async def _visibility_problem(
        self, session: AsyncSession, mission: MissionRow, hyp: Hypothesis, hyp_id: uuid.UUID
    ) -> VisibilityProblem | None:
        """Why this hypothesis cannot be refuted, or None if it can.

        Strict: every modelled family among its data sources (network sensors, endpoint agents)
        must be visible; family ``other`` is not modelled. ADR-011. Plus availability
        (ADR-013): a query of one of its intents that got no (full) answer from a remote cluster.
        """
        if not hyp.data_sources:
            return VisibilityProblem("no telemetry is available for it", "data_source")
        problems: list[VisibilityProblem] = []
        unanswered = await self._unanswered_clusters(session, mission, hyp_id)
        if unanswered:
            problems.append(
                VisibilityProblem(
                    "some queries got no (full) answer from cluster(s) "
                    f"{', '.join(unanswered)}, so absence of hits proves nothing for them",
                    "sensor_visibility",
                    subject=", ".join(unanswered),
                )
            )
        op_scope = str(mission.operation_id)
        sources = {
            n.id: n
            for n in await store.nodes(session, graph=Graph.ENV, scope=op_scope, kind="data_source")
            if n.dedup_key in hyp.data_sources
        }
        blocked_only = await self._esql_blocked_only(session, op_scope, sources.values())
        if blocked_only:
            problems.append(
                VisibilityProblem(
                    f"cluster(s) {', '.join(blocked_only)} cannot be queried (ES|QL refused by "
                    "the licence, search path not confirmed), and its data sources live only there",
                    "sensor_visibility",
                    subject=", ".join(blocked_only),
                )
            )
        network = {
            i: n for i, n in sources.items() if n.props.get("family") in ("zeek", "suricata")
        }
        if network:
            problems += await self._network_problem(session, op_scope, hyp, network)
        endpoint = [n.props for n in sources.values() if n.props.get("family") == "endpoint"]
        if endpoint:
            problems += await self._endpoint_problem(
                session, op_scope, hyp, endpoint, mission.input_text or ""
            )
        if not problems:
            return None
        return VisibilityProblem(
            message="; ".join(p.message for p in problems),
            gap_kind=problems[0].gap_kind,
            hosts=tuple(h for p in problems for h in p.hosts),
            subject=next((p.subject for p in problems if p.subject), None),
        )

    @staticmethod
    async def _esql_blocked_only(
        session: AsyncSession, op_scope: str, sources: Iterable[GraphNodeRow]
    ) -> list[str]:
        """Aliases of remotes with no working query path (ES|QL refused and the search path of
        ADR-015 not confirmed) holding data sources that exist on no queryable cluster (local
        or any other remote). Empty when nothing is blocked."""
        blocked = {
            (f"{n.props['source']}/" if n.props.get("source") else "")
            + str(n.props.get("alias", "")).lower(): str(n.props.get("alias", ""))
            for n in await store.nodes(
                session, graph=Graph.ENV, scope=op_scope, kind="remote_cluster"
            )
            if n.props.get("esql") == "blocked" and n.props.get("search") != "ok"
        }
        if not blocked:
            return []
        out: set[str] = set()
        for node in sources:
            held = [k for k, n in (node.props.get("clusters") or {}).items() if n]
            if held and all(k.lower() in blocked for k in held):
                out.update(blocked[k.lower()] for k in held)
        return sorted(out)

    @staticmethod
    async def _unanswered_clusters(
        session: AsyncSession, mission: MissionRow, hyp_id: uuid.UUID
    ) -> list[str]:
        """Aliases of clusters that failed to answer fully in any ledger row of the
        hypothesis' intents. Deliberately strict: a later complete re-query does NOT clear an
        earlier incomplete one, because the two answers cover different moments and nothing
        shows that the complete one saw what the incomplete one missed. The analyst re-runs
        the hunt (new mission) once the cluster is back."""
        intent_ids = [
            i.id
            for i in await store.nodes(
                session, graph=Graph.HUNT, scope=str(mission.id), kind="intent"
            )
            if i.props["hypothesis_id"] == str(hyp_id)
        ]
        if not intent_ids:
            return []
        rows = await session.scalars(
            select(QueryLedgerRow.incomplete_clusters).where(
                QueryLedgerRow.intent_id.in_(intent_ids)
            )
        )
        return sorted({alias for value in rows if value for alias in value})

    @staticmethod
    async def _network_problem(
        session: AsyncSession,
        op_scope: str,
        hyp: Hypothesis,
        network: dict[uuid.UUID, GraphNodeRow],
    ) -> list[VisibilityProblem]:
        traffic = hyp.traffic or Traffic()  # omitted = any direction, no decryption
        sensors = {
            n.id: Sensor.model_validate(n.props)
            for n in await store.nodes(session, graph=Graph.ENV, scope=op_scope, kind="sensor")
        }
        linked = [
            sensors[dst]
            for src, dst, kind in await store.edges_of(session, network)
            if kind == "observed_on" and src in network and dst in sensors
        ]
        if sensors_see(linked, traffic):
            return []
        wanted = (
            "north-south and east-west" if traffic.direction == "any" else traffic.direction
        ) + (" decrypted" if traffic.needs_decryption else "")
        return [
            VisibilityProblem(
                f"no sensor is known to see the traffic it is about ({wanted}); "
                f"sensors on its data sources: "
                + (
                    ", ".join(f"{s.name}[{s.direction}/{s.tls_visibility}]" for s in linked)
                    or "none"
                ),
                "sensor_visibility",
            )
        ]

    @staticmethod
    async def _endpoint_problem(
        session: AsyncSession,
        op_scope: str,
        hyp: Hypothesis,
        endpoint: list[dict[str, Any]],
        request: str,
    ) -> list[VisibilityProblem]:
        reporting: set[str] = set()
        incomplete = False
        for props in endpoint:
            names = props.get("reporting_hosts", [])
            reporting.update(names)
            incomplete |= int(props.get("reporting_host_count", 0)) > len(names)
        # A host scope only narrows the question if the mission request itself named those
        # hosts; otherwise an agent could make an environment-wide question refutable by
        # listing just the hosts that happen to report.
        text = request.lower()
        scoped = bool(hyp.hosts) and all(
            re.search(rf"(?<![\w-]){re.escape(h)}(?![\w-])", text) for h in hyp.hosts
        )
        prefix = (
            "its hosts were not named in the mission request, so it is judged environment-wide; "
            if hyp.hosts and not scoped
            else ""
        )
        if scoped:
            missing = sorted(set(hyp.hosts) - reporting)
            if not missing:
                return []
            return [
                VisibilityProblem(
                    f"no endpoint telemetry from: {_names(missing)}",
                    "host_coverage",
                    tuple(missing),
                )
            ]
        inv_node = await find_inventory_node(session, op_scope)
        if inv_node is None:
            return [
                VisibilityProblem(
                    prefix
                    + "host inventory is unknown, so it is not known which hosts lack endpoint "
                    "telemetry (import one with `ogar inventory import`)",
                    "host_coverage",
                )
            ]
        if incomplete:
            return [
                VisibilityProblem(
                    prefix + "too many hosts to verify coverage (reporting host list is truncated)",
                    "host_coverage",
                )
            ]
        inventory = {normalise_host(h) for h in HostInventory.model_validate(inv_node.props).hosts}
        missing = sorted(inventory - reporting)
        if not missing:
            return []
        return [
            VisibilityProblem(
                prefix + f"{len(missing)} of {len(inventory)} inventoried hosts send no endpoint "
                f"telemetry: {_names(missing)}",
                "host_coverage",
                tuple(missing),
            )
        ]

    async def _host_search(
        self, session: AsyncSession, mission_id: uuid.UUID, intent_ids: list[uuid.UUID]
    ) -> HostSearch:
        if not intent_ids:
            return HostSearch(empty=True)
        rows = (
            (
                await session.execute(
                    select(QueryLedgerRow.query_text).where(
                        QueryLedgerRow.mission_id == mission_id,
                        QueryLedgerRow.intent_id.in_(intent_ids),
                        QueryLedgerRow.status == "ok",
                    )
                )
            )
            .scalars()
            .all()
        )
        return combine_host_search(list(rows))

    async def _search_population(
        self, session: AsyncSession, mission: MissionRow, hyp: Hypothesis
    ) -> set[str]:
        """Hosts a refutation has to have searched: the hypothesis's own hosts, or the inventory
        when the hypothesis is about endpoint telemetry and names no hosts."""
        if hyp.hosts:
            return set(hyp.hosts)
        sources = {
            n.dedup_key: n
            for n in await store.nodes(
                session, graph=Graph.ENV, scope=str(mission.operation_id), kind="data_source"
            )
        }
        endpoint = any(
            sources[name].props.get("family") == "endpoint"
            for name in hyp.data_sources
            if name in sources
        )
        if not endpoint:
            return set()
        inventory = await find_inventory_node(session, str(mission.operation_id))
        if inventory is None:
            return set()
        return {normalise_host(str(h)) for h in inventory.props.get("hosts") or []}

    @staticmethod
    def _require_search_covers(population: set[str], searched: HostSearch) -> None:
        if not population or searched.empty:
            return
        if searched.unparsed:
            raise HuntError(
                "cannot conclude refuted: a query constrains host.name in a form the program "
                "cannot read, so it is not known whether the whole population was searched. "
                "Conclude inconclusive and say which hosts were searched."
            )
        if searched.hosts is None:
            return
        missing = sorted(population - searched.hosts)
        if missing:
            looked = _names(sorted(searched.hosts)) or "(none)"
            raise HuntError(
                "cannot conclude refuted: the queries only constrained host.name to "
                f"{looked}. Not searched: {_names(missing)}. The verdict would answer a "
                "narrower question than the hypothesis. Search the remaining hosts, or "
                "conclude inconclusive."
            )

    async def conclude_hypothesis(
        self,
        mission_id: uuid.UUID,
        hypothesis_ref: str,
        verdict: Verdict,
        reason: str,
        actor: Actor,
        *,
        challenge: bool = False,
        claims_challenge: bool = False,
    ) -> str:
        """Set the verdict. The verdict says whether the predicted activity occurred, so it may
        not contradict the mission's own findings: ``refuted`` is refused while a finding
        supports the hypothesis, and with ``challenge`` an ``inconclusive`` is sent back once
        (``ConclusionChallenge``) when a finding carries the hypothesis's technique."""
        if not reason.strip():
            raise HuntError("a reason is required")
        sentence = ""
        async with self._sessions() as session, session.begin():
            mission = await self._mission(session, mission_id)
            node = await self._resolve(session, mission_id, "hypothesis", hypothesis_ref)
            hyp = Hypothesis.model_validate(node.props)
            intents = [
                i
                for i in await store.nodes(
                    session, graph=Graph.HUNT, scope=str(mission_id), kind="intent"
                )
                if i.props["hypothesis_id"] == str(node.id)
            ]
            intent_ids = {str(i.id) for i in intents}
            observations = [
                o
                for o in await store.nodes(
                    session, graph=Graph.HUNT, scope=str(mission_id), kind="observation"
                )
                if o.props["intent_id"] in intent_ids
            ]
            findings = [
                f
                for f in await store.nodes(
                    session, graph=Graph.HUNT, scope=str(mission_id), kind="finding"
                )
                if f.props.get("hypothesis_id") == str(node.id)
            ]
            if any(i.props["status"] in ("pending", "running") for i in intents):
                raise HuntError("intents for this hypothesis are still pending or running; wait")
            note = ""
            has_support = bool(findings) or any(
                o.props["stance"] == "supports" for o in observations
            )
            if verdict == "supported" and not has_support:
                raise HuntError(
                    "cannot conclude supported: no finding and no supporting observation "
                    "with evidence exists for this hypothesis"
                )
            if verdict == "refuted" and hyp.technique_ids:
                # A worker that met this very technique outside the hypothesis's own hosts or
                # data records it as a lead. "Refuted" would then say the activity did not
                # happen while the mission's own lead says where it did.
                families = {t.split(".", 1)[0].upper() for t in hyp.technique_ids}
                same_technique = [
                    lead
                    for lead in await store.nodes(
                        session, graph=Graph.HUNT, scope=str(mission_id), kind="lead"
                    )
                    if lead.props.get("status", "open") != "rejected"
                    and str(lead.props.get("technique_id") or "").split(".", 1)[0].upper()
                    in families
                ]
                if same_technique:
                    raise HuntError(
                        "cannot conclude refuted: lead "
                        f"{', '.join(short(lead.id) for lead in same_technique)} of this mission "
                        "records the same technique elsewhere. Add an intent that checks what "
                        "the lead names (then conclude from its result), or conclude "
                        "inconclusive and say that the activity was seen outside the "
                        "hypothesis's scope."
                    )
            if findings and verdict != "supported":
                refs = ", ".join(short(f.id) for f in findings)
                evidenced = [
                    f
                    for f in findings
                    if any(
                        technique_covered(t, hyp.technique_ids) or technique_covered(h, [t])
                        for t in f.props.get("technique_ids", [])
                        for h in hyp.technique_ids
                    )
                ]
                if verdict == "refuted":
                    raise HuntError(
                        f"cannot conclude refuted: finding {refs} supports this hypothesis. The "
                        "verdict says whether the predicted activity occurred, not whether it "
                        "is malicious - conclude supported (or inconclusive, with the reason)."
                    )
                if challenge and evidenced:
                    raise ConclusionChallenge(
                        f"finding {', '.join(short(f.id) for f in evidenced)} records this "
                        "hypothesis's technique. If the activity it describes occurred, the "
                        "verdict is supported, even when a later step of the chain did not "
                        "happen. Repeat inconclusive only if the finding does not show it."
                    )
            problem = await self._visibility_problem(session, mission, hyp, node.id)
            if verdict == "refuted":
                if problem:
                    raise HuntError(
                        f"cannot conclude refuted: {problem.message}. Absence of evidence is not "
                        "evidence of absence here - conclude inconclusive instead."
                    )
                if not observations:
                    raise HuntError(
                        "cannot conclude refuted: no evidence-backed observation was recorded "
                        "for this hypothesis, so nothing shows that anyone looked"
                    )
                searched_now = await self._host_search(session, mission.id, [i.id for i in intents])
                self._require_search_covers(
                    await self._search_population(session, mission, hyp), searched_now
                )
            if verdict == "inconclusive" and problem is None and challenge and hyp.data_sources:
                # Visibility is already complete. The first "cannot decide" is sent back:
                # a present endpoint dataset is not a missing sensor (ADR-031). Repeating
                # the verdict is accepted, and it records no gap.
                env_sources = await store.nodes(
                    session, graph=Graph.ENV, scope=str(mission.operation_id), kind="data_source"
                )
                endpoint = _endpoint_sources_of(env_sources, list(hyp.data_sources))
                if endpoint:
                    raise ConclusionChallenge(
                        "visibility is complete for endpoint telemetry "
                        f"({', '.join(endpoint)}). Do not close this hypothesis as a gap. "
                        "Conclude refuted if the activity was not seen, or supported if it "
                        "was. Repeat inconclusive only when the observations do not settle it."
                    )
            if verdict == "inconclusive" and problem:
                if problem.subject:
                    subject: str | None = problem.subject
                elif problem.gap_kind == "host_coverage" and problem.hosts:
                    subject = _names(problem.hosts)
                else:
                    subject = ", ".join(hyp.data_sources) or None
                gap = Gap(
                    description=f"Cannot decide '{hyp.statement}': {problem.message}",
                    missing=problem.gap_kind,
                    technique_ids=hyp.technique_ids,
                    hypothesis_id=str(node.id),
                    subject=subject,
                )
                gap_id = await self._put(session, mission, "gap", gap, actor)
                await store.upsert_edges(session, [(gap_id, node.id, "derived_from")], actor=actor)
                self._event(session, mission, "gap.recorded", actor, gap=short(gap_id))
                note = f" A {problem.gap_kind} gap was recorded automatically."
            reason = clean_text(reason)
            searched = await self._host_search(session, mission.id, [i.id for i in intents])
            sentence = searched_sentence(searched)
            if sentence not in reason:
                reason = f"{reason} {sentence}"
            report = await self._claims(
                session,
                mission,
                reason,
                observations,
                extra_texts=(hyp.statement, *(str(i.props["description"]) for i in intents)),
            )
            if claims_challenge and (message := report.challenge()):
                raise EvidenceChallenge(message)
            hyp.status = verdict
            hyp.conclusion_reason = reason
            hyp.unsupported_numbers = report.unsupported
            await store.set_props(session, node, hyp)
            self._event(
                session,
                mission,
                "hypothesis.concluded",
                actor,
                hypothesis=short(node.id),
                verdict=verdict,
                reason=reason,
            )
        self._notify(mission_id, "hypothesis.concluded")
        return f"hypothesis {short(node.id)} concluded: {verdict}. {sentence}{note}"

    # ------------------------------------------------------------------ intents

    async def add_intent(
        self,
        mission_id: uuid.UUID,
        *,
        hypothesis_ref: str,
        description: str,
        profile: Literal["host", "network", "pcap", "cti"],
        actor: Actor,
        max_per_hypothesis: int = 1_000,
    ) -> uuid.UUID:
        async with self._sessions() as session, session.begin():
            mission = await self._mission(session, mission_id)
            hyp_node = await self._resolve(session, mission_id, "hypothesis", hypothesis_ref)
            if hyp_node.props["status"] in CLOSED:
                raise HuntError(f"hypothesis {short(hyp_node.id)} is already concluded")
            existing = [
                i
                for i in await store.nodes(
                    session, graph=Graph.HUNT, scope=str(mission_id), kind="intent"
                )
                if i.props["hypothesis_id"] == str(hyp_node.id)
            ]
            if len(existing) >= max_per_hypothesis:
                raise HuntError(
                    f"hypothesis {short(hyp_node.id)} already had {len(existing)} intents, the "
                    "limit. Conclude it with what is known (inconclusive if it cannot be decided)."
                )
            intent = Intent(
                uid=uuid.uuid4().hex,
                hypothesis_id=str(hyp_node.id),
                description=description.strip(),
                profile=profile,
                anchors=list(hyp_node.props.get("data_sources", [])),
            )
            node_id = await self._put(session, mission, "intent", intent, actor)
            await store.upsert_edges(session, [(hyp_node.id, node_id, "spawns")], actor=actor)
            hyp = Hypothesis.model_validate(hyp_node.props)
            if hyp.status == "open":
                hyp.status = "testing"
                await store.set_props(session, hyp_node, hyp)
            self._event(
                session,
                mission,
                "intent.created",
                actor,
                intent=short(node_id),
                hypothesis=short(hyp_node.id),
                profile=profile,
                description=intent.description,
            )
        return node_id

    async def claim_intent(self, mission_id: uuid.UUID) -> tuple[uuid.UUID, Intent] | None:
        """Atomically take one pending intent (row lock on Postgres)."""
        async with self._sessions() as session, session.begin():
            rows = (
                (
                    await session.execute(
                        select(GraphNodeRow)
                        .where(
                            GraphNodeRow.graph == Graph.HUNT.value,
                            GraphNodeRow.scope == str(mission_id),
                            GraphNodeRow.kind == "intent",
                        )
                        .order_by(GraphNodeRow.created_at)
                        .with_for_update(skip_locked=True)
                    )
                )
                .scalars()
                .all()
            )
            for row in rows:
                intent = Intent.model_validate(row.props)
                if intent.status == "pending":
                    intent.status = "running"
                    await store.set_props(session, row, intent)
                    return row.id, intent
        return None

    async def finish_intent(
        self,
        mission_id: uuid.UUID,
        intent_id: uuid.UUID,
        outcome: str,
        *,
        failed: bool,
        actor: Actor,
    ) -> None:
        async with self._sessions() as session, session.begin():
            mission = await self._mission(session, mission_id)
            node = await store.get_node(session, intent_id)
            assert node is not None
            intent = Intent.model_validate(node.props)
            intent.status = "failed" if failed else "done"
            intent.outcome = clean_text(outcome)[:2000]
            if not failed:
                intent.unsupported_numbers = (
                    await self._claims(
                        session,
                        mission,
                        intent.outcome,
                        await self._observation_nodes(
                            session, mission_id, intent_ids={str(intent_id)}
                        ),
                        extra_texts=(intent.description,),
                    )
                ).unsupported
            await store.set_props(session, node, intent)
            kind = "intent.failed" if failed else "intent.done"
            self._event(
                session, mission, kind, actor, intent=short(intent_id), outcome=intent.outcome
            )
        self._notify(mission_id, kind)

    async def record_playbooks(
        self,
        mission_id: uuid.UUID,
        intent_id: uuid.UUID,
        names: list[str],
        actor: Actor,
        techniques: list[str] | None = None,
    ) -> None:
        """Remember which playbooks a worker was given (intent props + ``playbook.applied``)."""
        async with self._sessions() as session, session.begin():
            mission = await self._mission(session, mission_id)
            node = await store.get_node(session, intent_id)
            assert node is not None
            intent = Intent.model_validate(node.props)
            intent.playbooks = list(names)
            intent.playbook_techniques = sorted({t.strip().upper() for t in techniques or []})
            await store.set_props(session, node, intent)
            self._event(
                session,
                mission,
                "playbook.applied",
                actor,
                intent=short(intent_id),
                playbooks=list(names),
            )
        self._notify(mission_id, "playbook.applied")

    # ------------------------------------------------------------------ worker outputs

    async def _ledger(
        self, session: AsyncSession, mission: MissionRow, ledger_ref: str
    ) -> QueryLedgerRow:
        ref = ledger_ref.strip().lower().replace("-", "")
        rows = (
            (
                await session.execute(
                    select(QueryLedgerRow).where(QueryLedgerRow.mission_id == mission.id)
                )
            )
            .scalars()
            .all()
        )
        matches = [r for r in rows if r.id.hex.startswith(ref)] if len(ref) >= 6 else []
        if len(matches) != 1:
            raise HuntError(
                f"ledger id {ledger_ref!r} is not a query of this mission. "
                "Use the ledger_id printed by a query tool."
            )
        row = matches[0]
        if row.status != "ok" or not row.evidence_ref:
            raise HuntError(
                f"query {short(row.id)} did not succeed (status {row.status}); "
                "an observation needs a successful query with stored evidence"
            )
        return row

    async def record_observation(
        self,
        mission_id: uuid.UUID,
        *,
        intent_id: uuid.UUID,
        text: str,
        ledger_ref: str,
        stance: Literal["supports", "refutes", "neutral"],
        actor: Actor,
        net_session_refs: list[dict[str, Any]] | None = None,
        analytic: list[str] | None = None,
        challenge: bool = False,
    ) -> uuid.UUID:
        """Record what a result showed. The program reads the facts (counts, times, values,
        address-host pairs) from the cited result and stores them as ``data`` next to the
        model's ``text``; numbers and times of the text that the result does not contain are
        sent back once (``EvidenceChallenge``, when ``challenge``), and stored as
        ``unsupported_numbers`` otherwise. ``analytic`` are the lines of an analytic tool's own
        result for this ledger row."""
        async with self._sessions() as session, session.begin():
            mission = await self._mission(session, mission_id)
            ledger = await self._ledger(session, mission, ledger_ref)
            intent_node = await store.get_node(session, intent_id)
            if intent_node is None or intent_node.kind != "intent":
                raise HuntError("unknown intent")
            if stance == "refutes" and rows_may_be_missing(ledger.warnings):
                raise HuntError(
                    f"query {short(ledger.id)} cannot refute anything: the SIEM reported that it "
                    "skipped rows while evaluating it (a comparison on a multi-valued field), so "
                    "its result is incomplete. Re-run the query correctly (find_events, or "
                    "MV_CONTAINS(field, value) / MATCH(field, value)) and cite the new ledger_id; "
                    "record this one as neutral or supports only."
                )
            data, allowed = await self._checker.derive(
                session, mission, ledger, analytic=analytic or ()
            )
            line = render_data_line(data)
            cleaned = clean_text(text)
            if allowed is not None:
                for context in await self._checker.context_texts(session, str(intent_id)):
                    allowed.add_text(context)
            report = self._checker.check(cleaned, allowed)
            report.data_lines = [line]
            if challenge and (message := report.challenge()):
                raise EvidenceChallenge(message)
            obs = Observation(
                text=cleaned,
                intent_id=str(intent_id),
                ledger_id=str(ledger.id),
                evidence_ref=ledger.evidence_ref or "",
                stance=stance,
                net_session_refs=net_session_refs or [],
                data=data.model_dump(),
                data_line=line,
                unsupported_numbers=report.unsupported,
            )
            node_id = await self._put(session, mission, "observation", obs, actor)
            edges = [(intent_id, node_id, "yields")]
            hyp_id = uuid.UUID(intent_node.props["hypothesis_id"])
            if stance in ("supports", "refutes"):
                edges.append((node_id, hyp_id, stance))
            await store.upsert_edges(session, edges, actor=actor)
            self._event(
                session,
                mission,
                "observation.recorded",
                actor,
                observation=short(node_id),
                intent=short(intent_id),
                stance=stance,
                text=obs.text[:300],
                ledger=short(ledger.id),
                **({"unsupported_numbers": report.unsupported} if report.unsupported else {}),
            )
        self._notify(mission_id, "observation.recorded")
        return node_id

    async def observation_line(self, node_id: uuid.UUID) -> str:
        """The DATA line of a stored observation (empty for one recorded before it existed)."""
        async with self._sessions() as session:
            node = await store.get_node(session, node_id)
        return str(node.props.get("data_line", "")) if node is not None else ""

    async def _observation_nodes(
        self,
        session: AsyncSession,
        mission_id: uuid.UUID,
        *,
        intent_ids: set[str] | None = None,
    ) -> list[GraphNodeRow]:
        rows = await store.nodes(
            session, graph=Graph.HUNT, scope=str(mission_id), kind="observation"
        )
        if intent_ids is None:
            return list(rows)
        return [o for o in rows if o.props["intent_id"] in intent_ids]

    async def _claims(
        self,
        session: AsyncSession,
        mission: MissionRow,
        text: str,
        observations: list[GraphNodeRow],
        *,
        causal: bool = False,
        extra_texts: tuple[str, ...] = (),
    ) -> ClaimReport:
        """Compare ``text`` with the union of what ``observations`` cite."""
        allowed, lines = await self._checker.allowed_for(
            session, mission, observations, extra_texts
        )
        report = self._checker.check(text, allowed, causal=causal)
        report.data_lines = lines
        return report

    async def _valid_links(
        self, session: AsyncSession, mission_id: uuid.UUID, refs: list[str]
    ) -> list[str]:
        """Ids of the observations a text names as showing its causal link: each must be an
        observation of this mission that supports a hypothesis."""
        out = []
        for ref in dict.fromkeys(r for r in refs if r and r.strip()):
            node = await self._resolve(session, mission_id, "observation", ref)
            if node.props.get("stance") != "supports":
                raise HuntError(
                    f"link_observation {short(node.id)} has stance {node.props.get('stance')}: "
                    "it must be an observation of this mission with stance supports that shows "
                    "the link. Name another one, or rewrite the text as a sequence in time "
                    "('followed by')."
                )
            out.append(str(node.id))
        return out

    async def outcome_challenge(
        self, mission_id: uuid.UUID, intent_id: uuid.UUID, text: str
    ) -> str | None:
        """The message a worker's ``finish`` outcome should be sent back with once, or ``None``:
        numbers or times that no observation of the intent cites."""
        async with self._sessions() as session:
            mission = await self._mission(session, mission_id)
            observations = await self._observation_nodes(
                session, mission_id, intent_ids={str(intent_id)}
            )
            context = await self._checker.context_texts(session, str(intent_id))
            report = await self._claims(
                session, mission, clean_text(text), observations, extra_texts=tuple(context)
            )
        return report.challenge()

    async def record_finding(
        self,
        mission_id: uuid.UUID,
        *,
        title: str,
        description: str,
        severity: Literal["info", "low", "medium", "high", "critical"],
        technique_ids: list[str],
        observation_refs: list[str],
        entities: list[str],
        actor: Actor,
        intent_id: uuid.UUID | None = None,
        context_facts: list[str] | None = None,
        explained_by: list[str] | None = None,
        link_observation: str | None = None,
        challenge: bool = False,
        suggested_techniques: list[str] | None = None,
    ) -> uuid.UUID:
        """Record a finding on observations of this mission. Its title and description are
        compared with the union of what those observations cite (numbers, times) and with a
        lexicon of causal wording: a problem is sent back once (``EvidenceChallenge``, when
        ``challenge``) and stored on the finding otherwise. ``link_observation`` names the
        observation that shows a causal link the text claims."""
        if not observation_refs:
            raise HuntError(
                "a finding needs at least one observation id as evidence; "
                "record_observation first, then pass its id"
            )
        async with self._sessions() as session, session.begin():
            mission = await self._mission(session, mission_id)
            observations = [
                await self._resolve(session, mission_id, "observation", ref)
                for ref in observation_refs
            ]
            techniques = await self._check_techniques(session, technique_ids)
            hypothesis_id: str | None = None
            allowed: AllowedTechniques | None = None
            if intent_id is not None:
                intent_node = await store.get_node(session, intent_id)
                hypothesis_id = intent_node.props["hypothesis_id"] if intent_node else None
                if intent_node is not None:
                    allowed = await self._allowed_for_hypothesis(
                        session,
                        hypothesis_id,
                        list(intent_node.props.get("playbook_techniques") or []),
                    )
            techniques = self._finding_techniques(techniques, allowed)
            suggested = await self._suggested(session, suggested_techniques, techniques)
            links = await self._valid_links(session, mission_id, [link_observation or ""])
            claimed = f"{clean_text(title)}\n{clean_text(description)}"
            report = await self._claims(session, mission, claimed, observations, causal=True)
            unlinked = bool(report.causal) and not links
            if not unlinked:
                report.causal = []
            if challenge and (message := report.challenge(link_argument="link_observation")):
                raise EvidenceChallenge(message)
            finding = Finding(
                title=clean_text(title),
                description=clean_text(description),
                unsupported_numbers=report.unsupported,
                causal_link=links[0] if links else None,
                unlinked_causal_claim=unlinked,
                severity=severity,
                technique_ids=techniques,
                observation_ids=[str(o.id) for o in observations],
                hypothesis_id=hypothesis_id,
                entities=clean_entities(entities)[:20],
                context_facts=list(dict.fromkeys(context_facts or []))[:20],
                explained_by=list(dict.fromkeys(explained_by or []))[:20],
                suggested_techniques=suggested,
            )
            # Several workers reach the same conclusion in different words. Findings about
            # (mostly) the same entities are one finding: merge instead of duplicating.
            twin = self._same_finding(
                finding,
                await store.nodes(session, graph=Graph.HUNT, scope=str(mission_id), kind="finding"),
            )
            if twin is not None:
                merged = Finding.model_validate(twin.props)
                merged.observation_ids = sorted(
                    set(merged.observation_ids) | set(finding.observation_ids)
                )
                merged.entities = sorted(set(merged.entities) | set(finding.entities))[:20]
                merged.context_facts = sorted(
                    set(merged.context_facts) | set(finding.context_facts)
                )[:20]
                merged.explained_by = sorted(set(merged.explained_by) | set(finding.explained_by))[
                    :20
                ]
                # the union stays inside the closed list of the finding merged into
                twin_allowed = (
                    allowed
                    if merged.hypothesis_id == hypothesis_id
                    else await self._allowed_for_hypothesis(session, merged.hypothesis_id, [])
                )
                joined = set(merged.technique_ids) | set(techniques)
                if twin_allowed is not None:
                    joined &= set(twin_allowed.ids) | set(merged.technique_ids)
                merged.technique_ids = sorted(joined)
                merged.suggested_techniques = sorted(
                    (set(merged.suggested_techniques) | (set(techniques) - joined) | set(suggested))
                    - joined
                )
                merged.unsupported_numbers = sorted(
                    set(merged.unsupported_numbers) | set(finding.unsupported_numbers)
                )
                merged.unlinked_causal_claim = (
                    merged.unlinked_causal_claim or finding.unlinked_causal_claim
                )
                merged.causal_link = merged.causal_link or finding.causal_link
                order = ["info", "low", "medium", "high", "critical"]
                merged.severity = max(merged.severity, severity, key=order.index)
                await store.set_props(session, twin, merged)
                await store.upsert_edges(
                    session, [(twin.id, o.id, "derived_from") for o in observations], actor=actor
                )
                self._event(
                    session,
                    mission,
                    "finding.merged",
                    actor,
                    finding=short(twin.id),
                    title=merged.title,
                )
                return twin.id
            node_id = await self._put(session, mission, "finding", finding, actor)
            edges = [(node_id, o.id, "derived_from") for o in observations]
            if hypothesis_id:
                edges.append((node_id, uuid.UUID(hypothesis_id), "supports"))
            await store.upsert_edges(session, edges, actor=actor)
            for tid in techniques:
                tech = await store.find_node(
                    session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="technique", dedup_key=tid
                )
                if tech is not None:
                    await store.add_anchor(session, node_id, tech.id, "technique")
            self._event(
                session,
                mission,
                "finding.recorded",
                actor,
                finding=short(node_id),
                title=finding.title,
                severity=severity,
            )
        self._notify(mission_id, "finding.recorded")
        return node_id

    async def _suggested(
        self, session: AsyncSession, wanted: list[str] | None, techniques: list[str]
    ) -> list[str]:
        """Dropped ids kept as a pointer: STIX-valid ones only, never the finding's own."""
        out: list[str] = []
        for tid in wanted or []:
            tid = tid.strip().upper()
            if (
                tid not in techniques
                and tid not in out
                and await validate_technique_id(session, tid) is TechniqueStatus.VALID
            ):
                out.append(tid)
        return out[:10]

    @staticmethod
    def _same_finding(new: Finding, existing: list[GraphNodeRow]) -> GraphNodeRow | None:
        mine = {e.lower() for e in new.entities}
        if len(mine) < 2:
            return None
        for node in existing:
            theirs = {e.lower() for e in node.props.get("entities", [])}
            if theirs and len(mine & theirs) / len(mine | theirs) >= 0.5:
                return node
        return None

    async def _require_gap_backing(
        self,
        session: AsyncSession,
        mission: MissionRow,
        missing: GapKind,
        subject: str | None,
        description: str,
        intent_id: uuid.UUID | None,
    ) -> str | None:
        """A model sentence is not a gap. Discovery or a ledger row has to back it (ADR-029).

        ``sensor_visibility`` stays free: the program records that kind from the sensor model
        on conclude, and a caller may record the same fact. A ``data_source`` gap's subject
        is replaced with the dataset name the claim actually names.
        """
        if missing == "sensor_visibility":
            # The program records this kind itself when a network sensor cannot see the
            # traffic. A caller who names an endpoint dataset, or whose hypothesis is only
            # endpoint telemetry, is describing host coverage, which discovery already has
            # (ADR-031).
            sources = await store.nodes(
                session, graph=Graph.ENV, scope=str(mission.operation_id), kind="data_source"
            )
            named = _endpoint_named(sources, f"{subject or ''} {description}")
            if named:
                raise HuntError(
                    f"{', '.join(named)} is endpoint telemetry, and discovery already has it. "
                    "A sensor gap does not apply. Host coverage decides whether a hypothesis "
                    "about it can be refuted."
                )
            if intent_id is not None:
                only = await _endpoint_only_hypothesis(session, intent_id, sources)
                if only:
                    raise HuntError(
                        "this hypothesis names only endpoint telemetry "
                        f"({', '.join(only)}). Do not record a sensor gap for it. Host "
                        "coverage is already known; the program records that gap itself when "
                        "a verdict cannot be refuted."
                    )
            return subject
        if missing in ("data_source", "host_coverage"):
            sources = await store.nodes(
                session, graph=Graph.ENV, scope=str(mission.operation_id), kind="data_source"
            )
            if missing == "data_source":
                return _absent_dataset(sources, subject or "")
            _host_reports(sources, subject, description)
            return subject
        stmt = select(QueryLedgerRow.id).where(QueryLedgerRow.mission_id == mission.id)
        if intent_id is not None:
            stmt = stmt.where(QueryLedgerRow.intent_id == intent_id)
        if (await session.execute(stmt.limit(1))).scalar_one_or_none() is None:
            where = "intent" if intent_id is not None else "mission"
            raise HuntError(
                f"a {missing} gap needs a query on this {where}. The ledger has none, so "
                "the claim is not backed."
            )
        return subject

    async def record_gap(
        self,
        mission_id: uuid.UUID,
        *,
        description: str,
        missing: GapKind,
        technique_ids: list[str],
        subject: str | None,
        actor: Actor,
        intent_id: uuid.UUID | None = None,
    ) -> uuid.UUID:
        async with self._sessions() as session, session.begin():
            mission = await self._mission(session, mission_id)
            techniques = await self._check_techniques(session, technique_ids)
            subject = await self._require_gap_backing(
                session, mission, missing, subject, description, intent_id
            )
            hypothesis_id = None
            if intent_id is not None:
                intent_node = await store.get_node(session, intent_id)
                hypothesis_id = intent_node.props["hypothesis_id"] if intent_node else None
            gap = Gap(
                description=clean_text(description),
                missing=missing,
                technique_ids=techniques,
                hypothesis_id=hypothesis_id,
                subject=clean_text(subject) if subject else subject,
            )
            node_id = await self._put(session, mission, "gap", gap, actor)
            if hypothesis_id:
                await store.upsert_edges(
                    session, [(node_id, uuid.UUID(hypothesis_id), "derived_from")], actor=actor
                )
            if subject:
                for kind in ("data_source", "sensor"):
                    for env_node in await store.nodes(
                        session, graph=Graph.ENV, scope=str(mission.operation_id), kind=kind
                    ):
                        if (
                            env_node.dedup_key == subject.lower()
                            or env_node.props.get("name", "").lower() == subject.lower()
                        ):
                            await store.add_anchor(session, node_id, env_node.id, "gap_subject")
            self._event(
                session,
                mission,
                "gap.recorded",
                actor,
                gap=short(node_id),
                description=gap.description,
            )
        self._notify(mission_id, "gap.recorded")
        return node_id

    async def record_lead(
        self,
        mission_id: uuid.UUID,
        *,
        text: str,
        actor: Actor,
        source: str | None = None,
        technique_id: str | None = None,
    ) -> uuid.UUID:
        async with self._sessions() as session, session.begin():
            mission = await self._mission(session, mission_id)
            text = clean_text(text)
            technique = (
                (await self._check_techniques(session, [technique_id]))[0]
                if technique_id and technique_id.strip()
                else None
            )
            node_id = await self._put(
                session,
                mission,
                "lead",
                Lead(text=text, source=source, technique_id=technique),
                actor,
            )
            self._event(
                session, mission, "lead.recorded", actor, lead=short(node_id), text=text[:300]
            )
        self._notify(mission_id, "lead.recorded")
        return node_id

    async def update_lead(
        self,
        mission_id: uuid.UUID,
        lead_ref: str,
        *,
        status: Literal["open", "accepted", "rejected"] | None,
        assignee: str | None,
        actor: Actor,
    ) -> None:
        async with self._sessions() as session, session.begin():
            mission = await self._writable_mission(session, mission_id)
            node = await self._resolve(session, mission_id, "lead", lead_ref)
            lead = Lead.model_validate(node.props)
            lead.status = status or lead.status
            lead.assignee = assignee if assignee is not None else lead.assignee
            await store.set_props(session, node, lead)
            self._event(
                session,
                mission,
                "lead.updated",
                actor,
                lead=short(node.id),
                status=lead.status,
                assignee=lead.assignee,
            )
        self._notify(mission_id, "lead.updated")

    async def add_note(
        self, mission_id: uuid.UUID, *, text: str, actor: Actor, hint: bool = False
    ) -> uuid.UUID:
        """Analyst note - a first-class node. ``hint=True`` also wakes the planner."""
        async with self._sessions() as session, session.begin():
            mission = await self._writable_mission(session, mission_id)
            note = Note(uid=uuid.uuid4().hex, text=text.strip(), author=str(actor))
            node_id = await self._put(session, mission, "note", note, actor)
            kind = "hint.added" if hint else "note.added"
            self._event(session, mission, kind, actor, note=short(node_id), text=text[:300])
        self._notify(mission_id, kind)
        return node_id

    # ------------------------------------------------------------------ todolist

    async def todo_add(self, mission_id: uuid.UUID, text: str, depends_on: list[int]) -> int:
        async with self._sessions() as session, session.begin():
            row = PlannerTodoRow(
                mission_id=mission_id, text=text.strip(), depends_on={"ids": depends_on}
            )
            session.add(row)
            await session.flush()
            return row.id

    async def todo_set(self, mission_id: uuid.UUID, todo_id: int, status: str) -> None:
        async with self._sessions() as session, session.begin():
            row = await session.get(PlannerTodoRow, todo_id)
            if row is None or row.mission_id != mission_id:
                raise HuntError(f"todo {todo_id} not found")
            row.status = status

    # ------------------------------------------------------------------ read model

    async def snapshot(self, mission_id: uuid.UUID) -> Snapshot:
        async with self._sessions() as session:
            mission = await self._mission(session, mission_id)
            rows = await store.nodes(session, graph=Graph.HUNT, scope=str(mission_id))
            rows.sort(key=lambda r: r.created_at)
            nodes: dict[str, list[GraphNodeRow]] = {}
            for row in rows:
                nodes.setdefault(row.kind, []).append(row)
            edges = await store.edges_of(session, [r.id for r in rows])
            todos = list(
                (
                    await session.execute(
                        select(PlannerTodoRow)
                        .where(PlannerTodoRow.mission_id == mission_id)
                        .order_by(PlannerTodoRow.id)
                    )
                ).scalars()
            )
        return Snapshot(mission=mission, nodes=nodes, edges=edges, todos=todos)
