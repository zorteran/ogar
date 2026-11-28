"""One incident identity across missions: computed at read time, never stored as a merge.

The same event is often found by several missions (a hunt per hypothesis, alert triage), and
each mission keeps its own finding with its own evidence chain. ``incident_key`` gives every
finding a deterministic identity - ATT&CK technique families, the host where it happened and
the most specific artifact - and ``group_incidents`` groups findings that share it and whose
time ranges overlap (or lie within ``TIME_GAP`` of each other). Pure code: no LLM decides a
match, no node is merged or deleted, every member stays listed under its group.

It lives in ``ogar.knowledge`` rather than ``ogar.graphs.kinds`` because it reuses the entity
classification of :mod:`ogar.knowledge.subjects`, which itself imports ``kinds``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, Field

from ogar.graphs.kinds import finding_match_key, normalise_host
from ogar.knowledge.subjects import PROCESS_EXTENSIONS, parse_cidr, parse_ip

#: two findings are one incident only when their time ranges overlap or are this close
TIME_GAP = timedelta(minutes=10)
MAX_HOSTS = 3
SEVERITIES = ("info", "low", "medium", "high", "critical")

_DATA_EXTENSIONS = frozenset(
    {"dmp", "zip", "txt", "log", "dat", "bin", "tmp", "save", "hive", "rar", "7z", "csv"}
    | {"json", "xml", "cfg", "ini", "db", "sav", "bak", "vhd", "pst", "kdbx", "cab", "iso"}
    | {"sam", "tar", "gz", "pcap", "evtx", "reg", "key", "pem", "pfx", "docx", "xlsx", "pdf"}
)
_HASH = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_DRIVE_OR_UNC = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")
_ATOMIC_NAME = re.compile(r"^T\d{4}(?:\.\d{3})?[_-]\w+$")

# artifact specificity: a higher level wins
_HASH_LEVEL, _FILE_LEVEL, _PROCESS_LEVEL, _NAME_LEVEL, _NETWORK_LEVEL = 6, 5, 4, 3, 2


def _canon(value: str) -> str:
    return parse_ip(value) or normalise_host(value)


def families_of(technique_ids: Iterable[Any]) -> tuple[str, ...]:
    """Technique FAMILY set: ids before the dot, upper case, sorted (``T1003.001`` -> ``T1003``)."""
    return tuple(
        sorted(
            {
                str(t).strip().upper().split(".", 1)[0]
                for t in technique_ids
                if str(t).strip() and str(t).strip().upper().startswith("T")
            }
        )
    )


def _parse_time(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        ts = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


class IncidentKey(BaseModel):
    families: tuple[str, ...]
    hosts: tuple[str, ...] = ()
    artifact: str = ""
    #: how specific the artifact is (hash > file name > process > name > network); 0 = none
    artifact_level: int = 0
    #: union of the cited observations' result times; ``None`` when none carries any
    time_from: datetime | None = None
    time_to: datetime | None = None

    @property
    def key(self) -> str:
        """The identity without time: time is an overlap test when grouping, not a hash input."""
        return "|".join((",".join(self.families), ",".join(self.hosts), self.artifact))


@dataclass
class _Entities:
    hosts: set[str] = field(default_factory=set)
    artifacts: list[tuple[int, str]] = field(default_factory=list)


def _file_name(entity: str) -> str:
    return re.split(r"[\\/]", entity.strip())[-1].strip().lower()


#: documentation ranges that the lab and the tests use for "somewhere outside"
_EXTERNAL_DOC_NETS = (
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)


def _internal(ip: str) -> bool:
    """A private address, so a host of the environment rather than a remote party."""
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv4Address) and any(addr in net for net in _EXTERNAL_DOC_NETS):
        return False
    return addr.is_private


def _classify(
    entity: str,
    alias: Mapping[str, str],
    known: Collection[str],
    address_map: Mapping[str, str],
    out: _Entities,
) -> None:
    entity = entity.strip()
    if not entity or len(entity) > 300 or parse_cidr(entity):
        return
    ip = parse_ip(entity)
    if ip:
        mapped = alias.get(ip) or address_map.get(ip)
        if mapped:
            out.hosts.add(_canon(mapped))
        elif _internal(ip):
            out.hosts.add(ip)
        else:
            out.artifacts.append((_NETWORK_LEVEL, ip))
        return
    if _HASH.match(entity):
        out.artifacts.append((_HASH_LEVEL, entity.lower()))
        return
    if _ATOMIC_NAME.match(entity):
        out.artifacts.append((_NAME_LEVEL, entity.lower()))
        return
    has_sep = "\\" in entity or "/" in entity
    base = _file_name(entity)
    ext = base.rsplit(".", 1)[-1] if "." in base else ""
    if has_sep and (
        _DRIVE_OR_UNC.match(entity)
        or entity.startswith("/")
        or entity.count("\\") + entity.count("/") >= 2
        or ext
    ):
        if base:
            out.artifacts.append((_FILE_LEVEL, base))
        return
    if "@" in entity or has_sep:  # user@domain, DOMAIN\user
        name = entity.split("@", 1)[0] if "@" in entity else entity.split("\\", 1)[-1]
        if name.strip():
            out.artifacts.append((_NAME_LEVEL, name.strip().lower()))
        return
    canon = _canon(entity)
    if entity.lower() in alias or canon in alias or canon in known:
        out.hosts.add(alias.get(entity.lower()) or alias.get(canon) or canon)
        return
    if ext in PROCESS_EXTENSIONS:
        out.artifacts.append((_PROCESS_LEVEL, entity.lower()))
    elif ext in _DATA_EXTENSIONS:
        out.artifacts.append((_FILE_LEVEL, entity.lower()))
    elif "." in entity:
        out.artifacts.append((_NETWORK_LEVEL, entity.lower().rstrip(".")))
    elif alias or " " in entity:
        # an inventory exists and does not know the name: an account, service or task name
        out.artifacts.append((_NAME_LEVEL, entity.lower()))
    else:
        out.hosts.add(canon)


def incident_key(
    finding: Mapping[str, Any],
    observations: Sequence[Mapping[str, Any]] = (),
    host_alias: Mapping[str, str] | None = None,
) -> IncidentKey | None:
    """The deterministic incident identity of a finding (its stored props), or ``None`` when it
    has no technique (such a finding is never grouped).

    * families: technique ids before the dot, sorted;
    * hosts: host-kind entities, canonicalised through ``host_alias`` (normalised name or
      address -> canonical short host name, from the asset inventory) and through the
      observations' own address map; sorted, at most ``MAX_HOSTS``. A bare name is a host when
      the inventory is empty, or when it is in it; a public address is not a host;
    * artifact: the most specific of file hash > file name from a path > process name >
      account / service / task name > domain or remote address (lower case, may be empty);
    * time: union of the observations' ``data.time_from`` / ``data.time_to``.
    """
    families = families_of(finding.get("technique_ids") or [])
    if not families:
        return None
    alias = {k.lower(): v for k, v in (host_alias or {}).items()}
    address_map: dict[str, str] = {}
    starts: list[datetime] = []
    ends: list[datetime] = []
    for obs in observations:
        data = obs.get("data") or {}
        for ip, name in (data.get("address_map") or {}).items():
            if parse_ip(str(ip)) and str(name).strip():
                address_map.setdefault(str(parse_ip(str(ip))), str(name).strip())
        a, b = _parse_time(data.get("time_from")), _parse_time(data.get("time_to"))
        if a or b:
            starts.append(a or b)  # type: ignore[arg-type]
            ends.append(b or a)  # type: ignore[arg-type]
    known = set(alias.values())
    found = _Entities()
    for entity in finding.get("entities") or []:
        _classify(str(entity), alias, known, address_map, found)
    artifact = ""
    best = 0
    if found.artifacts:
        best = max(level for level, _ in found.artifacts)
        artifact = min(name for level, name in found.artifacts if level == best)
    return IncidentKey(
        families=families,
        hosts=tuple(sorted(found.hosts))[:MAX_HOSTS],
        artifact=artifact,
        artifact_level=best,
        time_from=min(starts) if starts else None,
        time_to=max(ends) if ends else None,
    )


@dataclass
class IncidentMember:
    """One finding as the grouping sees it (all read from the stores by the caller)."""

    id: str
    props: Mapping[str, Any]
    observations: Sequence[Mapping[str, Any]]
    mission_id: str | None
    mission_title: str
    operation_id: str
    operation: str
    created_at: datetime
    #: analyst review of this finding's own match key (``ReviewView.model_dump``), or ``None``
    review: Mapping[str, Any] | None = None
    emulation_context: Sequence[Mapping[str, Any]] = ()
    traces: Sequence[Mapping[str, Any]] = ()
    #: how the finding's mission was started (``alert`` for alert triage, else a hunt)
    mission_kind: str = ""


class IncidentGroup(BaseModel):
    incident_id: str
    findings: list[dict[str, Any]]
    missions: list[dict[str, Any]]
    operations: list[str]
    first_seen: str | None
    last_seen: str | None
    #: no member had a result time: grouped by an identical key only
    time_unknown: bool
    severity: str
    techniques: list[str]
    hosts: list[str]
    artifact: str
    #: the incident's review: ``confirmed`` beats the others, then the latest
    review: dict[str, Any] | None = None
    emulation: dict[str, Any] = Field(default_factory=lambda: {"from_actions": [], "traces": []})

    @property
    def size(self) -> int:
        return len(self.findings)


def same_identity(a: IncidentKey, b: IncidentKey) -> bool:
    """Do two keys name the same thing (time aside)? Equal keys do. So do two findings about
    the same SPECIFIC artifact - a file hash or a file name - that share a host and a technique
    family: missions describe one event with different host lists and extra techniques, and
    exact equality would keep such copies apart. A process name, an account or an address is
    too common to join findings on its own."""
    if a.key == b.key:
        return True
    return bool(
        a.artifact
        and a.artifact == b.artifact
        and min(a.artifact_level, b.artifact_level) >= _FILE_LEVEL
        and set(a.families) & set(b.families)
        and set(a.hosts) & set(b.hosts)
    )


def _cluster(
    items: list[tuple[IncidentMember, IncidentKey]],
) -> list[list[tuple[IncidentMember, IncidentKey]]]:
    """Split findings of one key into incidents by time: ranges that overlap or lie within
    ``TIME_GAP`` join; findings without time form one cluster of their own."""
    timed = sorted(
        (i for i in items if i[1].time_from is not None), key=lambda i: i[1].time_from or _EPOCH
    )
    clusters: list[list[tuple[IncidentMember, IncidentKey]]] = []
    end = _EPOCH
    for item in timed:
        start = item[1].time_from or _EPOCH
        if clusters and start <= end + TIME_GAP:
            clusters[-1].append(item)
            end = max(end, item[1].time_to or start)
        else:
            clusters.append([item])
            end = item[1].time_to or start
    unknown = [i for i in items if i[1].time_from is None]
    if unknown:
        clusters.append(unknown)
    return clusters


_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _group_review(members: Sequence[IncidentMember]) -> dict[str, Any] | None:
    rated = [(m, m.review) for m in members if m.review]
    if not rated:
        return None
    confirmed = [r for r in rated if r[1] and r[1].get("verdict") == "confirmed"]
    pool = confirmed or rated
    member, review = max(pool, key=lambda r: str((r[1] or {}).get("created_at") or ""))
    return {**(review or {}), "finding_id": member.id}


def _emulation(members: Sequence[IncidentMember]) -> dict[str, Any]:
    actions: dict[str, Mapping[str, Any]] = {}
    traces: dict[tuple[str, str], Mapping[str, Any]] = {}
    for m in members:
        for ctx in m.emulation_context:
            actions.setdefault(str(ctx.get("action_id")), ctx)
        for tr in m.traces:
            traces.setdefault((str(tr.get("kind")), str(tr.get("match")).lower()), tr)
    return {"from_actions": list(actions.values()), "traces": list(traces.values())}


def _build(cluster: list[tuple[IncidentMember, IncidentKey]]) -> IncidentGroup:
    members = sorted((m for m, _ in cluster), key=lambda m: m.created_at)
    key = cluster[0][1]
    starts = [k.time_from for _, k in cluster if k.time_from]
    ends = [k.time_to for _, k in cluster if k.time_to]
    first = min(starts) if starts else None
    digest = hashlib.sha256(f"{key.key}\n{first.isoformat() if first else ''}".encode()).hexdigest()
    severity = max(
        (str(m.props.get("severity", "info")) for m in members),
        key=lambda s: SEVERITIES.index(s) if s in SEVERITIES else 0,
    )
    missions: dict[str, dict[str, Any]] = {}
    for m in members:
        if m.mission_id:
            missions.setdefault(
                m.mission_id,
                {
                    "id": m.mission_id,
                    "title": m.mission_title,
                    "operation": m.operation,
                    "input_kind": m.mission_kind,
                },
            )
    return IncidentGroup(
        incident_id=digest[:12],
        findings=[
            {
                "id": m.id,
                "ref": m.id.replace("-", "")[:8],
                "title": str(m.props.get("title", "")),
                "severity": str(m.props.get("severity", "info")),
                "technique_ids": list(m.props.get("technique_ids") or []),
                "mission_id": m.mission_id,
                "mission": m.mission_title,
                "operation_id": m.operation_id,
                "operation": m.operation,
                "created_at": m.created_at.isoformat(),
                "review": dict(m.review) if m.review else None,
                "match_key": finding_match_key(m.props),
            }
            for m in members
        ],
        missions=list(missions.values()),
        operations=sorted({m.operation for m in members}),
        first_seen=first.isoformat() if first else None,
        last_seen=max(ends).isoformat() if ends else None,
        time_unknown=not starts,
        severity=severity,
        techniques=sorted({str(t) for m in members for t in m.props.get("technique_ids") or []}),
        hosts=list(key.hosts),
        artifact=key.artifact,
        review=_group_review(members),
        emulation=_emulation(members),
    )


def group_incidents(
    members: Iterable[IncidentMember], host_alias: Mapping[str, str] | None = None
) -> tuple[list[IncidentGroup], list[IncidentMember]]:
    """Group ``members`` by incident key and time. Returns ``(groups, ungrouped)``: a finding
    without a technique has no key and stays on its own (it is listed, never dropped). A group
    holds one or more findings; a lone finding is an incident of size 1. Groups are ordered by
    last activity, newest first."""
    keyed: list[tuple[IncidentMember, IncidentKey]] = []
    ungrouped: list[IncidentMember] = []
    for member in members:
        key = incident_key(member.props, member.observations, host_alias)
        if key is None:
            ungrouped.append(member)
        else:
            keyed.append((member, key))
    # buckets: union-find over "same identity" (equal key, or the same specific artifact)
    parent = list(range(len(keyed)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i, (_, a) in enumerate(keyed):
        for j in range(i):
            if same_identity(a, keyed[j][1]):
                parent[find(i)] = find(j)
    buckets: dict[int, list[tuple[IncidentMember, IncidentKey]]] = {}
    for i, item in enumerate(keyed):
        buckets.setdefault(find(i), []).append(item)
    groups = [_build(c) for items in buckets.values() for c in _cluster(items)]
    groups.sort(key=lambda g: (g.last_seen or g.first_seen or "", g.incident_id), reverse=True)
    return groups, ungrouped
