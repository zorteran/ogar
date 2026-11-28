"""The standing alert-triage queue.

An *alert group* is one signature on one host (or source address): the unit an analyst would
pick up. ``sync`` reads the alerts of the operation window (a few grouped, read-only queries
through ``QueryService.run``) and keeps one ``alert_group`` node per group in the environment
graph. ``triage_next`` works the ``new`` groups off one at a time, within budgets, by running the
ordinary mission engine on each; the verdict is computed by code from the mission's hypotheses.

Since ADR-026 the queue works on *alert incidents* (groups of one host starting close together)
rather than on single groups, and a deterministic first sieve (``pretriage``) decides which
incidents it spends a model run on by itself: the rest keep ``state=new`` and stay visible.

OGAR only ever *reads* alerts. Nothing here changes an alert's status in the SIEM: the group's
``state`` / ``verdict`` are OGAR's own bookkeeping.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.engine import MissionRun, run_mission
from ogar.agents.reporter import build_report
from ogar.attack.stix_loader import TechniqueStatus, validate_technique_id
from ogar.audit import log as audit
from ogar.backends.base import QueryLanguage
from ogar.config import AlertsConfig
from ogar.db.models import GraphNodeRow, MissionRow, OperationRow
from ogar.db.session import SessionFactory
from ogar.domain.models import Actor, Operation, QueryContext
from ogar.emulation.context import groups_emulation_context
from ogar.graphs import store
from ogar.graphs.kinds import (
    DISPOSITIONS,
    GLOBAL_SCOPE,
    AlertGroup,
    AlertGroupKind,
    AlertGroupState,
    AlertVerdict,
    Graph,
    Pretriage,
    PretriageReason,
    alert_group_key,
    explaining_facts,
    normalise_host,
)
from ogar.hunt import pretriage as sieve
from ogar.hunt.alert_incidents import (
    SIGNATURES_SHOWN,
    Incident,
    build_incidents,
    order_incidents,
)
from ogar.hunt.alerts import (
    AlertError,
    IncidentGroupInfo,
    alert_fields,
    alert_incident_input,
    alert_mission_input,
)
from ogar.hunt.lease import QueueBusyError, queue_lease
from ogar.hunt.service import HuntError, short
from ogar.knowledge.assessment import assess
from ogar.knowledge.recurrence import propose_recurring
from ogar.knowledge.subjects import parse_ip

log = logging.getLogger("ogar.hunt.alert_queue")

#: the actor of missions started by the queue and of its scheduled sync
ALERT_TRIAGE = Actor(type="system", id="alert-triage")

KIND_OF: dict[str, AlertGroupKind] = {
    "kibana.alert.rule.name": "detection_engine",
    "suricata.eve.alert.signature": "sensor",
    "rule.name": "log_rule",
}
FIELD_OF: dict[str, str] = {kind: field for field, kind in KIND_OF.items()}
KIBANA_SEVERITY = "kibana.alert.severity"
KIBANA_TECHNIQUE = "kibana.alert.rule.threat.technique.id"
#: a group with this severity is always eligible (sensor alerts carry none)
UNKNOWN = "unknown"
#: queue order: most severe first
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, UNKNOWN: 4}
MIN_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
MAX_REASON_CHARS = 400
MAX_ERROR_CHARS = 400
SYNC_ROW_LIMIT = 10_000
#: technique ids an incident's hypothesis carries at most (the intake looks up six)
INCIDENT_TECHNIQUES = 6
#: how the verdicts read to a person (ADR-026: the verdict says the event happened, not that it
#: matters; the stored values are unchanged)
VERDICT_LABEL = {
    "true_positive": "event confirmed",
    "explained": "explained",
    "false_positive": "event not confirmed",
    "needs_review": "undecided",
}


class AlertQueueError(AlertError):
    pass


# ------------------------------------------------------------------ results


class SyncResult(BaseModel):
    #: another run holds the queue; nothing was done
    busy: bool = False
    groups: int = 0
    new: int = 0
    updated: int = 0
    reopened: int = 0
    #: new groups that took the verdict of another operation of the environment (no budget)
    inherited: int = 0
    queries: int = 0
    ledger_ids: list[str] = Field(default_factory=list)
    #: signature fields whose query failed (the other fields were still synced)
    errors: list[str] = Field(default_factory=list)
    #: groups per disposition after the first sieve (ADR-026), and alert incidents
    dispositions: dict[str, int] = Field(default_factory=dict)
    incidents: int = 0
    #: queries that counted the distinct active hours of the groups (not part of ``queries``)
    hours_queries: int = 0
    #: non-fatal notes (e.g. the SIEM could not count active hours: no group is ``recurring``)
    warnings: list[str] = Field(default_factory=list)


class GroupOutcome(BaseModel):
    group: str
    ref: str
    signature: str
    entity: str
    state: AlertGroupState
    verdict: AlertVerdict | None = None
    verdict_reason: str | None = None
    mission_id: str | None = None
    error: str | None = None


class IncidentOutcome(BaseModel):
    """One mission of the queue: an alert incident, with the groups it covered."""

    incident: str
    size: int
    entity: str
    signatures: list[str]
    #: refs of the groups that got the mission's verdict
    groups: list[str]
    mission_id: str | None = None
    state: AlertGroupState = "triaged"
    verdict: AlertVerdict | None = None
    verdict_reason: str | None = None
    error: str | None = None


class Skipped(BaseModel):
    group: str
    ref: str
    signature: str
    entity: str
    #: ``kind`` (not in alerts.auto_kinds), ``severity`` (below alerts.min_severity),
    #: ``run_budget`` or ``day_budget`` (groups sieved by their disposition are counted in
    #: ``QueueRun.sieved``, not listed)
    reason: str


class QueueRun(BaseModel):
    busy: bool = False
    sync: SyncResult | None = None
    #: one entry per group that got a verdict in this run (every member of every incident)
    triaged: list[GroupOutcome] = Field(default_factory=list)
    #: one entry per mission of this run
    incidents: list[IncidentOutcome] = Field(default_factory=list)
    skipped: list[Skipped] = Field(default_factory=list)
    #: new groups the queue left alone because of their disposition (ADR-026)
    sieved: int = 0
    #: incident missions started in the last 24 hours, including this run; the daily cap
    day_used: int = 0
    day_max: int = 0
    #: refs of the facts the recurrence scan proposed after the run (ADR-023)
    proposed_facts: list[str] = Field(default_factory=list)


@dataclass(frozen=True)
class GroupRecord:
    id: uuid.UUID
    props: AlertGroup
    classification: str
    created_at: datetime
    updated_at: datetime

    @property
    def ref(self) -> str:
        return short(self.id)


# ------------------------------------------------------------------ small helpers


def _utc(ts: datetime) -> datetime:
    return ts.astimezone(UTC) if ts.tzinfo else ts.replace(tzinfo=UTC)


def _iso(value: Any) -> str | None:
    """A timestamp cell as normalised UTC ISO text (None when it cannot be read)."""
    if isinstance(value, datetime):
        return _utc(value).isoformat()
    if isinstance(value, str) and value:
        try:
            return _utc(datetime.fromisoformat(value.replace("Z", "+00:00"))).isoformat()
        except ValueError:
            return None
    return None


def parse_ts(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _when(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _record(row: GraphNodeRow) -> GroupRecord:
    return GroupRecord(
        id=row.id,
        props=AlertGroup.model_validate(row.props),
        classification=row.classification,
        created_at=_utc(row.created_at),
        updated_at=_utc(row.updated_at),
    )


def _severity(value: Any) -> str:
    text = str(value or "").strip().lower()
    return text if text in MIN_SEVERITY_RANK else UNKNOWN


def _cut(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _cell(row: dict[str, Any], name: str) -> Any:
    value = row.get(name)
    return value[0] if isinstance(value, list) and value else value


# ------------------------------------------------------------------ reading groups


#: states that still ask for a human or the queue: they list first
OPEN_STATES = ("new", "failed")
#: groups of one entity whose windows come this close count as one incident (``related``)
RELATED_SLACK = timedelta(minutes=5)


def group_score(g: GroupRecord) -> int:
    """The first-sieve score; a group not synced since ADR-026 falls back to its severity."""
    pre = g.props.pretriage
    return pre.score if pre else sieve.severity_weight(g.props.severity)


def group_disposition(g: GroupRecord) -> str:
    return g.props.pretriage.disposition if g.props.pretriage else "to_triage"


def list_order(records: list[GroupRecord]) -> list[GroupRecord]:
    """The order of the list endpoint (ADR-026): groups still waiting (``new`` / ``failed``)
    whose disposition is ``to_triage`` first, by score; then the waiting groups the sieve left
    alone (by disposition, then score); then everything else (in progress, triaged). Ties:
    ``last_seen`` newest first, larger count first."""
    epoch = datetime.min.replace(tzinfo=UTC)

    def key(g: GroupRecord) -> tuple[int, int, int, float, int]:
        waiting = g.props.state in OPEN_STATES
        disposition = group_disposition(g)
        rank = 2 if not waiting else 0 if disposition == "to_triage" else 1
        last = (parse_ts(g.props.last_seen) or epoch).timestamp()
        order = DISPOSITIONS.index(disposition) if rank == 1 else 0
        return (rank, order, -group_score(g), -last, -g.props.count)

    return sorted(records, key=key)


def filter_groups(
    records: list[GroupRecord],
    *,
    state: str | None = None,
    verdict: str | None = None,
    disposition: str | None = None,
    limit: int | None = None,
) -> list[GroupRecord]:
    found = [
        g
        for g in records
        if (state is None or g.props.state == state)
        and (verdict is None or g.props.verdict == verdict)
        and (disposition is None or group_disposition(g) == disposition)
    ]
    return found if limit is None else found[:limit]


async def list_groups(
    sessions: SessionFactory,
    operation: Operation,
    *,
    state: str | None = None,
    verdict: str | None = None,
    disposition: str | None = None,
    limit: int | None = None,
) -> list[GroupRecord]:
    """Groups of the operation in :func:`list_order` (the limit applies after ordering)."""
    async with sessions() as session:
        rows = await store.nodes(
            session, graph=Graph.ENV, scope=str(operation.id), kind="alert_group"
        )
    return filter_groups(
        list_order([_record(r) for r in rows]),
        state=state,
        verdict=verdict,
        disposition=disposition,
        limit=limit,
    )


def related_groups(records: list[GroupRecord]) -> dict[uuid.UUID, list[GroupRecord]]:
    """Deterministic relation (not a merge): groups with the same entity that started or last
    fired within :data:`RELATED_SLACK` of each other. Plain window overlap is not enough: a
    rule that fires for days on a host overlaps everything there. Groups without an entity
    (``-``) are never related."""
    by_entity: dict[str, list[GroupRecord]] = {}
    for g in records:
        if g.props.entity != "-" and parse_ts(g.props.first_seen) and parse_ts(g.props.last_seen):
            by_entity.setdefault(g.props.entity, []).append(g)
    out: dict[uuid.UUID, list[GroupRecord]] = {}
    for members in by_entity.values():
        for a in members:
            a_first, a_last = _when(a.props.first_seen), _when(a.props.last_seen)
            near = [
                b
                for b in members
                if b.id != a.id
                and (
                    abs(_when(b.props.first_seen) - a_first) <= RELATED_SLACK
                    or abs(_when(b.props.last_seen) - a_last) <= RELATED_SLACK
                )
            ]
            if near:
                out[a.id] = near
    return out


async def get_group(sessions: SessionFactory, operation: Operation, ref: str) -> GroupRecord:
    """A group by its full id or by a hex prefix of it (4+ characters)."""
    needle = ref.strip().lower().replace("-", "")
    if len(needle) < 4 or any(c not in "0123456789abcdef" for c in needle):
        raise AlertQueueError(f"{ref!r} is not a group id (give 4-32 hex characters)")
    matches = [g for g in await list_groups(sessions, operation) if g.id.hex.startswith(needle)]
    if not matches:
        raise AlertQueueError(f"no alert group {ref!r} in this operation")
    if len(matches) > 1:
        raise AlertQueueError(f"{ref!r} matches {len(matches)} groups; give more characters")
    return matches[0]


def alert_incidents(
    records: list[GroupRecord], cfg: AlertsConfig
) -> list[tuple[Incident, list[GroupRecord]]]:
    """Alert incidents (ADR-026) of ``records`` with the records of their members. Built at read
    time from the stored groups, so it is always consistent with what the list shows."""
    by_key = {g.props.dedup_key(): g for g in records}
    built = build_incidents(
        [g.props for g in records],
        window=timedelta(minutes=cfg.incident_window_minutes),
        max_span=timedelta(minutes=cfg.incident_max_span_minutes),
        max_groups=cfg.incident_max_groups,
        is_recurring=lambda g: sieve.is_recurring(
            g, min_count=cfg.recurring_min_count, min_hours=cfg.recurring_min_hours
        ),
    )
    return [(inc, [by_key[m.dedup_key()] for m in inc.members]) for inc in built]


def incident_summary(incident: Incident) -> dict[str, Any]:
    """The compact form attached to a group and listed by the incidents endpoint."""
    return {
        "id": incident.id,
        "entity": incident.entity,
        "size": len(incident.members),
        "signatures": incident.signatures(),
        "first_seen": incident.first_seen,
        "last_seen": incident.last_seen,
        "disposition": incident.disposition,
        "score": incident.score,
    }


async def get_incident(
    sessions: SessionFactory, operation: Operation, cfg: AlertsConfig, ref: str
) -> tuple[Incident, list[GroupRecord]]:
    """An alert incident by its id or a hex prefix of it (4+ characters)."""
    needle = ref.strip().lower()
    if len(needle) < 4 or any(c not in "0123456789abcdef" for c in needle):
        raise AlertQueueError(f"{ref!r} is not an incident id (give 4-12 hex characters)")
    found = [
        pair
        for pair in alert_incidents(await list_groups(sessions, operation), cfg)
        if pair[0].id.startswith(needle)
    ]
    if not found:
        raise AlertQueueError(f"no alert incident {ref!r} in this operation")
    if len(found) > 1:
        raise AlertQueueError(f"{ref!r} matches {len(found)} incidents; give more characters")
    return found[0]


async def group_views(
    sessions: SessionFactory,
    records: list[GroupRecord],
    *,
    universe: list[GroupRecord] | None = None,
    cfg: AlertsConfig | None = None,
) -> list[dict[str, Any]]:
    """The JSON shape of the API: every prop of the group (``pretriage``, ``hours_active``
    included), plus ``mission`` (id, status), ``incident`` (see :func:`incident_summary`) and
    ``related`` (see :func:`related_groups`; kept for compatibility). Both are computed over
    ``universe`` = every group of the operation, ``records`` when not given."""
    ids = [uuid.UUID(g.props.mission_id) for g in records if g.props.mission_id]
    statuses: dict[str, str] = {}
    if ids:
        async with sessions() as session:
            result = await session.execute(
                select(MissionRow.id, MissionRow.status).where(MissionRow.id.in_(ids))
            )
            statuses = {str(i): s for i, s in result.all()}
    everyone = universe if universe is not None else records
    related = related_groups(everyone)
    summaries: dict[uuid.UUID, dict[str, Any]] = {}
    for incident, members in alert_incidents(everyone, cfg or AlertsConfig()):
        summary = incident_summary(incident)
        for m in members:
            summaries[m.id] = summary
    out: list[dict[str, Any]] = []
    for g in records:
        mid = g.props.mission_id
        out.append(
            {
                "id": str(g.id),
                "ref": g.ref,
                "classification": g.classification,
                "created_at": g.created_at,
                "updated_at": g.updated_at,
                **g.props.model_dump(mode="json"),
                "mission": {"id": mid, "status": statuses[mid]} if mid in statuses else None,
                "incident": summaries.get(g.id),
                "assessment": None,
                "review": None,
                "related": [
                    {
                        "id": str(r.id),
                        "ref": r.ref,
                        "signature": r.props.signature,
                        "severity": r.props.severity,
                        "state": r.props.state,
                        "verdict": r.props.verdict,
                    }
                    for r in related.get(g.id, [])
                ],
            }
        )
    return out


async def attach_outcomes(deps: Deps, operation: Operation, views: list[dict[str, Any]]) -> None:
    """The second axis of a verdict (ADR-023, ADR-026), computed now and never stored: each
    triaged group view gets ``assessment`` (``malicious`` | ``explained`` | ``unassessed`` from
    its mission's supported hypotheses; null when none is supported) and ``review`` (the
    analyst's review of the incident of the mission's findings, ``confirmed`` first; null when
    nobody reviewed). Best effort: a failure leaves both null."""
    missions = {v["mission_id"] for v in views if v.get("mission_id") and v.get("verdict")}
    if not missions:
        return
    from ogar.dco.incidents import load_environment_incidents

    try:
        env = await load_environment_incidents(deps, operation, context=False)
    except Exception:
        log.warning("incident lookup for the alert list failed", exc_info=True)
        env = None
    found: dict[str, tuple[str | None, dict[str, Any] | None]] = {}
    for mission in sorted(missions):
        try:
            snapshot = await deps.hunt.snapshot(uuid.UUID(mission))
            judged = await assess(
                deps.knowledge,
                deps.reviews,
                operation.environment,
                hypotheses=[(str(h.id), h.props) for h in snapshot.of("hypothesis")],
                findings=[(str(f.id), f.props) for f in snapshot.of("finding")],
            )
            kinds = {
                a.assessment
                for h in snapshot.of("hypothesis")
                if h.props.get("status") == "supported"
                and (a := judged.hypotheses[str(h.id)]).assessment is not None
            }
            assessment = (
                None
                if not kinds
                else "malicious"
                if "malicious" in kinds
                else "explained"
                if kinds == {"explained"}
                else "unassessed"
            )
            reviews: list[dict[str, Any]] = []
            if env is not None:
                for f in snapshot.of("finding"):
                    group = env.by_finding.get(str(f.id))
                    if group is not None and group.review is not None:
                        reviews.append(group.review)
            confirmed = [r for r in reviews if r.get("verdict") == "confirmed"]
            pool = confirmed or reviews
            latest = max(pool, key=lambda r: str(r.get("created_at") or "")) if pool else None
            review = (
                {
                    k: latest.get(k)
                    for k in ("verdict", "reason", "reviewer", "created_at", "finding_id")
                }
                if latest
                else None
            )
            found[mission] = (assessment, review)
        except Exception:
            log.warning("assessment of mission %s failed", mission, exc_info=True)
    for v in views:
        if v.get("mission_id") in found and v.get("verdict"):
            v["assessment"], v["review"] = found[v["mission_id"]]


# ------------------------------------------------------------------ sync


@dataclass
class _Seen:
    """What the queries said about one group, merged over their rows."""

    signature: str
    kind: AlertGroupKind
    entity: str
    entity_kind: str
    first_seen: str
    last_seen: str
    severity: str = UNKNOWN
    techniques: set[str] | None = None
    ledger_id: str = ""
    #: documents per (host, address, severity) partition: rows split by technique repeat
    #: the same documents, so a partition counts once (its largest row)
    parts: dict[tuple[str, str, str], int] | None = None
    #: distinct active hours (the separate hours query); ``None`` when it did not answer
    hours: int | None = None

    @property
    def count(self) -> int:
        return sum((self.parts or {}).values())


def _entity(host: Any, address: Any) -> tuple[str, str]:
    if host not in (None, ""):
        return str(host), "host"
    if address not in (None, ""):
        return str(address), "ip"
    return "-", "none"


def _sync_where(kind: AlertGroupKind, field: str, known: dict[str, Any]) -> str:
    where = f"{field} IS NOT NULL"
    if kind == "log_rule":  # alerts that already have a better-named signature field
        where += "".join(
            f" AND {other} IS NULL"
            for other in ("kibana.alert.rule.name", "suricata.eve.alert.signature")
            if other in known
        )
    return where


def _sync_query(targets: list[str], field: str, known: dict[str, Any]) -> str:
    """The grouped query of one signature field and its BY columns over ``targets`` (the whole
    scope: detection-engine alerts live in the alert index, sensor and log-rule alerts in the
    event indices)."""
    kind = KIND_OF[field]
    by = [field]
    by += [f for f in ("host.name",) if f in known]
    if kind != "detection_engine" and "source.ip" in known:
        by.append("source.ip")
    if kind == "detection_engine":
        by += [f for f in (KIBANA_SEVERITY, KIBANA_TECHNIQUE) if f in known]
    return (
        f"FROM {', '.join(targets)} | WHERE {_sync_where(kind, field, known)} "
        "| STATS count = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) "
        f"BY {', '.join(by)} | SORT count DESC | LIMIT {SYNC_ROW_LIMIT}"
    )


def _hours_query(targets: list[str], field: str, known: dict[str, Any]) -> str:
    """Per (signature, entity): the number of distinct hours of the window with an alert
    (ADR-026, the ``recurring`` rule). A separate query on purpose: one row per group, not one
    per technique or hour, and a SIEM that cannot bucket time (or a backend without ``EVAL`` /
    ``COUNT_DISTINCT``) costs only the ``recurring`` rule, never the sync itself."""
    kind = KIND_OF[field]
    by = [field]
    by += [f for f in ("host.name",) if f in known]
    if kind != "detection_engine" and "source.ip" in known:
        by.append("source.ip")
    return (
        f"FROM {', '.join(targets)} | WHERE {_sync_where(kind, field, known)} "
        "| EVAL hour = DATE_TRUNC(1 hour, @timestamp) "
        f"| STATS hours = COUNT_DISTINCT(hour) BY {', '.join(by)} | LIMIT {SYNC_ROW_LIMIT}"
    )


async def _read_groups(
    deps: Deps, operation: Operation, actor: Actor, result: SyncResult
) -> dict[str, _Seen]:
    fields = await alert_fields(deps.query, operation)
    if not fields:
        raise AlertError("no alert signature field found in scope (looked for rule.name etc.)")
    known = await deps.query.fields_for(operation, include_alerts=True)
    targets = deps.query.targets_for(operation, include_alerts=True)
    ctx = QueryContext(operation=operation, actor=actor)
    seen: dict[str, _Seen] = {}
    for field in fields:
        text = _sync_query(targets, field, known)
        outcome = await deps.query.run(ctx, language=QueryLanguage.ESQL, text=text, analytic=True)
        result.queries += 1
        result.ledger_ids.append(str(outcome.ledger_id)[:8])
        if not outcome.ok or outcome.evidence_ref is None:
            result.errors.append(f"{field}: {outcome.reason or 'alert query failed'}"[:300])
            continue
        kind = KIND_OF[field]
        columns, rows = deps.query.load_rows(outcome.evidence_ref)
        for raw in rows:
            row = dict(zip(columns, raw, strict=False))
            signature = str(_cell(row, field) or "").strip()
            first, last = _iso(row.get("first_seen")), _iso(row.get("last_seen"))
            if not signature or first is None or last is None:
                continue
            entity, entity_kind = _entity(row.get("host.name"), row.get("source.ip"))
            key = alert_group_key(kind, signature, entity)
            group = seen.get(key)
            if group is None:
                group = seen[key] = _Seen(
                    signature=signature,
                    kind=kind,
                    entity=entity,
                    entity_kind=entity_kind,
                    first_seen=first,
                    last_seen=last,
                    techniques=set(),
                    ledger_id=str(outcome.ledger_id),
                    parts={},
                )
            assert group.parts is not None and group.techniques is not None
            group.first_seen = min(group.first_seen, first, key=_when)
            group.last_seen = max(group.last_seen, last, key=_when)
            part = (
                str(row.get("host.name") or ""),
                str(row.get("source.ip") or ""),
                _severity(_cell(row, KIBANA_SEVERITY)),
            )
            group.parts[part] = max(group.parts.get(part, 0), int(row.get("count") or 0))
            sev = part[2]
            if SEVERITY_ORDER[sev] < SEVERITY_ORDER[group.severity]:
                group.severity = sev
            technique = _cell(row, KIBANA_TECHNIQUE)
            if technique:
                group.techniques.add(str(technique))
    if not seen and result.errors and result.queries == len(result.errors):
        raise AlertError(result.errors[0])
    await _read_hours(deps, result, fields, known, targets, ctx, seen)
    return seen


async def _read_hours(
    deps: Deps,
    result: SyncResult,
    fields: list[str],
    known: dict[str, Any],
    targets: list[str],
    ctx: QueryContext,
    seen: dict[str, _Seen],
) -> None:
    """Fill ``_Seen.hours`` from the hours query of each field; a failure is a warning."""
    for field in fields:
        outcome = await deps.query.run(
            ctx,
            language=QueryLanguage.ESQL,
            text=_hours_query(targets, field, known),
            analytic=True,
        )
        result.hours_queries += 1
        result.ledger_ids.append(str(outcome.ledger_id)[:8])
        if not outcome.ok or outcome.evidence_ref is None:
            result.warnings.append(
                f"{field}: active hours not counted ({outcome.reason or 'query failed'}); "
                "no group of this field can be 'recurring'"[:300]
            )
            continue
        kind = KIND_OF[field]
        columns, rows = deps.query.load_rows(outcome.evidence_ref)
        for raw in rows:
            row = dict(zip(columns, raw, strict=False))
            signature = str(_cell(row, field) or "").strip()
            entity, _ = _entity(row.get("host.name"), row.get("source.ip"))
            group = seen.get(alert_group_key(kind, signature, entity))
            hours = row.get("hours")
            if group is not None and isinstance(hours, int | float):
                group.hours = max(group.hours or 0, int(hours))


async def _valid_techniques(deps: Deps, wanted: set[str]) -> dict[str, str]:
    """Technique ids the local ATT&CK bundle knows (anti-hallucination applies to rules too)."""
    out: dict[str, str] = {}
    if not wanted:
        return out
    async with deps.sessions() as session:
        for tid in sorted(wanted):
            if await validate_technique_id(session, tid) is TechniqueStatus.VALID:
                out[tid] = tid.strip().upper()
    return out


async def _inheritable(session: Any, operation: Operation) -> dict[str, tuple[AlertGroup, str]]:
    """Triaged groups of the *other* operations of this environment, by dedup key, with the
    name of the operation: per key the most recently triaged one."""
    others = (
        await session.execute(
            select(OperationRow.id, OperationRow.name).where(
                OperationRow.environment == operation.environment,
                OperationRow.id != operation.id,
            )
        )
    ).all()
    best: dict[str, tuple[AlertGroup, str]] = {}
    epoch = datetime.min.replace(tzinfo=UTC)
    for op_id, op_name in others:
        for row in await store.nodes(
            session, graph=Graph.ENV, scope=str(op_id), kind="alert_group"
        ):
            props = AlertGroup.model_validate(row.props)
            if props.state != "triaged" or props.verdict is None:
                continue
            have = best.get(row.dedup_key)
            if have is None or (parse_ts(props.triaged_at) or epoch) > (
                parse_ts(have[0].triaged_at) or epoch
            ):
                best[row.dedup_key] = (props, op_name)
    return best


def _inherit(found: AlertGroup, source: AlertGroup, op_name: str) -> AlertGroup | None:
    """``found`` with the verdict of ``source`` when no alert is newer than that verdict."""
    covered = parse_ts(source.triaged_last_seen)
    if source.verdict is None or covered is None:
        return None
    if covered < (parse_ts(found.last_seen) or covered):
        return None  # newer alerts since that verdict: normal triage
    origin = source.inherited_from or {
        "operation": op_name,
        "mission_id": source.mission_id,
        "triaged_at": source.triaged_at,
    }
    return found.model_copy(
        update={
            "state": "triaged",
            "verdict": source.verdict,
            "verdict_reason": source.verdict_reason,
            "triaged_at": source.triaged_at,
            "triaged_last_seen": found.last_seen,
            "inherited_from": origin,
        }
    )


async def _tactics_of(deps: Deps, techniques: set[str]) -> dict[str, list[str]]:
    """Tactics (short names) of each technique, from the local ATT&CK bundle."""
    out: dict[str, list[str]] = {}
    if not techniques:
        return out
    async with deps.sessions() as session:
        for tid in sorted(techniques):
            node = await store.find_node(
                session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="technique", dedup_key=tid
            )
            if node is not None:
                out[tid] = [str(t) for t in node.props.get("tactics") or []]
    return out


@dataclass
class _ReviewedIncident:
    hosts: set[str]
    first: datetime
    last: datetime
    verdict: str
    reviewer: str


async def _reviewed_incidents(
    deps: Deps, operation: Operation
) -> tuple[list[_ReviewedIncident], dict[str, str]]:
    """Hunt-finding incidents (ADR-025) of the environment that an analyst reviewed, with the
    host alias map. Best effort: a failure means no incident counts as known."""
    from ogar.dco.incidents import host_aliases, load_environment_incidents

    try:
        env = await load_environment_incidents(deps, operation, context=False)
        alias = await host_aliases(deps, operation.environment)
    except Exception:
        log.warning("incident lookup for the first sieve failed", exc_info=True)
        return [], {}
    out: list[_ReviewedIncident] = []
    for group in env.groups:
        review = group.review
        if review is None or not group.first_seen or not group.hosts:
            continue
        out.append(
            _ReviewedIncident(
                hosts=set(group.hosts),
                first=_when(group.first_seen),
                last=_when(group.last_seen or group.first_seen),
                verdict=str(review.get("verdict") or ""),
                reviewer=str(review.get("reviewer") or "?"),
            )
        )
    return out, alias


def _canonical_host(entity: str, alias: dict[str, str]) -> str:
    key = parse_ip(entity) or normalise_host(entity)
    return alias.get(key, key)


def _utc_dt(value: str) -> datetime:
    return _utc(_when(value))


async def _pretriage(
    deps: Deps, operation: Operation, groups: dict[str, AlertGroup], now: datetime
) -> dict[str, tuple[Pretriage, str]]:
    """The first sieve (ADR-026) and the incident id of every group, by dedup key. Rules, first
    match wins: ``emulation`` (an executed OGAR emulation ran on the host around the group's
    alerts), ``known_incident`` (the group's incident already has a verdict, or an analyst
    reviewed a hunt incident on the host in the same window), ``expected`` (an active fact lists
    EVERY technique of the rule on that entity), ``recurring`` (many alerts over many hours),
    else ``to_triage``. Nothing here asks a model."""
    cfg = deps.settings.alerts
    incidents = build_incidents(
        list(groups.values()),
        window=timedelta(minutes=cfg.incident_window_minutes),
        max_span=timedelta(minutes=cfg.incident_max_span_minutes),
        max_groups=cfg.incident_max_groups,
        is_recurring=lambda g: sieve.is_recurring(
            g, min_count=cfg.recurring_min_count, min_hours=cfg.recurring_min_hours
        ),
    )
    incident_of = {m.dedup_key(): inc for inc in incidents for m in inc.members}
    tactics = await _tactics_of(deps, {t for g in groups.values() for t in g.technique_ids})
    env = operation.environment
    runs = await groups_emulation_context(
        deps,
        env,
        [(k, g.entity, _utc_dt(g.first_seen), _utc_dt(g.last_seen)) for k, g in groups.items()],
    )
    reviewed, alias = await _reviewed_incidents(deps, operation)
    facts: dict[str, list[Any]] = {}
    out: dict[str, tuple[Pretriage, str]] = {}
    for key, g in groups.items():
        evidence = sieve.Evidence(tactics_of=tactics)
        if key in runs:
            run = runs[key][0]
            evidence.emulation = PretriageReason(
                code="emulation",
                text=(
                    f"OGAR emulation action {run.action_id[:8]} ({run.technique_id or '?'} "
                    f"'{run.test_name or '?'}') ran on {run.host} "
                    f"{run.started_at} .. {run.finished_at}"
                ),
                params={
                    "action": run.action_id[:8],
                    "technique": run.technique_id or "?",
                    "test": run.test_name or "?",
                    "host": run.host,
                    "started": run.started_at,
                    "finished": run.finished_at,
                },
            )
        if g.state != "triaged":
            evidence.known_incident = _known_incident(g, incident_of[key], reviewed, alias)
        if g.entity != "-":
            if g.entity not in facts:
                try:
                    facts[g.entity] = await deps.knowledge.facts_for(env, [g.entity], at=now)
                except Exception:
                    log.warning("fact lookup for %s failed", g.entity, exc_info=True)
                    facts[g.entity] = []
            matched = facts[g.entity]
            refs = explaining_facts(g.technique_ids, matched)
            if refs:
                fact = next(f for f in matched if f.fact_id == refs[0])
                evidence.expected = PretriageReason(
                    code="expected",
                    text=(
                        f"active fact {fact.fact_id} by {fact.author} explains every technique "
                        f"of the rule ({', '.join(g.technique_ids)}) on {g.entity}"
                    ),
                    params={
                        "fact": fact.fact_id,
                        "author": fact.author,
                        "techniques": ", ".join(g.technique_ids),
                        "entity": g.entity,
                    },
                )
        out[key] = (
            sieve.classify(
                g,
                evidence,
                now,
                recurring_min_count=cfg.recurring_min_count,
                recurring_min_hours=cfg.recurring_min_hours,
            ),
            incident_of[key].id,
        )
    return out


def _known_incident(
    group: AlertGroup,
    incident: Incident,
    reviewed: list[_ReviewedIncident],
    alias: dict[str, str],
) -> PretriageReason | None:
    for other in incident.members:
        if other is not group and other.state == "triaged" and other.verdict is not None:
            label = VERDICT_LABEL[other.verdict]
            return PretriageReason(
                code="known_incident",
                text=f"same alert incident as '{other.signature}', which already has a verdict "
                f"({label})",
                params={
                    "signature": other.signature,
                    "verdict": label,
                    "verdict_code": other.verdict,
                },
            )
    if group.entity == "-":
        return None
    host = _canonical_host(group.entity, alias)
    first, last = _utc_dt(group.first_seen), _utc_dt(group.last_seen)
    for item in reviewed:
        if host in item.hosts and item.first <= last and first <= item.last:
            return PretriageReason(
                code="known_incident_review",
                text=f"a hunt incident on {group.entity} in the same window was reviewed "
                f"'{item.verdict}' by {item.reviewer}",
                params={"entity": group.entity, "verdict": item.verdict, "reviewer": item.reviewer},
            )
    return None


async def _sync(deps: Deps, operation: Operation, actor: Actor, now: datetime) -> SyncResult:
    result = SyncResult()
    # a run that died hard (kill -9) leaves "triaging" behind; we hold the queue, so no one is
    # triaging: those groups (and their missions) failed
    await _recover_stale(deps, operation, now)
    seen = await _read_groups(deps, operation, actor, result)
    valid = await _valid_techniques(
        deps, {t for g in seen.values() for t in (g.techniques or set())}
    )
    cooldown = timedelta(hours=deps.settings.alerts.retriage_hours)
    scope = str(operation.id)
    async with deps.sessions() as session:
        existing = {
            r.dedup_key: AlertGroup.model_validate(r.props)
            for r in await store.nodes(session, graph=Graph.ENV, scope=scope, kind="alert_group")
        }
        donors = await _inheritable(session, operation) if len(existing) < len(seen) else {}
    finals: dict[str, AlertGroup] = dict(existing)
    for key, found in seen.items():
        techniques = sorted({valid[t] for t in (found.techniques or set()) if t in valid})
        old = existing.get(key)
        if old is None:
            fresh_group = AlertGroup(
                signature=found.signature,
                kind=found.kind,
                entity=found.entity,
                entity_kind=found.entity_kind,
                count=found.count,
                first_seen=found.first_seen,
                last_seen=found.last_seen,
                severity=found.severity,
                technique_ids=techniques,
                hours_active=found.hours,
                ledger_id=found.ledger_id,
            )
            donor = donors.get(key)
            inherited = _inherit(fresh_group, *donor) if donor else None
            if inherited is not None:
                result.inherited += 1
            finals[key] = inherited or fresh_group
            result.new += 1
            continue
        update: dict[str, Any] = {
            "count": found.count,
            "first_seen": found.first_seen,
            "last_seen": found.last_seen,
            "severity": found.severity,
            "technique_ids": techniques,
            "ledger_id": found.ledger_id,
        }
        if found.hours is not None:
            update["hours_active"] = found.hours
        reopen = False
        if old.state in ("triaged", "failed"):
            cooled = (
                parse_ts(old.triaged_at) is None
                or now - (parse_ts(old.triaged_at) or now) >= cooldown
            )
            newer = (parse_ts(found.last_seen) or now) > (
                parse_ts(old.triaged_last_seen) or datetime.min.replace(tzinfo=UTC)
            )
            # a failed triage is retried after the cooldown; a finished one needs news
            reopen = cooled and (newer or old.state == "failed")
        if reopen:
            update["state"] = "new"
            update["inherited_from"] = None  # news since: the inherited verdict is void
        fresh = old.model_copy(update=update)
        # every sync writes new ledger rows: that alone is not a change worth rewriting
        if fresh.model_copy(update={"ledger_id": old.ledger_id}) != old:
            if reopen:
                result.reopened += 1
            else:
                result.updated += 1
        finals[key] = fresh
    sieved = await _pretriage(deps, operation, finals, now)
    changed: list[AlertGroup] = []
    for key, group in finals.items():
        pre, incident = sieved[key]
        old_pre = (existing.get(key) or group).pretriage
        if old_pre is not None and old_pre.model_copy(update={"computed_at": ""}) == pre.model_copy(
            update={"computed_at": ""}
        ):
            pre = old_pre  # nothing changed: keep the time it was first computed
        final = group.model_copy(update={"pretriage": pre, "incident_id": incident})
        old = existing.get(key)
        if old is not None and final.model_copy(update={"ledger_id": old.ledger_id}) == old:
            continue
        changed.append(final)
    result.groups = len(seen)
    result.incidents = len({inc for _, inc in sieved.values()})
    for pre, _ in sieved.values():
        result.dispositions[pre.disposition] = result.dispositions.get(pre.disposition, 0) + 1
    async with deps.sessions() as session, session.begin():
        if changed:
            await store.upsert_nodes(
                session,
                graph=Graph.ENV,
                scope=scope,
                kind="alert_group",
                items=changed,
                classification=operation.classification,
                actor=actor,
            )
        audit.record(
            session,
            actor=actor,
            action="alerts.sync",
            outcome="ok" if not result.errors else "partial",
            object_ref=f"operation:{operation.id}",
            operation_id=operation.id,
            detail=result.model_dump(mode="json", exclude={"busy"}),
        )
    return result


async def sync(
    deps: Deps, operation: Operation, actor: Actor, *, now: datetime | None = None
) -> SyncResult:
    """Read the alerts of the operation window and upsert one group per (signature, host).

    At most one query per signature field present in scope (three at most), all through the
    query guard. A ``triaged`` group whose alerts kept coming goes back to ``new`` only when
    ``last_seen`` is newer than when it was triaged AND ``alerts.retriage_hours`` have passed.
    Not on an archived operation."""
    operation.require_writable()
    try:
        async with queue_lease(deps.sessions, operation.id):
            return await _sync(deps, operation, actor, now or datetime.now(UTC))
    except QueueBusyError:
        return SyncResult(busy=True)


# ------------------------------------------------------------------ verdict


def decide(
    hypotheses: list[dict[str, Any]], *, forced_close: bool = False, errors: list[str] | None = None
) -> tuple[AlertVerdict, str]:
    """Verdict of a closed mission, by code (ADR-022, ADR-023).

    A supported hypothesis means real activity: ``true_positive``, unless every supported
    hypothesis carries ``assessment == "explained"`` (set by the caller from
    ``ogar.knowledge.assessment``), then ``explained`` - real and expected. All hypotheses
    refuted: ``false_positive``. Anything else is for a human."""
    errors = errors or []

    def reason(h: dict[str, Any]) -> str:
        return _cut(
            str(h.get("conclusion_reason") or "no conclusion reason recorded"), MAX_REASON_CHARS
        )

    supported = [h for h in hypotheses if h.get("status") == "supported"]
    if supported:
        open_ones = [h for h in supported if h.get("assessment") != "explained"]
        if not open_ones:
            return "explained", reason(supported[0])
        return "true_positive", reason(open_ones[0])
    if (
        hypotheses
        and all(h.get("status") == "refuted" for h in hypotheses)
        and not forced_close
        and not errors
    ):
        return "false_positive", reason(hypotheses[0])
    undecided = [h for h in hypotheses if h.get("status") != "refuted"]
    if undecided and undecided[0].get("conclusion_reason"):
        return "needs_review", reason(undecided[0])
    if errors:
        return "needs_review", _cut(errors[0], MAX_REASON_CHARS)
    if forced_close:
        return "needs_review", "the mission was closed by the engine before it concluded"
    return "needs_review", "no hypothesis was supported or refuted by the evidence"


# ------------------------------------------------------------------ triage


async def _patch(deps: Deps, group_id: uuid.UUID, **changes: Any) -> AlertGroup:
    async with deps.sessions() as session, session.begin():
        row = await store.get_node(session, group_id)
        if row is None:
            raise AlertQueueError(f"alert group {group_id} disappeared")
        props = AlertGroup.model_validate(row.props).model_copy(update=changes)
        await store.set_props(session, row, props)
    return props


async def _audit(
    deps: Deps,
    operation: Operation,
    actor: Actor,
    action: str,
    outcome: str,
    group_id: uuid.UUID,
    detail: dict[str, Any],
) -> None:
    async with deps.sessions() as session, session.begin():
        audit.record(
            session,
            actor=actor,
            action=action,
            outcome=outcome,
            object_ref=f"alert_group:{group_id}",
            operation_id=operation.id,
            detail=detail,
        )


def _outcome(group_id: uuid.UUID, props: AlertGroup) -> GroupOutcome:
    return GroupOutcome(
        group=str(group_id),
        ref=short(group_id),
        signature=props.signature,
        entity=props.entity,
        state=props.state,
        verdict=props.verdict,
        verdict_reason=props.verdict_reason,
        mission_id=props.mission_id,
        error=props.error,
    )


async def _related_note(
    deps: Deps, operation: Operation, group_id: uuid.UUID, now: datetime
) -> str:
    """Mission input text for a related group (same host, overlapping window) that was triaged
    ``true_positive`` ("event confirmed") within ``alerts.retriage_hours``; empty when there is
    none. The verdict is never copied: the triage only gets the fact and can be short."""
    records = await list_groups(deps.sessions, operation)
    near = related_groups(records).get(group_id, [])
    since = now - timedelta(hours=deps.settings.alerts.retriage_hours)
    hits = [
        g
        for g in near
        if g.props.state == "triaged"
        and g.props.verdict == "true_positive"
        and (at := parse_ts(g.props.triaged_at)) is not None
        and at >= since
    ]
    if not hits:
        return ""
    hit = max(hits, key=lambda g: parse_ts(g.props.triaged_at) or datetime.min.replace(tzinfo=UTC))
    mission = hit.props.mission_id or (hit.props.inherited_from or {}).get("mission_id") or "?"
    reason = _cut(hit.props.verdict_reason or "no reason recorded", 300)
    return (
        f"\n\nRelated alert group {hit.props.signature} on the same host and time window was "
        f"triaged as '{VERDICT_LABEL['true_positive']}' in mission {mission}: {reason}"
    )


async def _same_incident_suffix(deps: Deps, operation: Operation, mission_id: uuid.UUID) -> str:
    """Suffix "same incident as finding <ref> in mission <id>" when a finding of this triage
    belongs to an incident that an analyst already rated or that a hunt found. Read time and
    best effort: it only annotates the reason, the verdict is not touched."""
    from ogar.dco.incidents import load_environment_incidents

    try:
        env = await load_environment_incidents(deps, operation, context=False)
        for member in env.members.values():
            if member.mission_id != str(mission_id):
                continue
            group = env.by_finding.get(member.id)
            for other in group.findings if group else []:
                if other["mission_id"] == member.mission_id:
                    continue
                if other["review"] or env.members[other["id"]].mission_kind != "alert":
                    return (
                        f" — same incident as finding {other['ref']} "
                        f"in mission {str(other['mission_id']).replace('-', '')[:8]}"
                    )
    except Exception:
        log.exception("incident lookup for the verdict reason failed")
    return ""


def _incident_techniques(groups: list[AlertGroup], tactics: dict[str, list[str]]) -> list[str]:
    """The union of the rule techniques of an incident's groups, highest-weight tactics first,
    at most :data:`INCIDENT_TECHNIQUES` (what the intake looks up and the hypothesis carries)."""
    union = {t for g in groups for t in g.technique_ids}
    ranked = sorted(union, key=lambda t: (-sieve.technique_weight(t, tactics), t))
    return ranked[:INCIDENT_TECHNIQUES]


def _member_order(groups: list[AlertGroup]) -> list[AlertGroup]:
    def score(g: AlertGroup) -> int:
        return g.pretriage.score if g.pretriage else sieve.severity_weight(g.severity)

    return sorted(groups, key=lambda g: (-score(g), -g.count, g.signature))


async def _mission_text(
    deps: Deps, operation: Operation, groups: list[AlertGroup], group_id: uuid.UUID, now: datetime
) -> tuple[str, str]:
    """``(title, input text)`` of the triage mission over ``groups``: one group keeps the
    per-group facts of ADR-022, several (an alert incident) get the incident input of ADR-026."""
    if len(groups) == 1:
        group = groups[0]
        text = await alert_mission_input(
            deps.query,
            operation,
            group.signature,
            entity=group.entity,
            entity_kind=group.entity_kind,
            signature_field=FIELD_OF[group.kind],
        )
        text += await _related_note(deps, operation, group_id, now)
        return f"Alert: {group.signature} @ {group.entity}", text
    ranked = _member_order(groups)
    tactics = await _tactics_of(deps, {t for g in groups for t in g.technique_ids})
    techniques = _incident_techniques(groups, tactics)
    shown = ranked[:SIGNATURES_SHOWN]
    first = ranked[0]
    text = await alert_incident_input(
        deps.query,
        operation,
        entity=first.entity,
        entity_kind=first.entity_kind,
        groups=[
            IncidentGroupInfo(
                signature=g.signature,
                signature_field=FIELD_OF[g.kind],
                count=g.count,
                severity=g.severity,
                techniques=[t for t in g.technique_ids if t in techniques],
            )
            for g in shown
        ],
        techniques=techniques,
        first_seen=min((g.first_seen for g in groups), key=_when),
        last_seen=max((g.last_seen for g in groups), key=_when),
    )
    title = f"Alert incident: {first.signature} (+{len(groups) - 1}) @ {first.entity}"
    return title[:120], text


async def _triage_members(
    deps: Deps,
    operation: Operation,
    group_ids: list[uuid.UUID],
    actor: Actor,
    now: datetime | None,
) -> list[GroupOutcome]:
    """Run ONE mission over ``group_ids`` (one group, or the members of an alert incident) and
    write its verdict to every one of them; the caller holds the queue lease."""
    async with deps.sessions() as session:
        rows = [await store.get_node(session, gid) for gid in group_ids]
    groups: list[AlertGroup] = []
    for gid, row in zip(group_ids, rows, strict=True):
        if row is None:
            raise AlertQueueError(f"alert group {gid} not found")
        groups.append(AlertGroup.model_validate(row.props))
    clock = now or datetime.now(UTC)
    stamp = clock.isoformat()
    incident = groups[0].incident_id if len(groups) > 1 else None
    mission_id: uuid.UUID | None = None
    props: list[AlertGroup] = []
    try:
        title, text = await _mission_text(deps, operation, groups, group_ids[0], clock)
        mission = await deps.hunt.create_mission(
            operation, title=title, input_text=text, input_kind="alert", actor=actor
        )
        mission_id = mission.id
        for gid, group in zip(group_ids, groups, strict=True):
            # marked before the work starts: a crash leaves a trace, never an unmarked mission
            await _patch(
                deps,
                gid,
                state="triaging",
                mission_id=str(mission_id),
                error=None,
                inherited_from=None,
            )
            await _audit(
                deps,
                operation,
                actor,
                "alerts.triage.start",
                "started",
                gid,
                {
                    "mission": str(mission_id),
                    "signature": group.signature,
                    "entity": group.entity,
                    **({"incident": incident} if incident else {}),
                },
            )
        async with deps.mission_gate.slot(deps.hunt, mission_id):
            await roles.run_intake(deps, operation, mission_id)
            run: MissionRun = await run_mission(deps, operation, mission_id)
            await build_report(deps, operation, mission_id)
        snapshot = await deps.hunt.snapshot(mission_id)
        judged = await assess(
            deps.knowledge,
            deps.reviews,
            operation.environment,
            hypotheses=[(str(h.id), h.props) for h in snapshot.of("hypothesis")],
            findings=[(str(f.id), f.props) for f in snapshot.of("finding")],
        )
        hypotheses = [
            {**h.props, "assessment": judged.hypotheses[str(h.id)].assessment}
            for h in snapshot.of("hypothesis")
        ]
        verdict, reason = decide(hypotheses, forced_close=run.forced_close, errors=run.errors)
        reason += await _same_incident_suffix(deps, operation, mission_id)
        for gid, group in zip(group_ids, groups, strict=True):
            props.append(
                await _patch(
                    deps,
                    gid,
                    state="triaged",
                    verdict=verdict,
                    verdict_reason=reason,
                    triaged_at=stamp,
                    triaged_last_seen=group.last_seen,
                    error=None,
                )
            )
            await _audit(
                deps,
                operation,
                actor,
                "alerts.triage.finish",
                "ok",
                gid,
                {
                    "mission": str(mission_id),
                    "verdict": verdict,
                    **({"incident": incident} if incident else {}),
                },
            )
    except BaseException as exc:
        interrupted = isinstance(exc, asyncio.CancelledError)
        if not interrupted and not isinstance(exc, Exception):
            raise
        if not interrupted:
            log.exception("alert groups %s: triage failed", [short(g) for g in group_ids])
        message = _cut(
            "interrupted" if interrupted else f"{type(exc).__name__}: {exc}", MAX_ERROR_CHARS
        )

        async def fail() -> list[AlertGroup]:
            if mission_id is not None:
                with suppress(Exception):
                    await deps.hunt.set_status(mission_id, "failed")
            failed_props: list[AlertGroup] = []
            for gid, group in zip(group_ids, groups, strict=True):
                failed_props.append(
                    await _patch(
                        deps,
                        gid,
                        state="failed",
                        error=message,
                        triaged_at=stamp,
                        triaged_last_seen=group.last_seen,
                        **({"mission_id": str(mission_id)} if mission_id else {}),
                    )
                )
                await _audit(
                    deps,
                    operation,
                    actor,
                    "alerts.triage.finish",
                    "failed",
                    gid,
                    {"mission": str(mission_id) if mission_id else None, "error": message},
                )
            return failed_props

        failed = await asyncio.shield(fail()) if interrupted else await fail()
        if interrupted:
            raise
        return [_outcome(gid, p) for gid, p in zip(group_ids, failed, strict=True)]
    return [_outcome(gid, p) for gid, p in zip(group_ids, props, strict=True)]


def _incident_outcome(
    incident: str, entity: str, signatures: list[str], outcomes: list[GroupOutcome]
) -> IncidentOutcome:
    first = outcomes[0]
    return IncidentOutcome(
        incident=incident,
        size=len(outcomes),
        entity=entity,
        signatures=signatures,
        groups=[o.ref for o in outcomes],
        mission_id=first.mission_id,
        state=first.state,
        verdict=first.verdict,
        verdict_reason=first.verdict_reason,
        error=first.error,
    )


async def triage_group(
    deps: Deps,
    operation: Operation,
    group: GroupRecord | uuid.UUID,
    actor: Actor,
    *,
    now: datetime | None = None,
) -> GroupOutcome:
    """Run the mission engine on ONE group, whatever its disposition (a human, by hand). Takes
    the queue lease for its duration: raises ``QueueBusyError`` when another run holds it. The
    mission is created and the group marked ``triaging`` before any work; a crash marks it
    ``failed``."""
    operation.require_writable()
    group_id = group if isinstance(group, uuid.UUID) else group.id
    async with queue_lease(deps.sessions, operation.id):
        await _recover_stale(deps, operation, now or datetime.now(UTC))
        return (await _triage_members(deps, operation, [group_id], actor, now))[0]


async def triage_one(
    deps: Deps, operation: Operation, ref: str, actor: Actor, *, now: datetime | None = None
) -> QueueRun:
    """:func:`triage_group` for a group named by id prefix, as a :class:`QueueRun`."""
    record = await get_group(deps.sessions, operation, ref)
    try:
        outcome = await triage_group(deps, operation, record, actor, now=now)
    except QueueBusyError:
        return QueueRun(busy=True)
    cfg = deps.settings.alerts
    used = await _day_used(deps, operation, now or datetime.now(UTC))
    return QueueRun(triaged=[outcome], day_used=used, day_max=cfg.max_per_day)


async def triage_incident(
    deps: Deps, operation: Operation, ref: str, actor: Actor, *, now: datetime | None = None
) -> QueueRun:
    """Triage the whole alert incident named by ``ref`` (id or prefix) with ONE mission, by
    hand: whatever the disposition of its groups and whether or not some already have a
    verdict (they are judged again together). Outside the queue's budgets, but it counts."""
    operation.require_writable()
    cfg = deps.settings.alerts
    clock = now or datetime.now(UTC)
    try:
        async with queue_lease(deps.sessions, operation.id):
            await _recover_stale(deps, operation, clock)
            incident, records = await get_incident(deps.sessions, operation, cfg, ref)
            members = [r for r in records if r.props.state != "triaging"]
            if not members:
                raise AlertQueueError(f"alert incident {incident.id} is already being triaged")
            outcomes = await _triage_members(
                deps, operation, [r.id for r in members_in_order(members)], actor, now
            )
            done = _incident_outcome(incident.id, incident.entity, incident.signatures(), outcomes)
    except QueueBusyError:
        return QueueRun(busy=True)
    used = await _day_used(deps, operation, clock)
    return QueueRun(triaged=outcomes, incidents=[done], day_used=used, day_max=cfg.max_per_day)


def members_in_order(records: list[GroupRecord]) -> list[GroupRecord]:
    ranked = {g.props.dedup_key(): g for g in records}
    order = _member_order([g.props for g in records])
    return [ranked[g.dedup_key()] for g in order]


async def _recover_stale(deps: Deps, operation: Operation, now: datetime) -> None:
    """With the queue held, a ``triaging`` group belongs to a dead run: mark it failed, and
    its mission too (a ``running`` mission nobody drives is interrupted, not still running).
    A group whose mission is somehow driven by another process is left alone."""
    from ogar.hunt.recovery import fail_interrupted_mission, is_driven

    for rec in await list_groups(deps.sessions, operation, state="triaging"):
        if rec.props.mission_id:
            mission_id = uuid.UUID(rec.props.mission_id)
            if await is_driven(deps, mission_id):
                continue
            with suppress(HuntError):  # no such mission any more: only the group is reset
                await fail_interrupted_mission(
                    deps, mission_id, "interrupted: the triage did not finish"
                )
        await _patch(
            deps,
            rec.id,
            state="failed",
            error="interrupted: the triage did not finish",
            triaged_at=now.isoformat(),
            triaged_last_seen=rec.props.last_seen,
        )


async def fail_groups_of_mission(
    deps: Deps, operation: Operation, mission_id: uuid.UUID, reason: str
) -> None:
    """Groups that were being triaged by ``mission_id``, whose mission was marked interrupted:
    ``failed`` with the reason, so they can be triaged again."""
    stamp = datetime.now(UTC).isoformat()
    for rec in await list_groups(deps.sessions, operation, state="triaging"):
        if rec.props.mission_id != str(mission_id):
            continue
        await _patch(
            deps,
            rec.id,
            state="failed",
            error=reason,
            triaged_at=stamp,
            triaged_last_seen=rec.props.last_seen,
        )
        await _audit(
            deps,
            operation,
            Actor(type="system", id="recovery"),
            "alerts.triage.recover",
            "failed",
            rec.id,
            {"mission": str(mission_id), "reason": reason},
        )


async def _day_used(deps: Deps, operation: Operation, now: datetime) -> int:
    """Missions started in the last 24 hours: an incident mission counts once however many
    groups got its verdict. A group with no mission id (a verdict set another way) counts alone;
    an inherited verdict costs nothing."""
    since = now - timedelta(hours=24)
    return len(
        {
            g.props.mission_id or f"group:{g.id}"
            for g in await list_groups(deps.sessions, operation)
            if g.props.inherited_from is None
            and (at := parse_ts(g.props.triaged_at)) is not None
            and at >= since
        }
    )


def queue_order(records: list[GroupRecord]) -> list[GroupRecord]:
    """The order of the list (see :func:`list_order`): the groups the queue would take first."""
    return list_order(records)


async def triage_next(
    deps: Deps,
    operation: Operation,
    actor: Actor,
    limit: int | None = None,
    *,
    now: datetime | None = None,
) -> QueueRun:
    """Sync, then triage the most urgent alert incidents, one mission each (ADR-026).

    Incidents come in the order of :func:`~ogar.hunt.alert_incidents.order_incidents` and only
    those whose disposition is in ``alerts.auto_dispositions`` (default: ``to_triage``) are
    taken; the rest stay ``new`` and are counted in ``sieved``. Budgets count incident
    missions: ``alerts.max_per_run`` per call (``limit`` can only lower it) and
    ``alerts.max_per_day`` in any 24 hours. Groups below ``alerts.min_severity`` or of a kind
    outside ``alerts.auto_kinds`` are left out of the mission (``unknown`` severity is always
    eligible). Another run holding the queue = ``busy``."""
    operation.require_writable()
    cfg = deps.settings.alerts
    clock = now or datetime.now(UTC)
    run = QueueRun(day_max=cfg.max_per_day)
    try:
        async with queue_lease(deps.sessions, operation.id):
            run.sync = await _sync(deps, operation, actor, clock)
            used = await _day_used(deps, operation, clock)
            per_run = min(cfg.max_per_run, limit) if limit else cfg.max_per_run
            floor = MIN_SEVERITY_RANK[cfg.min_severity]
            pairs = alert_incidents(await list_groups(deps.sessions, operation), cfg)
            records_of = {inc.id: recs for inc, recs in pairs}
            for inc in order_incidents([inc for inc, _ in pairs]):
                waiting = [r for r in records_of[inc.id] if r.props.state == "new"]
                if not waiting:
                    continue
                if inc.disposition not in cfg.auto_dispositions:
                    run.sieved += len(waiting)
                    continue
                eligible: list[GroupRecord] = []
                for rec in waiting:
                    sev = rec.props.severity
                    if rec.props.kind not in cfg.auto_kinds:
                        # e.g. rule names a Sysmon configuration tags events with: listed, but
                        # the queue does not spend missions on them unless told to
                        run.skipped.append(_skip(rec, "kind"))
                    elif sev != UNKNOWN and MIN_SEVERITY_RANK.get(sev, 99) > floor:
                        run.skipped.append(_skip(rec, "severity"))
                    else:
                        eligible.append(rec)
                if not eligible:
                    continue
                if len(run.incidents) >= per_run:
                    run.skipped += [_skip(rec, "run_budget") for rec in eligible]
                elif used >= cfg.max_per_day:
                    run.skipped += [_skip(rec, "day_budget") for rec in eligible]
                else:
                    ranked = members_in_order(eligible)
                    outcomes = await _triage_members(
                        deps, operation, [r.id for r in ranked], ALERT_TRIAGE, now
                    )
                    run.triaged += outcomes
                    run.incidents.append(
                        _incident_outcome(
                            inc.id,
                            inc.entity,
                            [r.props.signature for r in ranked][:SIGNATURES_SHOWN],
                            outcomes,
                        )
                    )
                    used += 1
            run.day_used = used
            async with deps.sessions() as session, session.begin():
                audit.record(
                    session,
                    actor=actor,
                    action="alerts.triage.queue",
                    outcome="ok",
                    object_ref=f"operation:{operation.id}",
                    operation_id=operation.id,
                    detail={
                        "triaged": [o.ref for o in run.triaged],
                        "incidents": [i.incident for i in run.incidents],
                        "skipped": len(run.skipped),
                        "sieved": run.sieved,
                        "day_used": used,
                    },
                )
    except QueueBusyError:
        return QueueRun(busy=True, day_max=cfg.max_per_day)
    run.proposed_facts = await _propose_recurring(deps, operation)
    return run


async def _propose_recurring(deps: Deps, operation: Operation) -> list[str]:
    """ADR-023: after a run, propose facts for what keeps coming back. Never fails the run."""
    try:
        knowledge = deps.settings.knowledge
        found = await propose_recurring(
            deps.sessions,
            deps.knowledge,
            deps.reviews,
            operation,
            min_findings=knowledge.recurrence_min_findings,
            min_days=knowledge.recurrence_min_days,
        )
    except Exception:
        log.warning("recurrence scan failed for operation %s", operation.id, exc_info=True)
        return []
    return [f.ref for f in found.proposed]


def _skip(rec: GroupRecord, reason: str) -> Skipped:
    return Skipped(
        group=str(rec.id),
        ref=rec.ref,
        signature=rec.props.signature,
        entity=rec.props.entity,
        reason=reason,
    )
