"""Alert-driven missions: turn a Suricata/Elastic alert into a mission input, deterministically.

The program gathers the facts (how many alerts, which flows, an example community id); the
intake agent only turns them into hypotheses.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from ogar.analytics.query_builder import BuildError, Filter, esql_condition
from ogar.backends.base import FieldInfo, QueryLanguage
from ogar.domain.models import SYSTEM, Operation, QueryContext
from ogar.evidence.redact import redact_secrets
from ogar.services.query import QueryService

SIGNATURE_FIELDS = ("rule.name", "suricata.eve.alert.signature", "kibana.alert.rule.name")


class AlertError(Exception):
    pass


def _q(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


HOST_FIELDS = ("host.name", "user.name", "process.name", "process.parent.name")


async def _signature_fields(query: QueryService, operation: Operation) -> list[str]:
    """Every alert-signature field present in scope. An operation may hold sensor alerts
    (Suricata), log rules (Sysmon rule names) and detection-engine alerts side by side."""
    known = await query.fields_for(operation, include_alerts=True)
    found = [f for f in SIGNATURE_FIELDS if f in known]
    if not found:
        raise AlertError("no alert signature field found in scope (looked for rule.name etc.)")
    # detection-engine alerts are what an analyst triages: list them first
    return sorted(found, key=lambda f: f != "kibana.alert.rule.name")


async def alert_fields(query: QueryService, operation: Operation) -> list[str]:
    """Signature fields present in scope, detection-engine first; empty when there are none."""
    try:
        return await _signature_fields(query, operation)
    except AlertError:
        return []


async def list_signatures(query: QueryService, operation: Operation) -> list[tuple[str, int]]:
    ctx = QueryContext(operation=operation, actor=SYSTEM)
    out: list[tuple[str, int]] = []
    seen: set[str] = set()
    errors: list[str] = []
    from_ = ", ".join(query.targets_for(operation, include_alerts=True))
    for field in await _signature_fields(query, operation):
        outcome = await query.run(
            ctx,
            language=QueryLanguage.ESQL,
            text=f"FROM {from_} | WHERE {field} IS NOT NULL "
            f"| STATS count = COUNT(*) BY {field} | SORT count DESC | LIMIT 50",
        )
        if not outcome.ok or outcome.evidence_ref is None:
            errors.append(outcome.reason or "alert query failed")
            continue
        columns, rows = query.load_rows(outcome.evidence_ref)
        idx = {name: i for i, name in enumerate(columns)}
        for r in rows:
            name = str(r[idx[field]])
            if name not in seen:
                seen.add(name)
                out.append((name, int(r[idx["count"]])))
    if not out and errors:
        raise AlertError(errors[0])
    return out


def _top(docs: list[dict[str, object]], field: str, n: int = 5) -> str:
    counts: dict[str, int] = {}
    for doc in docs:
        value = doc.get(field)
        for item in value if isinstance(value, list) else [value]:
            if item not in (None, ""):
                counts[str(item)] = counts.get(str(item), 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
    return ", ".join(f"{k} x{v}" for k, v in ranked) or "(none recorded)"


def entity_condition(
    known: dict[str, FieldInfo], entity: str, entity_kind: str | None
) -> tuple[str, str]:
    """ES|QL condition restricting alerts to one alert-group entity, and its description.

    ``host``: ``host.name`` is the entity; ``ip``: ``source.ip`` is the entity and the alert has
    no ``host.name``; ``none``: the alert has neither (the entity is ``"-"``). Built with the
    structured-query renderer, so a multi-valued field matches on any value."""
    kind = entity_kind or ("none" if entity == "-" else "host")
    filters: list[Filter] = []
    if kind == "host":
        filters.append(Filter(field="host.name", op="eq", values=[entity]))
        text = f"host {entity}"
    elif kind == "ip":
        filters.append(Filter(field="source.ip", op="eq", values=[entity]))
        if "host.name" in known:
            filters.append(Filter(field="host.name", op="missing"))
        text = f"source address {entity}"
    else:
        filters += [Filter(field=f, op="missing") for f in ("host.name", "source.ip") if f in known]
        text = "alerts with neither host nor source address"
    if not filters:
        raise AlertError("the scope has none of the fields that identify the alert entity")
    try:
        return esql_condition(filters, known), text
    except BuildError as exc:
        raise AlertError(str(exc)) from exc


def _keep_fields(known: dict[str, FieldInfo]) -> list[str]:
    return [
        f
        for f in (
            "@timestamp",
            "source.ip",
            "source.port",
            "destination.ip",
            "destination.port",
            "network.community_id",
            "event.dataset",
            *HOST_FIELDS,
            "process.command_line",
            "kibana.alert.rule.threat.technique.id",
            "kibana.alert.severity",
            "kibana.alert.workflow_status",
        )
        if f in known
    ]


def _facts(docs: list[dict[str, object]]) -> tuple[list[str], bool]:
    """The facts of alert documents as mission-input lines, and whether they are network alerts
    (described by flows) rather than host alerts (host, account, process)."""
    example = docs[0]
    if any(doc.get("source.ip") or doc.get("destination.ip") for doc in docs):
        flows: dict[tuple[object, object, object], int] = {}
        for doc in docs:
            key = (doc.get("source.ip"), doc.get("destination.ip"), doc.get("destination.port"))
            flows[key] = flows.get(key, 0) + 1
        top = sorted(flows.items(), key=lambda kv: -kv[1])[:5]
        return [
            "Top flows (source -> destination:port x alerts): "
            + "; ".join(f"{s} -> {d}:{p} x{n}" for (s, d, p), n in top),
            f"Example flow: {example.get('source.ip')}:{example.get('source.port')} -> "
            f"{example.get('destination.ip')}:{example.get('destination.port')}, "
            f"network.community_id {example.get('network.community_id')}.",
        ], True
    techniques = _top(docs, "kibana.alert.rule.threat.technique.id")
    command = redact_secrets(str(example.get("process.command_line") or ""))[:300]
    return [
        f"Hosts: {_top(docs, 'host.name')}. Accounts: {_top(docs, 'user.name')}.",
        f"Processes: {_top(docs, 'process.name')}; parents: {_top(docs, 'process.parent.name')}.",
        f"ATT&CK techniques named by the rule: {techniques}.",
        *([f"Example command line: {command}"] if command else []),
    ], False


async def alert_mission_input(
    query: QueryService,
    operation: Operation,
    signature: str,
    *,
    entity: str | None = None,
    entity_kind: str | None = None,
    signature_field: str | None = None,
) -> str:
    """Facts about one alert signature, phrased as a mission input. Network alerts are
    described by their flows, host alerts (no addresses in the alert) by host, account and
    process.

    ``entity`` restricts the facts to the alerts of one host / address (an alert group of the
    standing queue); ``signature_field`` to one signature field."""
    known = await query.fields_for(operation, include_alerts=True)
    entity_where = ""
    entity_text = ""
    if entity is not None:
        cond, entity_text = entity_condition(known, entity, entity_kind)
        entity_where = f" AND {cond}"
    keep = _keep_fields(known)
    ctx = QueryContext(operation=operation, actor=SYSTEM)
    docs: list[dict[str, object]] = []
    ledger = ""
    reason = ""
    from_ = ", ".join(query.targets_for(operation, include_alerts=True))
    fields = await _signature_fields(query, operation)
    if signature_field is not None:
        if signature_field not in fields:
            raise AlertError(f"signature field {signature_field!r} is not in scope")
        fields = [signature_field]
    for field in fields:
        outcome = await query.run(
            ctx,
            language=QueryLanguage.ESQL,
            text=f"FROM {from_} "
            f"| WHERE {field} == {_q(signature)}{entity_where} "
            f"| KEEP {', '.join(keep)} | SORT @timestamp ASC",
            analytic=True,
        )
        if not outcome.ok or outcome.evidence_ref is None:
            reason = outcome.reason or "alert query failed"
            continue
        columns, rows = query.load_rows(outcome.evidence_ref)
        if rows:
            docs = [dict(zip(columns, row, strict=False)) for row in rows]
            ledger = str(outcome.ledger_id)[:8]
            break
    if not docs:
        raise AlertError(reason or f"no alert with signature {signature!r} in the operation window")
    lines = [
        f"ALERT TRIAGE. Signature: {signature}",
        f"Alerts in the operation window: {len(docs)} "
        f"(first {docs[0].get('@timestamp')}, last {docs[-1].get('@timestamp')}).",
    ]
    if entity_text:
        lines.append(f"Restricted to the alerts of {entity_text}; other hosts are out of scope.")
    facts, network = _facts(docs)
    lines += facts
    if network:
        lines.append(
            "Task: decide whether the activity this alert describes actually happened. "
            "Corroborate it in the sensor logs, "
            "pivot the example flow by its community_id to the packet capture and to endpoint "
            "telemetry, and identify the host and process responsible."
        )
    else:
        lines.append(
            "Task: decide whether the activity this alert describes actually happened. Find the "
            "events behind the alert in "
            "the endpoint telemetry of the named hosts (process, registry, logon events around "
            "the alert time), establish who ran it, from where (local, remote session) and what "
            "happened next on that host."
        )
    lines.append(f"(alert facts: ledger {ledger})")
    return "\n".join(lines)


@dataclass(frozen=True)
class IncidentGroupInfo:
    """One alert group of an incident, as the mission input lists it."""

    signature: str
    signature_field: str
    count: int
    severity: str
    #: the rule's techniques that are part of the incident's (capped) technique list
    techniques: list[str]


async def alert_incident_input(
    query: QueryService,
    operation: Operation,
    *,
    entity: str,
    entity_kind: str,
    groups: Sequence[IncidentGroupInfo],
    techniques: Sequence[str],
    first_seen: str,
    last_seen: str,
) -> str:
    """Facts about an alert INCIDENT (several groups of one host starting close together),
    phrased as one mission input with ONE question (ADR-026). ``groups`` are listed in the order
    given (best first, at most :data:`~ogar.hunt.alert_incidents.SIGNATURES_SHOWN` of them);
    ``techniques`` is the union of their rule techniques, already capped by the caller; the
    program, not the model, chose both."""
    known = await query.fields_for(operation, include_alerts=True)
    cond, entity_text = entity_condition(known, entity, entity_kind)
    keep = _keep_fields(known)
    ctx = QueryContext(operation=operation, actor=SYSTEM)
    from_ = ", ".join(query.targets_for(operation, include_alerts=True))
    in_scope = await _signature_fields(query, operation)
    by_field: dict[str, list[str]] = {}
    for g in groups:
        if g.signature_field in in_scope:
            by_field.setdefault(g.signature_field, []).append(g.signature)
    docs: list[dict[str, object]] = []
    ledgers: list[str] = []
    reason = ""
    for field, signatures in by_field.items():
        match = " OR ".join(f"{field} == {_q(sig)}" for sig in signatures)
        outcome = await query.run(
            ctx,
            language=QueryLanguage.ESQL,
            text=f"FROM {from_} | WHERE ({match}) AND {cond} "
            f"| KEEP {', '.join(keep)} | SORT @timestamp ASC",
            analytic=True,
        )
        if not outcome.ok or outcome.evidence_ref is None:
            reason = outcome.reason or "alert query failed"
            continue
        columns, rows = query.load_rows(outcome.evidence_ref)
        if rows:
            docs += [dict(zip(columns, row, strict=False)) for row in rows]
            ledgers.append(str(outcome.ledger_id)[:8])
    if not docs:
        raise AlertError(reason or f"no alert of this incident on {entity_text} in the window")
    docs.sort(key=lambda d: str(d.get("@timestamp")))
    lines = [
        f"ALERT TRIAGE (incident of {len(groups)} alert group(s)). Entity: {entity_text}.",
        f"Window: {first_seen} .. {last_seen}; alerts in the operation window: {len(docs)}.",
        "Alert groups, highest priority first (signature | alerts | severity | rule techniques):",
        *(
            f"- {g.signature} | {g.count} | {g.severity} | {', '.join(g.techniques) or 'none'}"
            for g in groups
        ),
        f"Restricted to the alerts of {entity_text}; other hosts are out of scope.",
    ]
    if techniques:
        lines.append(
            f"ATT&CK techniques named by the rules (union, up to {len(techniques)}): "
            f"{', '.join(techniques)}."
        )
    facts, network = _facts(docs)
    lines += [f for f in facts if not f.startswith("ATT&CK techniques named by the rule:")]
    where = (
        "in the sensor logs, pivoting the example flow by its community_id to the packet capture "
        "and to endpoint telemetry"
        if network
        else "in the endpoint telemetry of the named host (process, registry, logon events "
        "around the alert times)"
    )
    lines.append(
        f"Task: ONE question. Did the activity these alerts describe happen on {entity_text} "
        f"in this window? Corroborate it {where}, establish who ran it and what happened next. "
        "Propose a single hypothesis for the whole incident."
    )
    lines.append(f"(alert facts: ledger {', '.join(ledgers)})")
    return "\n".join(lines)
