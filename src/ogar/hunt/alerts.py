"""Alert-driven missions: turn a Suricata/Elastic alert into a mission input, deterministically.

The program gathers the facts (how many alerts, which flows, an example community id); the
intake agent only turns them into hypotheses.
"""

from __future__ import annotations

from ogar.backends.base import QueryLanguage
from ogar.domain.models import SYSTEM, Operation, QueryContext
from ogar.services.query import QueryService

SIGNATURE_FIELDS = ("rule.name", "suricata.eve.alert.signature", "kibana.alert.rule.name")


class AlertError(Exception):
    pass


def _q(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


async def _signature_field(query: QueryService, operation: Operation) -> str:
    known = await query.known_fields(operation.scope.index_patterns)
    for field in SIGNATURE_FIELDS:
        if field in known:
            return field
    raise AlertError("no alert signature field found in scope (looked for rule.name etc.)")


async def list_signatures(query: QueryService, operation: Operation) -> list[tuple[str, int]]:
    field = await _signature_field(query, operation)
    ctx = QueryContext(operation=operation, actor=SYSTEM)
    outcome = await query.run(
        ctx,
        language=QueryLanguage.ESQL,
        text=f"FROM {', '.join(operation.scope.index_patterns)} | WHERE {field} IS NOT NULL "
        f"| STATS count = COUNT(*) BY {field} | SORT count DESC | LIMIT 50",
    )
    if not outcome.ok or outcome.evidence_ref is None:
        raise AlertError(outcome.reason or "alert query failed")
    columns, rows = query.load_rows(outcome.evidence_ref)
    idx = {name: i for i, name in enumerate(columns)}
    return [(str(r[idx[field]]), int(r[idx["count"]])) for r in rows]


async def alert_mission_input(query: QueryService, operation: Operation, signature: str) -> str:
    """Facts about one alert signature, phrased as a mission input."""
    field = await _signature_field(query, operation)
    known = await query.known_fields(operation.scope.index_patterns)
    keep = [
        f
        for f in (
            "@timestamp",
            "source.ip",
            "source.port",
            "destination.ip",
            "destination.port",
            "network.community_id",
            "event.dataset",
        )
        if f in known
    ]
    ctx = QueryContext(operation=operation, actor=SYSTEM)
    outcome = await query.run(
        ctx,
        language=QueryLanguage.ESQL,
        text=f"FROM {', '.join(operation.scope.index_patterns)} | WHERE {field} == {_q(signature)} "
        f"| KEEP {', '.join(keep)} | SORT @timestamp ASC",
        analytic=True,
    )
    if not outcome.ok or outcome.evidence_ref is None:
        raise AlertError(outcome.reason or "alert query failed")
    columns, rows = query.load_rows(outcome.evidence_ref)
    if not rows:
        raise AlertError(f"no alert with signature {signature!r} in the operation window")
    docs = [dict(zip(columns, row, strict=False)) for row in rows]
    flows: dict[tuple[object, object, object], int] = {}
    for doc in docs:
        key = (doc.get("source.ip"), doc.get("destination.ip"), doc.get("destination.port"))
        flows[key] = flows.get(key, 0) + 1
    top = sorted(flows.items(), key=lambda kv: -kv[1])[:5]
    example = docs[0]
    lines = [
        f"ALERT TRIAGE. Signature: {signature}",
        f"Alerts in the operation window: {len(docs)} "
        f"(first {docs[0].get('@timestamp')}, last {docs[-1].get('@timestamp')}).",
        "Top flows (source -> destination:port x alerts): "
        + "; ".join(f"{s} -> {d}:{p} x{n}" for (s, d, p), n in top),
        f"Example flow: {example.get('source.ip')}:{example.get('source.port')} -> "
        f"{example.get('destination.ip')}:{example.get('destination.port')}, "
        f"network.community_id {example.get('network.community_id')}.",
        "Task: decide whether this is a true positive. Corroborate it in the sensor logs, "
        "pivot the example flow by its community_id to the packet capture and to endpoint "
        "telemetry, and identify the host and process responsible.",
        f"(alert facts: ledger {str(outcome.ledger_id)[:8]})",
    ]
    return "\n".join(lines)
