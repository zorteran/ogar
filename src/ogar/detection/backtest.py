"""Backtest an Elastic rule query over (up to) the last N days of the operation window.

Everything is computed by the program from the raw result: how often the rule would have
fired, how many hits belong to the activity the finding describes, and which field values
dominate the rest (candidate exclusions).
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from typing import Any

from ogar.analytics.primitives import parse_ts
from ogar.backends.base import QueryLanguage
from ogar.detection.models import Backtest
from ogar.domain.models import QueryContext, TimeRange
from ogar.services.query import QueryService

EXCLUSION_FIELDS = (
    "host.name", "user.name", "process.executable", "process.name", "process.parent.name",
    "source.ip", "destination.ip", "dns.question.registered_domain",
)  # fmt: skip
TIME_COLUMNS = ("@timestamp", "timestamp")


def analyse(
    columns: list[str],
    rows: list[list[Any]],
    entities: list[str],
    window: TimeRange,
    truncated: bool,
) -> Backtest:
    needles = [e.lower() for e in entities if len(e) >= 3]
    on_finding: list[list[Any]] = []
    other: list[list[Any]] = []
    for row in rows:
        text = " ".join(str(cell).lower() for cell in row if cell is not None)
        (on_finding if any(n in text for n in needles) else other).append(row)
    idx = {name: i for i, name in enumerate(columns)}
    days: Counter[str] = Counter()
    ts_col = next((c for c in TIME_COLUMNS if c in idx), None)
    if ts_col is not None:
        for row in rows:
            stamp = parse_ts(row[idx[ts_col]])
            if stamp is not None:
                days[stamp.strftime("%Y-%m-%d")] += 1
    exclusions: list[str] = []
    for field in EXCLUSION_FIELDS:
        if field not in idx or not other:
            continue
        counts = Counter(str(r[idx[field]]) for r in other if r[idx[field]] is not None)
        for value, n in counts.most_common(2):
            if n >= max(2, len(other) // 4):
                exclusions.append(f'{field} == "{value}" ({n} of {len(other)} unrelated hits)')
    total = len(rows)
    return Backtest(
        window_from=window.start.isoformat(),
        window_to=window.end.isoformat(),
        total_hits=total,
        hits_on_finding_entities=len(on_finding),
        other_hits=len(other),
        fp_ratio=round(len(other) / total, 3) if total else 0.0,
        truncated=truncated,
        fires_on_attack=bool(on_finding),
        quiet_on_baseline=not other,
        by_day=sorted(days.items()),
        proposed_exclusions=exclusions[:6],
    )


async def backtest_query(
    query: QueryService,
    ctx: QueryContext,
    *,
    language: QueryLanguage,
    text: str,
    entities: list[str],
    days: int,
    source: str | None = None,
) -> Backtest:
    """Run the rule query on one source (None = the primary) over the last ``days`` days."""
    scope = ctx.operation.scope
    window = TimeRange(
        start=max(scope.time_from, scope.time_to - timedelta(days=days)), end=scope.time_to
    )
    outcome = await query.run(
        ctx,
        language=language,
        text=text,
        time_range=window,
        target=",".join(query.targets_for(ctx.operation, source))
        if language is not QueryLanguage.ESQL
        else None,
        analytic=True,
        source=source,
    )
    if not outcome.ok or outcome.evidence_ref is None or outcome.summary is None:
        return Backtest(
            window_from=window.start.isoformat(),
            window_to=window.end.isoformat(),
            note=f"backtest query rejected: {outcome.reason}",
            ledger_id=str(outcome.ledger_id),
        )
    columns, rows = query.load_rows(outcome.evidence_ref)
    result = analyse(columns, rows, entities, window, outcome.summary.truncated)
    result.ledger_id = str(outcome.ledger_id)
    if (window.end - window.start) < timedelta(days=days):
        result.note = (
            f"operation window is shorter than {days} days: backtest covers "
            f"{(window.end - window.start).days} day(s)"
        )
    return result
