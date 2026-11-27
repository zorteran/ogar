"""Backtest an Elastic rule query over (up to) the last N days of the operation window.

Everything is computed by the program from the raw result: how often the rule would have
fired, how many hits belong to the activity the finding describes, and which field values
dominate the rest (candidate exclusions).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from datetime import timedelta
from typing import Any

from ogar.analytics.primitives import parse_ts
from ogar.analytics.query_builder import BuildError, EventQuery, Filter, render_esql
from ogar.backends.base import FieldInfo, QueryLanguage
from ogar.detection.models import Backtest, ThresholdRuleSpec
from ogar.domain.models import QueryContext, TimeRange
from ogar.services.events import EventService
from ogar.services.query import QueryService, SourceError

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


class ThresholdBacktestError(Exception):
    """The backtest could not run; the message is shown to the model."""


async def backtest_threshold(
    events: EventService,
    query: QueryService,
    ctx: QueryContext,
    spec: ThresholdRuleSpec,
    *,
    entities: list[str],
    days: int,
    source: str,
    targets: list[str],
    fields: Mapping[str, FieldInfo],
) -> Backtest:
    """Replay a threshold rule per calendar day of the window (on ES|QL or on the search path).

    One grouped query per day: ``group_by`` (plus ``distinct_field``) with a count. The program
    folds the rows into groups - summed counts, number of distinct values - and keeps the groups
    that reach ``min_count`` and ``distinct_at_least``. Every such (day, group) pair is one hit;
    it is "on the finding" when any ``group_by`` value matches one of the finding's entities
    (the same case-insensitive containment ``analyse`` uses).
    """
    scope = ctx.operation.scope
    window = TimeRange(
        start=max(scope.time_from, scope.time_to - timedelta(days=days)), end=scope.time_to
    )
    cap = scope.limits.max_rows_analytics
    grouping = [*spec.group_by, *([spec.distinct_field] if spec.distinct_field else [])]
    if len(set(grouping)) != len(grouping):
        raise ThresholdBacktestError("group_by and distinct_field must be different fields")
    structured = EventQuery(
        dataset=spec.dataset,
        filters=[Filter(field=f.field, op=f.op, values=f.values) for f in spec.filters],
        group_by=grouping,
        limit=cap,
    )
    joined = ", ".join(targets)
    try:
        esql = render_esql(structured, source=joined, fields=fields, max_limit=cap)
    except BuildError as exc:
        raise ThresholdBacktestError(str(exc)) from exc
    needles = [e.lower() for e in entities if len(e) >= 3]
    n_group = len(spec.group_by)
    on_finding = 0
    other = 0
    truncated = False
    by_day: list[tuple[str, int]] = []
    other_groups: Counter[str] = Counter()
    ledger_id: str | None = None
    day_start = window.start
    while day_start < window.end:
        day = TimeRange(start=day_start, end=min(day_start + timedelta(days=1), window.end))
        day_start = day.end
        try:
            outcome, _searched = await events.events(
                ctx, structured, esql, source=source, targets=joined,
                dataset=spec.dataset, time_range=day, analytic=True,
            )  # fmt: skip
        except (BuildError, SourceError) as exc:
            raise ThresholdBacktestError(str(exc)) from exc
        ledger_id = str(outcome.ledger_id)
        if not outcome.ok or outcome.evidence_ref is None:
            raise ThresholdBacktestError(f"backtest query rejected: {outcome.reason}")
        columns, rows = query.load_rows(outcome.evidence_ref)
        idx = {c: i for i, c in enumerate(columns)}
        if any(g not in idx for g in grouping) or "count" not in idx:
            raise ThresholdBacktestError("backtest query returned unexpected columns")
        truncated = (
            truncated or len(rows) >= cap or bool(outcome.summary and outcome.summary.truncated)
        )
        counts: Counter[tuple[str, ...]] = Counter()
        distinct: dict[tuple[str, ...], set[str]] = {}
        for row in rows:
            values = [row[idx[g]] for g in grouping]
            if any(v is None for v in values):
                continue  # a document without the group field is not counted by the rule
            key = tuple(str(v) for v in values[:n_group])
            counts[key] += int(row[idx["count"]])
            if spec.distinct_field:
                distinct.setdefault(key, set()).add(str(values[n_group]))
        fired = 0
        for key, n in counts.items():
            if n < spec.min_count:
                continue
            if spec.distinct_at_least and len(distinct.get(key, ())) < spec.distinct_at_least:
                continue
            fired += 1
            if any(needle in v.lower() for v in key for needle in needles):
                on_finding += 1
            else:
                other += 1
                other_groups[key[0]] += 1
        by_day.append((day.start.strftime("%Y-%m-%d"), fired))
    total = on_finding + other
    result = Backtest(
        window_from=window.start.isoformat(),
        window_to=window.end.isoformat(),
        total_hits=total,
        hits_on_finding_entities=on_finding,
        other_hits=other,
        fp_ratio=round(other / total, 3) if total else 0.0,
        truncated=truncated,
        fires_on_attack=on_finding > 0,
        quiet_on_baseline=other == 0,
        by_day=by_day,
        proposed_exclusions=[
            f'{spec.group_by[0]} == "{value}" ({n} day(s) over the threshold)'
            for value, n in other_groups.most_common(6)
        ],
        ledger_id=ledger_id,
    )
    notes: list[str] = []
    if (window.end - window.start) < timedelta(days=days):
        notes.append(
            f"operation window is shorter than {days} days: backtest covers "
            f"{(window.end - window.start).days} day(s)"
        )
    if truncated:
        notes.append(f"a grouped result reached the row cap ({cap}): counts may be incomplete")
    result.note = "; ".join(notes) or None
    return result
