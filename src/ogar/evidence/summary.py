"""Deterministic result summaries.

Raw rows never reach an LLM context. What does: counts, per-column cardinality and top
values, a coarse time histogram and the first N sample rows with long strings cut.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from ogar.backends.base import QueryResult

MAX_CELL_CHARS = 256
MAX_PROFILED_COLUMNS = 40
TOP_VALUES = 5
HISTOGRAM_BUCKETS = 24
TIME_COLUMNS = ("@timestamp", "timestamp")


class ColumnProfile(BaseModel):
    name: str
    type: str
    non_null: int
    cardinality: int
    top: list[tuple[str, int]] = Field(default_factory=list)


class TimeBucket(BaseModel):
    start: datetime
    count: int


class ResultSummary(BaseModel):
    row_count: int
    truncated: bool
    columns: list[ColumnProfile]
    time_histogram: list[TimeBucket] = Field(default_factory=list)
    samples: list[dict[str, Any]] = Field(default_factory=list)
    long_tail_rows: int = 0


def _cell(value: Any) -> Any:
    if isinstance(value, str) and len(value) > MAX_CELL_CHARS:
        return value[:MAX_CELL_CHARS] + f"…(+{len(value) - MAX_CELL_CHARS} chars)"
    if isinstance(value, list):
        return [_cell(v) for v in value[:10]]
    return value


def _key(value: Any) -> str:
    return value if isinstance(value, str) else repr(value)


def _parse_ts(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def _histogram(values: list[Any]) -> list[TimeBucket]:
    stamps = sorted(ts for ts in (_parse_ts(v) for v in values) if ts is not None)
    if len(stamps) < 2 or stamps[0] == stamps[-1]:
        return [TimeBucket(start=stamps[0], count=len(stamps))] if stamps else []
    span = (stamps[-1] - stamps[0]) / HISTOGRAM_BUCKETS
    counts = [0] * HISTOGRAM_BUCKETS
    for ts in stamps:
        counts[min(int((ts - stamps[0]) / span), HISTOGRAM_BUCKETS - 1)] += 1
    return [TimeBucket(start=stamps[0] + span * i, count=c) for i, c in enumerate(counts) if c]


def summarize(result: QueryResult, sample_size: int = 20) -> ResultSummary:
    profiles: list[ColumnProfile] = []
    histogram: list[TimeBucket] = []
    for idx, col in enumerate(result.columns):
        values = [row[idx] for row in result.rows if idx < len(row)]
        if not histogram and (col.name in TIME_COLUMNS or col.type in ("date", "date_nanos")):
            histogram = _histogram(values)
        if idx >= MAX_PROFILED_COLUMNS:
            continue
        flat: list[Any] = []
        for value in values:
            if value is None:
                continue
            flat.extend(value) if isinstance(value, list) else flat.append(value)
        counter = Counter(_key(v) for v in flat)
        profiles.append(
            ColumnProfile(
                name=col.name,
                type=col.type,
                non_null=sum(1 for v in values if v is not None),
                cardinality=len(counter),
                top=[(str(_cell(k)), n) for k, n in counter.most_common(TOP_VALUES)],
            )
        )
    names = [c.name for c in result.columns]
    samples = [
        {name: _cell(value) for name, value in zip(names, row, strict=False)}
        for row in result.rows[:sample_size]
    ]
    return ResultSummary(
        row_count=len(result.rows),
        truncated=result.truncated,
        columns=profiles,
        time_histogram=histogram,
        samples=samples,
        long_tail_rows=max(0, len(result.rows) - sample_size),
    )
