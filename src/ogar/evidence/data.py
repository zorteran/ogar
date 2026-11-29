"""The facts of a result, written by code: ``ObservationData`` and its one-line ``DATA`` form.

An observation carries two things: the model's interpretation (free text) and the data the
program read from the cited result (this module). Numbers, times and address-host pairs come
from here, never from the model; every consumer (planner, reporter, UI) shows both, and
:mod:`ogar.evidence.claims` compares the text with this data.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from ogar.analytics.render import mark_untrusted
from ogar.backends.base import Column, QueryResult
from ogar.evidence.claims import ROW_SCAN_CAP, AllowedSet, parse_stamp
from ogar.evidence.redact import redact_secrets
from ogar.evidence.summary import TIME_COLUMNS, ColumnProfile, summarize

#: size cap of the stored structure (compact JSON, characters)
DATA_MAX_JSON = 1500
MAX_DATA_COLUMNS = 8
MAX_TOP = 5
MAX_AGG_GROUPS = 10
MAX_ANALYTIC = 6
MAX_ADDRESSES = 40
_VALUE_CHARS = 60
_ANALYTIC_CHARS = 110
_LINE_COLUMNS_TOP = 3
_LINE_AGG_GROUPS = 3
_LINE_ANALYTIC = 2
LINE_MAX_CHARS = 700

_NUMERIC_TYPES = frozenset(
    {"long", "integer", "int", "short", "byte", "double", "float", "half_float", "unsigned_long"}
)
_DATE_TYPES = frozenset({"date", "date_nanos", "datetime"})
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


class DataColumn(BaseModel):
    name: str
    distinct: int
    top: list[tuple[str, int]] = Field(default_factory=list)


class ObservationData(BaseModel):
    """Compact structured facts of the result an observation cites (about 1.5 kB of JSON)."""

    rows: int
    truncated: bool = False
    time_from: str | None = None
    time_to: str | None = None
    columns: list[DataColumn] = Field(default_factory=list)
    #: per group, the numeric cells of an aggregation result: ``{"group": "...", "count": 15}``
    aggregates: list[dict[str, Any]] = Field(default_factory=list)
    #: IP address -> host name, through the asset inventory
    address_map: dict[str, str] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    rows_may_be_missing: bool = False
    #: lines of the analytic tool's own structured result (beacon pair, DNS domain, ...)
    analytic: list[str] = Field(default_factory=list)


def _clip(text: str, n: int) -> str:
    return text if len(text) <= n else text[: n - 1] + "…"


def _value(value: Any) -> str:
    return _clip(redact_secrets(str(value)), _VALUE_CHARS)


def collect_addresses(columns: Sequence[str], rows: Sequence[Sequence[Any]]) -> list[str]:
    """The IPv4 addresses a result mentions (most frequent first, bounded), for the host
    lookup. Only whole-cell addresses count: a command line is not an address column."""
    counter: Counter[str] = Counter()
    for row in rows[:ROW_SCAN_CAP]:
        for cell in row:
            for item in cell if isinstance(cell, list) else [cell]:
                if isinstance(item, str) and _IPV4.fullmatch(item):
                    try:
                        ipaddress.IPv4Address(item)
                    except ValueError:
                        continue
                    counter[item] += 1
    return [ip for ip, _ in counter.most_common(MAX_ADDRESSES)]


def _time_bounds(
    columns: Sequence[Column], rows: Sequence[Sequence[Any]]
) -> tuple[str | None, str | None]:
    stamps: list[datetime] = []
    for idx, col in enumerate(columns):
        if col.name in TIME_COLUMNS or col.type in _DATE_TYPES:
            for row in rows[:ROW_SCAN_CAP]:
                if idx < len(row) and (stamp := parse_stamp(row[idx])) is not None:
                    stamps.append(stamp)
    if not stamps:
        return None, None

    def fmt(stamp: datetime) -> str:
        return stamp.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    return fmt(min(stamps)), fmt(max(stamps))


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _aggregates(columns: Sequence[Column], rows: Sequence[Sequence[Any]]) -> list[dict[str, Any]]:
    """The numeric cells of the first rows when the result is an aggregation: computed columns
    (no ``.`` in the name, as ECS fields have) holding only numbers."""
    agg = [
        idx
        for idx, col in enumerate(columns)
        if "." not in col.name
        and col.name not in TIME_COLUMNS
        and col.type not in _DATE_TYPES
        and (col.type in _NUMERIC_TYPES or col.type == "")
        and rows
        and all(_is_number(r[idx]) or r[idx] is None for r in rows[:ROW_SCAN_CAP] if idx < len(r))
        and any(_is_number(r[idx]) for r in rows[:ROW_SCAN_CAP] if idx < len(r))
    ]
    if not agg:
        return []
    group_cols = [i for i in range(len(columns)) if i not in agg][:3]
    out = []
    for row in rows[:MAX_AGG_GROUPS]:
        entry: dict[str, Any] = {
            "group": _value(" | ".join(str(row[i]) for i in group_cols if row[i] is not None))
        }
        for idx in agg:
            if idx < len(row) and _is_number(row[idx]):
                value = row[idx]
                entry[columns[idx].name] = round(value, 3) if isinstance(value, float) else value
        out.append(entry)
    return out


def _informative(profiles: list[ColumnProfile], rows: int) -> list[ColumnProfile]:
    """Columns worth printing: non-empty, not a time column, and (when there are many rows)
    not one-value-per-row ids; constants and categorical columns first."""
    usable = [p for p in profiles if p.non_null and p.name not in TIME_COLUMNS]
    spread = [p for p in usable if not (rows > 5 and p.cardinality == p.non_null)]
    unique = [p for p in usable if p not in spread]
    return (spread + unique)[:MAX_DATA_COLUMNS]


def derive_data(
    columns: Sequence[Column],
    rows: Sequence[Sequence[Any]],
    *,
    truncated: bool = False,
    warnings: Sequence[str] = (),
    rows_may_be_missing: bool = False,
    address_map: Mapping[str, str] | None = None,
    analytic: Sequence[str] = (),
) -> ObservationData:
    """The structured facts of a result. Everything here is computed from the rows (or handed in
    by the analytic tool that computed it); values are secret-redacted and the whole structure is
    cut to :data:`DATA_MAX_JSON` characters."""
    result = QueryResult(columns=list(columns), rows=[list(r) for r in rows], truncated=truncated)
    summary = summarize(result, sample_size=0)
    t_from, t_to = _time_bounds(columns, rows)
    present = set(collect_addresses([c.name for c in columns], rows))
    data = ObservationData(
        rows=summary.row_count,
        truncated=truncated,
        time_from=t_from,
        time_to=t_to,
        columns=[
            DataColumn(
                name=p.name,
                distinct=p.cardinality,
                top=[(_value(v), n) for v, n in p.top[:MAX_TOP]],
            )
            for p in _informative(summary.columns, summary.row_count)
        ],
        aggregates=_aggregates(columns, rows),
        address_map={ip: host for ip, host in (address_map or {}).items() if ip in present},
        warnings=[_clip(redact_secrets(w), 200) for w in warnings][:3],
        rows_may_be_missing=rows_may_be_missing,
        analytic=[_clip(redact_secrets(a), _ANALYTIC_CHARS) for a in analytic][:MAX_ANALYTIC],
    )
    return fit(data)


def minimal_data(
    row_count: int | None,
    *,
    warnings: Sequence[str] = (),
    rows_may_be_missing: bool = False,
    analytic: Sequence[str] = (),
) -> ObservationData:
    """Data for a result that cannot be read back (no store, or a payload without rows): only
    what the ledger row itself knows."""
    return fit(
        ObservationData(
            rows=row_count or 0,
            warnings=[_clip(redact_secrets(w), 200) for w in warnings][:3],
            rows_may_be_missing=rows_may_be_missing,
            analytic=[_clip(redact_secrets(a), _ANALYTIC_CHARS) for a in analytic][:MAX_ANALYTIC],
        )
    )


def size(data: ObservationData) -> int:
    return len(json.dumps(data.model_dump(), separators=(",", ":"), default=str))


#: (aggregate groups, top values per column, analytic lines, addresses, columns) per step
_SHRINK_STEPS = (
    (10, 5, 6, 40, 8),
    (5, 3, 3, 10, 8),
    (2, 3, 3, 4, 4),
    (2, 1, 1, 4, 2),
    (0, 1, 1, 0, 2),
    (0, 1, 1, 0, 1),
)


def fit(data: ObservationData) -> ObservationData:
    """Shrink ``data`` stepwise until its compact JSON is within :data:`DATA_MAX_JSON`."""
    for groups, top, analytic, addresses, columns in _SHRINK_STEPS:
        if size(data) <= DATA_MAX_JSON:
            return data
        data.aggregates = data.aggregates[:groups]
        data.columns = data.columns[:columns]
        for col in data.columns:
            col.top = col.top[:top]
        data.analytic = data.analytic[:analytic]
        data.address_map = dict(list(data.address_map.items())[:addresses])
    if size(data) > DATA_MAX_JSON:  # last resort: free text is what is left
        data.analytic = [_clip(a, 40) for a in data.analytic]
        data.warnings = [_clip(w, 40) for w in data.warnings]
    return data


# ---------------------------------------------------------------- the one-line rendering


def _with_host(value: str, hosts: Mapping[str, str]) -> str:
    return f"{value} = {hosts[value]}" if value in hosts else value


def _span(t_from: str | None, t_to: str | None) -> str | None:
    if not t_from or not t_to:
        return None
    if t_from[:10] == t_to[:10]:
        return f"{t_from}–{t_to[11:]}"
    return f"{t_from}–{t_to}"


def render_data_line(data: ObservationData) -> str:
    """One deterministic line: ``DATA: 15 rows; 2026-11-27T19:43:37Z–19:43:37Z; user.name: 15
    distinct (Administrator, vagrant, …); source.ip: 192.0.2.11 = winterfell ×15``.

    English on purpose: it is machine text (labels stay English like ledger ids)."""
    head = f"{data.rows} rows" + (" (TRUNCATED at row cap)" if data.truncated else "")
    parts = [head]
    if span := _span(data.time_from, data.time_to):
        parts.append(span)
    for col in data.columns:
        if not col.top:
            continue
        if col.distinct == 1:
            value, count = col.top[0]
            shown_value = mark_untrusted(col.name, _with_host(value, data.address_map))
            parts.append(f"{col.name}: {shown_value} ×{count}")
        else:
            shown = [
                mark_untrusted(col.name, _with_host(v, data.address_map))
                for v, _ in col.top[:_LINE_COLUMNS_TOP]
            ]
            more = ", …" if col.distinct > len(shown) else ""
            parts.append(f"{col.name}: {col.distinct} distinct ({', '.join(shown)}{more})")
    for group in data.aggregates[:_LINE_AGG_GROUPS]:
        cells = " ".join(f"{k}={v}" for k, v in group.items() if k != "group")
        parts.append(f"{group.get('group') or 'all'}: {cells}")
    if len(data.aggregates) > _LINE_AGG_GROUPS:
        parts.append(f"… {len(data.aggregates) - _LINE_AGG_GROUPS} more groups")
    for line in data.analytic[:_LINE_ANALYTIC]:
        parts.append(f"tool: {line}")
    if data.rows_may_be_missing:
        parts.append("WARNING: rows may be missing (SIEM skipped rows)")
    elif data.warnings:
        parts.append("WARNING: " + _clip(data.warnings[0], 80))
    return _clip("DATA: " + "; ".join(parts), LINE_MAX_CHARS)


# ---------------------------------------------------------------- allowed numbers of a result


def allowed_from_result(
    rows: Sequence[Sequence[Any]],
    data: ObservationData,
    *,
    raw_text: str | None = None,
) -> AllowedSet:
    """Everything a text about this result may say: the numbers and times in the stored rows,
    plus the headline figures of its data (row count, distinct counts, top counts, aggregates,
    the analytic tool's lines). ``raw_text`` is a payload without rows (network sessions)."""
    allowed = AllowedSet()
    allowed.add_rows(rows)
    if raw_text is not None:
        allowed.add_raw(raw_text)
    add_data(allowed, data)
    return allowed


def add_data(allowed: AllowedSet, data: ObservationData) -> None:
    allowed.add_number(data.rows, headline=True)
    for stamp in (data.time_from, data.time_to):
        if (parsed := parse_stamp(stamp)) is not None:
            allowed.add_stamp(parsed)
    for col in data.columns:
        allowed.add_number(col.distinct, headline=True)
        for _, count in col.top:
            allowed.add_number(count, headline=True)
    for group in data.aggregates:
        for key, value in group.items():
            if key != "group" and _is_number(value):
                allowed.add_number(value, headline=True)
    for line in data.analytic:
        allowed.add_text(line)
