"""Deterministic ES|QL builder for event queries.

The LLM supplies structured filters; this module renders type-correct ES|QL. It removes the
error classes seen with hand-written queries: unknown fields, backslashes in LIKE patterns,
keyword-vs-integer comparisons, LIKE on ip fields, CIDR strings compared to ip, wrong function
names. Pure and deterministic: no I/O, no backend imports. BuildError messages are shown to
the LLM, so they are short and actionable.
"""

from __future__ import annotations

import difflib
import ipaddress
import json
import re
from collections.abc import Collection, Mapping, Sequence
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ogar.backends.base import FieldInfo

Op = Literal[
    "eq",
    "ne",
    "contains",
    "starts_with",
    "ends_with",
    "gt",
    "gte",
    "lt",
    "lte",
    "exists",
    "missing",
]

MAX_FILTERS = 8
MAX_GROUP_BY = 3
MAX_SHOW = 12
MAX_LIMIT = 100
MAX_SUGGESTIONS = 6
#: metadata column naming the index (``alias:index`` on a remote cluster) a row came from
INDEX_COLUMN = "_index"

_FIELD_RE = re.compile(r"^[@A-Za-z_][A-Za-z0-9_.@]*$")
_DATASET_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
_STRING_TYPES = {"keyword", "text", "wildcard", "constant_keyword", "match_only_text", "version"}
_NUMBER_TYPES = {
    "long",
    "integer",
    "short",
    "byte",
    "double",
    "float",
    "half_float",
    "scaled_float",
    "unsigned_long",
}
_DATE_TYPES = {"date", "date_nanos"}
_TEXT_ONLY = {"text", "match_only_text"}
_COMPARE = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}
_LIKE_PATTERN = {"contains": "*{}*", "starts_with": "{}*", "ends_with": "*{}"}

#: common wrong field names -> ECS candidates
_ALIASES: dict[str, tuple[str, ...]] = {
    "process.image": ("process.executable",),
    "image": ("process.executable",),
    "process.image.path": ("process.executable",),
    "process.file.path": ("process.executable",),
    "winlog.event_data.image": ("process.executable",),
    "event_id": ("event.code",),
    "eventid": ("event.code",),
    "winlog.event_id": ("event.code",),
    "sysmon.event_id": ("event.code",),
    "protocol": ("network.protocol", "network.transport"),
    "app_proto": ("network.protocol", "network.transport"),
    "app.protocol": ("network.protocol", "network.transport"),
    "duration": ("event.duration",),
    "network.duration": ("event.duration",),
    "connection.duration": ("event.duration",),
    "process.ppid": ("process.parent.pid",),
    "host": ("host.name",),
    "hostname": ("host.name",),
    "user_agent": ("user_agent.original",),
    "total_bytes": ("network.bytes", "source.bytes"),
    "orig_bytes": ("network.bytes", "source.bytes"),
    "destination_port": ("destination.port",),
    "dns.answers": ("dns.answers.data", "dns.resolved_ip"),
}


class BuildError(ValueError):
    """Invalid structured query; the message is shown to the LLM."""


class Filter(BaseModel):
    field: str
    op: Op = "eq"
    #: several values = OR (for "ne": none of them); model-supplied filters are capped at 20 by
    #: the tool arguments, internal callers (the IOC sweep) may go up to what the search guard
    #: accepts in one ``terms`` clause
    values: list[str] = Field(default_factory=list, max_length=64)


def _norm(name: str) -> str:
    return name.lower().replace("_", "")


def _suggest(name: str, fields: Mapping[str, FieldInfo], populated: Collection[str] | None) -> str:
    pool = [f for f in fields if f in populated] if populated else list(fields)
    if not pool:
        pool = list(fields)
    ranked: list[str] = []

    def add(candidates: Sequence[str]) -> None:
        ranked.extend(c for c in candidates if c in fields and c not in ranked)

    last = _norm(name.rsplit(".", 1)[-1])
    add([f for f in pool if _norm(f.rsplit(".", 1)[-1]) == last])
    add(difflib.get_close_matches(name, pool, n=MAX_SUGGESTIONS, cutoff=0.6))
    add(_ALIASES.get(name.lower(), ()))
    hint = f" Did you mean: {', '.join(ranked[:MAX_SUGGESTIONS])}?" if ranked else ""
    return f"Unknown field '{name}'.{hint}"


def _family(name: str, info: FieldInfo) -> str:
    """Return string/number/ip/date/boolean/text or raise when the field is unusable."""
    families: set[str] = set()
    for t in info.types:
        if t in _STRING_TYPES:
            families.add("string")
        elif t in _NUMBER_TYPES:
            families.add("number")
        elif t in _DATE_TYPES:
            families.add("date")
        elif t in ("ip", "boolean"):
            families.add(t)
        else:
            raise BuildError(f"Field '{name}' has type '{t}' and cannot be used in queries.")
    if len(families) != 1:
        raise BuildError(
            f"Field '{name}' has conflicting types ({', '.join(info.types)}) "
            "and cannot be used in queries."
        )
    return families.pop()


def _check_field(
    name: str, fields: Mapping[str, FieldInfo], populated: Collection[str] | None
) -> FieldInfo:
    if not _FIELD_RE.match(name):
        raise BuildError(f"Invalid field name '{name}'.")
    info = fields.get(name)
    if info is None:
        raise BuildError(_suggest(name, fields, populated))
    _family(name, info)
    return info


def _quote(value: str) -> str:
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise BuildError("Values must not contain newlines or control characters.")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _like_escape(value: str) -> str:
    return re.sub(r"([*?\\])", r"\\\1", value)


def _group(parts: Sequence[str]) -> str:
    return parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"


# ES|QL comparison operators (==, !=, IN, LIKE, <, CIDR_MATCH ...) yield null for a multi-valued
# field, so a WHERE built from them silently drops every such document - in ECS that is most of
# ``event.type`` / ``event.category``, DNS answers, ``related.*``. The Search API matches when ANY
# value matches. The ES|QL rendering therefore uses forms with the same any-value meaning:
#   equality   MATCH(field, value)   - a Lucene term query, still pushed down to the index
#   ranges     MV_MAX / MV_MIN       - "some value > x" is "the largest value > x"
#   LIKE       over MV_CONCAT        - values joined with a separator no value can contain
# MATCH on an analysed (text) field would compare tokens, so those keep ``==`` (single-valued
# meaning; analysed fields are not multi-valued in practice).

#: joins the values of one field for LIKE; filter values cannot contain control characters
_MV_SEP = "\x01"


def _any_eq(field: str, literals: Sequence[str], *, exact: bool) -> str:
    if exact:
        return _group([f"MATCH({field}, {x})" for x in literals])
    if len(literals) == 1:
        return f"{field} == {literals[0]}"
    return f"{field} IN ({', '.join(literals)})"


def _none_eq(field: str, literals: Sequence[str], *, exact: bool) -> str:
    """No value equals any literal; documents without the field match (null-safe)."""
    if exact:
        return f"NOT {_any_eq(field, literals, exact=True)}"
    neg = (
        f"{field} != {literals[0]}"
        if len(literals) == 1
        else f"NOT {_any_eq(field, literals, exact=False)}"
    )
    return f"({field} IS NULL OR {neg})"


def _any_compare(field: str, op: str, literals: Sequence[str]) -> str:
    agg = "MV_MAX" if op in ("gt", "gte") else "MV_MIN"
    return _group([f"{agg}({field}) {_COMPARE[op]} {x}" for x in literals])


def _like_literal(pattern: str) -> str:
    return '"' + pattern.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _string_expr(f: str, op: str, values: Sequence[str], exact: bool) -> str:
    if op in _COMPARE:
        raise BuildError(f"Field '{f}' is a string; use eq/ne/contains/starts_with/ends_with.")
    if op in ("eq", "ne"):
        lits = [_quote(v) for v in values]
        return _any_eq(f, lits, exact=exact) if op == "eq" else _none_eq(f, lits, exact=exact)
    joined = f'TO_LOWER(MV_CONCAT({f}, "{_MV_SEP}"))'
    parts: list[str] = []
    for v in values:
        _quote(v)  # rejects control characters
        needle = _like_escape(v.lower())
        if op == "contains":
            patterns = [f"*{needle}*"]
        elif op == "starts_with":
            patterns = [f"{needle}*", f"*{_MV_SEP}{needle}*"]
        else:
            patterns = [f"*{needle}", f"*{needle}{_MV_SEP}*"]
        parts.extend(f"{joined} LIKE {_like_literal(p)}" for p in patterns)
    return _group(parts)


def _parse_numbers(f: str, values: Sequence[str]) -> list[int | float]:
    nums: list[int | float] = []
    for v in values:
        try:
            nums.append(int(v.strip()))
        except ValueError:
            try:
                n = float(v.strip())
            except ValueError:
                raise BuildError(f"Field '{f}' is numeric; '{v}' is not a number.") from None
            if n != n or n in (float("inf"), float("-inf")):
                raise BuildError(f"Field '{f}' is numeric; '{v}' is not a finite number.") from None
            nums.append(n)
    return nums


def _number_expr(f: str, op: str, values: Sequence[str], exact: bool) -> str:
    if op in _LIKE_PATTERN:
        raise BuildError(f"Field '{f}' is numeric; use eq/ne/gt/gte/lt/lte.")
    nums = [repr(n) if isinstance(n, float) else str(n) for n in _parse_numbers(f, values)]
    if op == "eq":
        return _any_eq(f, nums, exact=True)
    if op == "ne":
        return _none_eq(f, nums, exact=True)
    return _any_compare(f, op, nums)


_IP_ONLY_EQ = (
    "Field '{f}' is an ip; only eq/ne are supported. Use eq with a CIDR such as "
    "10.0.0.0/8 for ranges."
)


def _parse_ips(f: str, values: Sequence[str]) -> tuple[list[str], list[str]]:
    """Validated (plain IPs, CIDRs), stripped, in input order."""
    ips: list[str] = []
    nets: list[str] = []
    for v in values:
        v = v.strip()
        try:
            if "/" in v:
                ipaddress.ip_network(v, strict=False)
                nets.append(v)
            else:
                ipaddress.ip_address(v)
                ips.append(v)
        except ValueError:
            raise BuildError(
                f"Field '{f}' is an ip; '{v}' is not a valid IP or CIDR. Wildcards are not "
                "supported; use a CIDR such as 10.0.0.0/8."
            ) from None
    return ips, nets


def _ip_expr(f: str, op: str, values: Sequence[str], exact: bool) -> str:
    if op not in ("eq", "ne"):
        raise BuildError(_IP_ONLY_EQ.format(f=f))
    plain, cidrs = _parse_ips(f, values)
    # MATCH on an ip field takes an address or a CIDR
    lits = [_quote(v) for v in (*plain, *cidrs)]
    return _any_eq(f, lits, exact=True) if op == "eq" else _none_eq(f, lits, exact=True)


def _parse_dates(f: str, values: Sequence[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        try:
            dt = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
        except ValueError:
            raise BuildError(
                f"Field '{f}' is a date; '{v}' is not an ISO 8601 timestamp."
            ) from None
        if dt.tzinfo is None:
            raise BuildError(f"Date '{v}' needs a timezone, e.g. 2025-01-01T00:00:00Z.")
        out.append(v.strip())
    return out


def _date_expr(f: str, op: str, values: Sequence[str], exact: bool) -> str:
    if op not in _COMPARE:
        raise BuildError(f"Field '{f}' is a date; use gt/gte/lt/lte/exists/missing.")
    return _any_compare(f, op, [_quote(v) for v in _parse_dates(f, values)])


def _parse_bools(f: str, values: Sequence[str]) -> list[str]:
    lits: list[str] = []
    for v in values:
        if v.strip().lower() not in ("true", "false"):
            raise BuildError(f"Field '{f}' is boolean; value must be true or false.")
        lits.append(v.strip().lower())
    return lits


def _bool_expr(f: str, op: str, values: Sequence[str], exact: bool) -> str:
    if op not in ("eq", "ne"):
        raise BuildError(f"Field '{f}' is boolean; use eq/ne with true or false.")
    lits = _parse_bools(f, values)
    return _any_eq(f, lits, exact=True) if op == "eq" else _none_eq(f, lits, exact=True)


_RENDER = {
    "string": _string_expr,
    "number": _number_expr,
    "ip": _ip_expr,
    "date": _date_expr,
    "boolean": _bool_expr,
}


def _precheck(
    flt: Filter, fields: Mapping[str, FieldInfo], populated: Collection[str] | None
) -> tuple[FieldInfo, str]:
    """Shared validation of one filter; returns the field info and its type family."""
    name = flt.field
    if name == "@timestamp":
        raise BuildError("Do not filter on @timestamp; the time window is applied automatically.")
    if name == "event.dataset":
        raise BuildError("Do not filter on event.dataset; use the dataset argument.")
    info = _check_field(name, fields, populated)
    if flt.op in ("exists", "missing"):
        if flt.values:
            raise BuildError(f"Op '{flt.op}' takes no values (field '{name}').")
    elif not flt.values:
        raise BuildError(f"Op '{flt.op}' on '{name}' needs at least one value.")
    return info, _family(name, info)


def _render_filter(
    flt: Filter, fields: Mapping[str, FieldInfo], populated: Collection[str] | None
) -> str:
    _info, family = _precheck(flt, fields, populated)
    name = flt.field
    if flt.op in ("exists", "missing"):
        return f"{name} IS NOT NULL" if flt.op == "exists" else f"{name} IS NULL"
    # MATCH needs an exact (non-analysed) mapping everywhere the field exists
    exact = not (set(_info.types) & _TEXT_ONLY)
    return _RENDER[family](name, flt.op, flt.values, exact)


def esql_condition(
    filters: Sequence[Filter], fields: Mapping[str, FieldInfo], *, joiner: str = "AND"
) -> str:
    """Filters as one ES|QL condition, for query text that is assembled outside ``render_esql``.

    Same type checks and the same any-value meaning for multi-valued fields as the structured
    renderer; ``joiner`` is AND or OR."""
    if joiner not in ("AND", "OR"):
        raise ValueError(joiner)
    parts = [_render_filter(flt, fields, None) for flt in filters]
    if not parts:
        raise BuildError("At least one filter is needed.")
    return parts[0] if len(parts) == 1 else "(" + f" {joiner} ".join(parts) + ")"


class EventQuery(BaseModel):
    """Backend-neutral structured event query; rendered to ES|QL or to a Search API body."""

    model_config = ConfigDict(frozen=True)

    #: None = no event.dataset condition
    dataset: str | None = None
    filters: list[Filter] = Field(default_factory=list)
    #: one extra OR-group ANDed with everything else; empty = absent
    any_of: list[Filter] = Field(default_factory=list)
    group_by: list[str] = Field(default_factory=list)
    rare: bool = False
    #: no grouping: one row with count, first_seen, last_seen
    stats_only: bool = False
    show: list[str] = Field(default_factory=list)
    #: ordering of row queries (field, direction)
    sort: tuple[str, Literal["asc", "desc"]] = ("@timestamp", "desc")
    limit: int = 25
    #: row queries also return the index each document came from (``alias:index`` on a remote
    #: cluster): how a caller learns which sensor saw an event
    with_index: bool = False


def _validate(
    query: EventQuery,
    fields: Mapping[str, FieldInfo],
    populated: Collection[str] | None,
    max_limit: int,
    max_show: int = MAX_SHOW,
) -> list[str]:
    """Limits and group/show/sort checks shared by both renderers.

    Returns the de-duplicated group_by list (empty for row queries). Filters are validated
    by the renderers themselves, in condition order.
    """
    if query.dataset is not None and not _DATASET_RE.match(query.dataset):
        raise BuildError(f"Invalid dataset '{query.dataset}'.")
    if len(query.filters) > MAX_FILTERS or len(query.any_of) > MAX_FILTERS:
        raise BuildError(f"At most {MAX_FILTERS} filters are allowed.")
    if len(query.group_by) > MAX_GROUP_BY:
        raise BuildError(f"At most {MAX_GROUP_BY} group_by fields are allowed.")
    if len(query.show) > max_show:
        raise BuildError(f"At most {max_show} show fields are allowed.")
    if not 1 <= query.limit <= max_limit:
        raise BuildError(f"limit must be between 1 and {max_limit}.")
    if query.stats_only and (query.group_by or query.show):
        raise BuildError("stats_only cannot be combined with group_by or show.")
    return list(dict.fromkeys(query.group_by))


def _check_group_by(
    group_by: Sequence[str], fields: Mapping[str, FieldInfo], populated: Collection[str] | None
) -> None:
    for g in group_by:
        fam = _family(g, _check_field(g, fields, populated))
        if fam == "date" or set(fields[g].types) <= _TEXT_ONLY:
            raise BuildError(f"Field '{g}' cannot be used in group_by (date or text-only).")


def _row_columns(
    query: EventQuery, fields: Mapping[str, FieldInfo], populated: Collection[str] | None
) -> tuple[list[str], str, Literal["asc", "desc"]]:
    """Columns to return for a row query (always including @timestamp and the sort field)."""
    for s in query.show:
        if s != "@timestamp":
            _check_field(s, fields, populated)
    sort_field, direction = query.sort
    if sort_field != "@timestamp":
        info = _check_field(sort_field, fields, populated)
        if set(info.types) <= _TEXT_ONLY:
            raise BuildError(f"Field '{sort_field}' cannot be used for sorting (text-only).")
    cols = list(query.show) if query.show else [f.field for f in (*query.filters, *query.any_of)]
    keep = list(dict.fromkeys(["@timestamp", *cols, sort_field]))
    return keep, sort_field, direction


def render_esql(
    query: EventQuery,
    *,
    source: str,
    fields: Mapping[str, FieldInfo],
    populated: Collection[str] | None = None,
    max_limit: int = MAX_LIMIT,
    max_show: int = MAX_SHOW,
) -> str:
    """Render an ES|QL query for the structured event query.

    ``max_show`` caps the ``show`` list; the default is meant for model-supplied lists, tools
    that build their own list pass their own size.
    """
    group_by = _validate(query, fields, populated, max_limit, max_show)
    conds: list[str] = []
    if query.dataset is not None:
        conds.append(f'event.dataset == "{query.dataset}"')
    conds += [_render_filter(f, fields, populated) for f in query.filters]
    if query.any_of:
        conds.append(_group([_render_filter(f, fields, populated) for f in query.any_of]))
    row_query = not (query.stats_only or group_by)
    meta = " METADATA _index" if query.with_index and row_query else ""
    head = f"FROM {source}{meta}" + (f" | WHERE {' AND '.join(conds)}" if conds else "")

    if query.stats_only:
        return (
            f"{head} | STATS first_seen = MIN(@timestamp), last_seen = MAX(@timestamp), "
            "count = COUNT(*)"
        )
    if group_by:
        _check_group_by(group_by, fields, populated)
        order = "ASC" if query.rare else "DESC"
        return (
            f"{head} | STATS count = COUNT(*), first_seen = MIN(@timestamp), "
            f"last_seen = MAX(@timestamp) BY {', '.join(group_by)} "
            f"| SORT count {order} | LIMIT {query.limit}"
        )
    keep, sort_field, direction = _row_columns(query, fields, populated)
    if query.with_index:
        keep.append(INDEX_COLUMN)
    return (
        f"{head} | KEEP {', '.join(keep)} | SORT {sort_field} {direction.upper()} "
        f"| LIMIT {query.limit}"
    )


def build_events_query(
    *,
    source: str,
    dataset: str,
    filters: Sequence[Filter],
    fields: Mapping[str, FieldInfo],
    populated: Collection[str] | None = None,
    group_by: Sequence[str] = (),
    show: Sequence[str] = (),
    rare: bool = False,
    limit: int = 25,
) -> str:
    """Render an ES|QL query for raw rows (no group_by) or counts per group."""
    query = EventQuery(
        dataset=dataset,
        filters=list(filters),
        group_by=list(group_by),
        show=list(show),
        rare=rare,
        limit=limit,
    )
    return render_esql(query, source=source, fields=fields, populated=populated)


# ------------------------------------------------------------------ Search API (DSL)

_Clause = dict[str, Any]


def _or(clauses: list[_Clause]) -> _Clause:
    if len(clauses) == 1:
        return clauses[0]
    return {"bool": {"should": clauses, "minimum_should_match": 1}}


def _term(f: str, values: Sequence[Any]) -> _Clause:
    if len(values) == 1:
        return {"term": {f: {"value": values[0]}}}
    return {"terms": {f: list(values)}}


def _check_text(values: Sequence[str]) -> None:
    for v in values:
        if any(ord(c) < 32 or ord(c) == 127 for c in v):
            raise BuildError("Values must not contain newlines or control characters.")


def _dsl_string(f: str, op: str, values: Sequence[str], info: FieldInfo) -> tuple[_Clause, bool]:
    if op in _COMPARE:
        raise BuildError(f"Field '{f}' is a string; use eq/ne/contains/starts_with/ends_with.")
    _check_text(values)
    if set(info.types) <= _TEXT_ONLY:
        # a term/wildcard query on an analysed field compares tokens, not the stored string:
        # it would silently match nothing (or, negated, everything)
        raise BuildError(
            f"Field '{f}' is text-only; {op} needs a keyword field (e.g. a '.keyword' subfield)."
        )
    if op in ("eq", "ne"):
        return _term(f, list(values)), op == "ne"
    tmpl = _LIKE_PATTERN[op]
    return _or(
        [
            {"wildcard": {f: {"value": tmpl.format(_like_escape(v)), "case_insensitive": True}}}
            for v in values
        ]
    ), False


def _dsl_number(f: str, op: str, values: Sequence[str], info: FieldInfo) -> tuple[_Clause, bool]:
    if op in _LIKE_PATTERN:
        raise BuildError(f"Field '{f}' is numeric; use eq/ne/gt/gte/lt/lte.")
    nums = _parse_numbers(f, values)
    if op in ("eq", "ne"):
        return _term(f, nums), op == "ne"
    return _or([{"range": {f: {op: n}}} for n in nums]), False


def _dsl_ip(f: str, op: str, values: Sequence[str], info: FieldInfo) -> tuple[_Clause, bool]:
    if op not in ("eq", "ne"):
        raise BuildError(_IP_ONLY_EQ.format(f=f))
    plain, cidrs = _parse_ips(f, values)
    # Elasticsearch accepts a CIDR as the value of term/terms on an ip field
    return _term(f, [*plain, *cidrs]), op == "ne"


def _dsl_date(f: str, op: str, values: Sequence[str], info: FieldInfo) -> tuple[_Clause, bool]:
    if op not in _COMPARE:
        raise BuildError(f"Field '{f}' is a date; use gt/gte/lt/lte/exists/missing.")
    return _or([{"range": {f: {op: v}}} for v in _parse_dates(f, values)]), False


def _dsl_bool(f: str, op: str, values: Sequence[str], info: FieldInfo) -> tuple[_Clause, bool]:
    if op not in ("eq", "ne"):
        raise BuildError(f"Field '{f}' is boolean; use eq/ne with true or false.")
    lits = [x == "true" for x in _parse_bools(f, values)]
    return _term(f, lits), op == "ne"


_DSL_RENDER = {
    "string": _dsl_string,
    "number": _dsl_number,
    "ip": _dsl_ip,
    "date": _dsl_date,
    "boolean": _dsl_bool,
}


def _dsl_filter(
    flt: Filter, fields: Mapping[str, FieldInfo], populated: Collection[str] | None
) -> tuple[_Clause, bool]:
    """One filter as (clause, negated). Negated clauses belong in ``must_not``."""
    info, family = _precheck(flt, fields, populated)
    if flt.op in ("exists", "missing"):
        return {"exists": {"field": flt.field}}, flt.op == "missing"
    return _DSL_RENDER[family](flt.field, flt.op, flt.values, info)


def _positive(clause: _Clause, negated: bool) -> _Clause:
    return {"bool": {"must_not": [clause]}} if negated else clause


def render_dsl(
    query: EventQuery,
    *,
    fields: Mapping[str, FieldInfo],
    populated: Collection[str] | None = None,
    timestamp_field: str = "@timestamp",
    max_limit: int = MAX_LIMIT,
    max_show: int = MAX_SHOW,
) -> str:
    """Render the Search API envelope (canonical JSON) for the structured event query.

    The envelope is ``{"search": <_search body>, "buckets": {...}}``; ``buckets`` is present only
    for group_by queries (the backend sorts and cuts the composite buckets itself).
    """
    group_by = _validate(query, fields, populated, max_limit, max_show)
    ts = timestamp_field

    def real(name: str) -> str:
        return ts if name == "@timestamp" else name

    flt_clauses: list[_Clause] = []
    must_not: list[_Clause] = []
    if query.dataset is not None:
        flt_clauses.append({"term": {"event.dataset": {"value": query.dataset}}})
    for f in query.filters:
        clause, negated = _dsl_filter(f, fields, populated)
        (must_not if negated else flt_clauses).append(clause)
    if query.any_of:
        parts = [_positive(*_dsl_filter(f, fields, populated)) for f in query.any_of]
        flt_clauses.append(_or(parts))
    search: dict[str, Any] = {
        "query": {"bool": {"filter": flt_clauses, "must_not": must_not}},
        "track_total_hits": True,
        "_source": False,
    }
    envelope: dict[str, Any] = {"search": search}
    stat_aggs = {
        "first_seen": {"min": {"field": ts}},
        "last_seen": {"max": {"field": ts}},
    }

    if query.stats_only:
        search["size"] = 0
        search["aggs"] = stat_aggs
    elif group_by:
        _check_group_by(group_by, fields, populated)
        search["size"] = 0
        search["aggs"] = {
            "groups": {
                "composite": {
                    "size": 1000,
                    "sources": [
                        {g: {"terms": {"field": g, "missing_bucket": True}}} for g in group_by
                    ],
                },
                "aggs": stat_aggs,
            }
        }
        envelope["buckets"] = {
            "by": group_by,
            "order": "asc" if query.rare else "desc",
            "limit": query.limit,
        }
    else:
        keep, sort_field, direction = _row_columns(query, fields, populated)
        search["size"] = query.limit
        search["fields"] = [
            {"field": ts, "format": "strict_date_optional_time"} if k == "@timestamp" else k
            for k in keep
        ]
        if query.with_index:
            search["fields"].append(INDEX_COLUMN)
        search["sort"] = [{real(sort_field): direction}]
    return json.dumps(envelope, sort_keys=True, separators=(",", ":"))


# ------------------------------------------------------------------ KQL (Kibana rules)

#: ops with an exact, case-sensitive KQL equivalent (wildcards would not be the backtest's rule)
KQL_OPS = ("eq", "ne", "gt", "gte", "lt", "lte", "exists", "missing")
_KQL_COMPARE = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}


def _kql_quote(value: str) -> str:
    """A KQL quoted value: only backslash and double quote are escaped; inside quotes ``*`` is
    literal (no wildcard) and the words and/or/not are plain text. Control characters are
    rejected."""
    return _quote(value)


def _kql_literals(family: str, field: str, values: Sequence[str]) -> list[str]:
    if family == "string":
        return [_kql_quote(v) for v in values]
    if family == "number":
        return [repr(n) if isinstance(n, float) else str(n) for n in _parse_numbers(field, values)]
    if family == "ip":
        plain, cidrs = _parse_ips(field, values)
        return [_kql_quote(v) for v in (*plain, *cidrs)]
    if family == "date":
        return [_kql_quote(v) for v in _parse_dates(field, values)]
    return _parse_bools(field, values)


def _kql_filter(
    flt: Filter, fields: Mapping[str, FieldInfo], populated: Collection[str] | None
) -> str:
    info, family = _precheck(flt, fields, populated)
    name, op = flt.field, flt.op
    if op not in KQL_OPS:
        raise BuildError(
            f"Op '{op}' is not supported in a threshold rule (KQL wildcards are case-sensitive, "
            "the backtest is not); use eq/ne/gt/gte/lt/lte/exists/missing."
        )
    if op == "exists":
        return f"{name}: *"
    if op == "missing":
        return f"not {name}: *"
    if family == "string" and set(info.types) <= _TEXT_ONLY:
        raise BuildError(
            f"Field '{name}' is text-only; {op} needs a keyword field (e.g. a '.keyword' subfield)."
        )
    if family == "string" and op in _COMPARE:
        raise BuildError(f"Field '{name}' is a string; use eq/ne.")
    if family == "ip" and op not in ("eq", "ne"):
        raise BuildError(_IP_ONLY_EQ.format(f=name))
    if family == "date" and op not in _COMPARE:
        raise BuildError(f"Field '{name}' is a date; use gt/gte/lt/lte/exists/missing.")
    if family == "boolean" and op not in ("eq", "ne"):
        raise BuildError(f"Field '{name}' is boolean; use eq/ne with true or false.")
    lits = _kql_literals(family, name, flt.values)
    if op in _KQL_COMPARE:
        parts = [f"{name} {_KQL_COMPARE[op]} {x}" for x in lits]
        return parts[0] if len(parts) == 1 else "(" + " or ".join(parts) + ")"
    body = f"{name}: {lits[0] if len(lits) == 1 else '(' + ' or '.join(lits) + ')'}"
    return body if op == "eq" else f"not {body}"


def render_kql(
    dataset: str | None,
    filters: Sequence[Filter],
    fields: Mapping[str, FieldInfo],
    populated: Collection[str] | None = None,
) -> str:
    """KQL text (Kibana ``language: kuery``) for a dataset and AND-ed structured filters.

    Same field/type checks as the other renderers; only ops with an exact, case-sensitive KQL
    equivalent are accepted (no contains/starts_with/ends_with)."""
    if dataset is not None and not _DATASET_RE.match(dataset):
        raise BuildError(f"Invalid dataset '{dataset}'.")
    parts: list[str] = []
    if dataset is not None:
        parts.append(f'event.dataset: "{dataset}"')
    parts += [_kql_filter(f, fields, populated) for f in filters]
    if not parts:
        raise BuildError("At least one filter or a dataset is needed.")
    return " and ".join(parts)
