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
import re
from collections.abc import Collection, Mapping, Sequence
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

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
    #: several values = OR (for "ne": none of them)
    values: list[str] = Field(default_factory=list, max_length=20)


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


def _in_or_eq(field: str, literals: Sequence[str]) -> str:
    if len(literals) == 1:
        return f"{field} == {literals[0]}"
    return f"{field} IN ({', '.join(literals)})"


def _group(parts: Sequence[str]) -> str:
    return parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"


def _string_expr(f: str, op: str, values: Sequence[str]) -> str:
    if op in _COMPARE:
        raise BuildError(f"Field '{f}' is a string; use eq/ne/contains/starts_with/ends_with.")
    if op in ("eq", "ne"):
        lits = [_quote(v) for v in values]
        if op == "eq":
            return _in_or_eq(f, lits)
        neg = f"{f} != {lits[0]}" if len(lits) == 1 else f"NOT {f} IN ({', '.join(lits)})"
        return f"({f} IS NULL OR {neg})"
    tmpl = _LIKE_PATTERN[op]
    parts = [f"TO_LOWER({f}) LIKE {_quote(tmpl.format(_like_escape(v.lower())))}" for v in values]
    return _group(parts)


def _number_expr(f: str, op: str, values: Sequence[str]) -> str:
    if op in _LIKE_PATTERN:
        raise BuildError(f"Field '{f}' is numeric; use eq/ne/gt/gte/lt/lte.")
    nums: list[str] = []
    for v in values:
        try:
            nums.append(str(int(v.strip())))
        except ValueError:
            try:
                n = float(v.strip())
            except ValueError:
                raise BuildError(f"Field '{f}' is numeric; '{v}' is not a number.") from None
            if n != n or n in (float("inf"), float("-inf")):
                raise BuildError(f"Field '{f}' is numeric; '{v}' is not a finite number.") from None
            nums.append(repr(n))
    if op == "eq":
        return _in_or_eq(f, nums)
    if op == "ne":
        neg = f"{f} != {nums[0]}" if len(nums) == 1 else f"NOT {f} IN ({', '.join(nums)})"
        return f"({f} IS NULL OR {neg})"
    return _group([f"{f} {_COMPARE[op]} {n}" for n in nums])


def _ip_expr(f: str, op: str, values: Sequence[str]) -> str:
    if op not in ("eq", "ne"):
        raise BuildError(
            f"Field '{f}' is an ip; only eq/ne are supported. Use eq with a CIDR such as "
            "10.0.0.0/8 for ranges."
        )
    ips: list[str] = []
    nets: list[str] = []
    for v in values:
        v = v.strip()
        try:
            if "/" in v:
                ipaddress.ip_network(v, strict=False)
                nets.append(_quote(v))
            else:
                ipaddress.ip_address(v)
                ips.append(_quote(v))
        except ValueError:
            raise BuildError(
                f"Field '{f}' is an ip; '{v}' is not a valid IP or CIDR. Wildcards are not "
                "supported; use a CIDR such as 10.0.0.0/8."
            ) from None
    parts: list[str] = []
    if ips:
        parts.append(_in_or_eq(f, ips))
    if nets:
        parts.append(f"CIDR_MATCH({f}, {', '.join(nets)})")
    pos = _group(parts)
    return pos if op == "eq" else f"({f} IS NULL OR NOT {pos})"


def _date_expr(f: str, op: str, values: Sequence[str]) -> str:
    if op not in _COMPARE:
        raise BuildError(f"Field '{f}' is a date; use gt/gte/lt/lte/exists/missing.")
    parts: list[str] = []
    for v in values:
        try:
            dt = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
        except ValueError:
            raise BuildError(
                f"Field '{f}' is a date; '{v}' is not an ISO 8601 timestamp."
            ) from None
        if dt.tzinfo is None:
            raise BuildError(f"Date '{v}' needs a timezone, e.g. 2025-01-01T00:00:00Z.")
        parts.append(f"{f} {_COMPARE[op]} {_quote(v.strip())}")
    return _group(parts)


def _bool_expr(f: str, op: str, values: Sequence[str]) -> str:
    if op not in ("eq", "ne"):
        raise BuildError(f"Field '{f}' is boolean; use eq/ne with true or false.")
    lits: list[str] = []
    for v in values:
        if v.strip().lower() not in ("true", "false"):
            raise BuildError(f"Field '{f}' is boolean; value must be true or false.")
        lits.append(v.strip().lower())
    if op == "eq":
        return _group([f"{f} == {x}" for x in lits])
    return "(" + f"{f} IS NULL OR " + " AND ".join(f"{f} != {x}" for x in lits) + ")"


_RENDER = {
    "string": _string_expr,
    "number": _number_expr,
    "ip": _ip_expr,
    "date": _date_expr,
    "boolean": _bool_expr,
}


def _render_filter(
    flt: Filter, fields: Mapping[str, FieldInfo], populated: Collection[str] | None
) -> str:
    name = flt.field
    if name == "@timestamp":
        raise BuildError("Do not filter on @timestamp; the time window is applied automatically.")
    if name == "event.dataset":
        raise BuildError("Do not filter on event.dataset; use the dataset argument.")
    info = _check_field(name, fields, populated)
    if flt.op in ("exists", "missing"):
        if flt.values:
            raise BuildError(f"Op '{flt.op}' takes no values (field '{name}').")
        return f"{name} IS NOT NULL" if flt.op == "exists" else f"{name} IS NULL"
    if not flt.values:
        raise BuildError(f"Op '{flt.op}' on '{name}' needs at least one value.")
    return _RENDER[_family(name, info)](name, flt.op, flt.values)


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
    if not _DATASET_RE.match(dataset):
        raise BuildError(f"Invalid dataset '{dataset}'.")
    if len(filters) > MAX_FILTERS:
        raise BuildError(f"At most {MAX_FILTERS} filters are allowed.")
    if len(group_by) > MAX_GROUP_BY:
        raise BuildError(f"At most {MAX_GROUP_BY} group_by fields are allowed.")
    if len(show) > MAX_SHOW:
        raise BuildError(f"At most {MAX_SHOW} show fields are allowed.")
    if not 1 <= limit <= MAX_LIMIT:
        raise BuildError(f"limit must be between 1 and {MAX_LIMIT}.")

    conds = [f'event.dataset == "{dataset}"']
    conds += [_render_filter(f, fields, populated) for f in filters]
    head = f"FROM {source} | WHERE {' AND '.join(conds)}"

    if group_by:
        for g in group_by:
            fam = _family(g, _check_field(g, fields, populated))
            if fam == "date" or set(fields[g].types) <= _TEXT_ONLY:
                raise BuildError(f"Field '{g}' cannot be used in group_by (date or text-only).")
        order = "ASC" if rare else "DESC"
        return (
            f"{head} | STATS count = COUNT(*), first_seen = MIN(@timestamp), "
            f"last_seen = MAX(@timestamp) BY {', '.join(dict.fromkeys(group_by))} "
            f"| SORT count {order} | LIMIT {limit}"
        )

    for s in show:
        if s != "@timestamp":
            _check_field(s, fields, populated)
    cols = list(show) if show else [f.field for f in filters]
    keep = list(dict.fromkeys(["@timestamp", *cols]))
    return f"{head} | KEEP {', '.join(keep)} | SORT @timestamp DESC | LIMIT {limit}"
