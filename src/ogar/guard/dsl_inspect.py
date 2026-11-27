"""Allowlist inspection of OGAR's search envelope (``QueryLanguage.DSL``, ADR-015).

The envelope is produced by ``ogar.analytics.query_builder.render_dsl``; nothing an LLM writes
reaches this language. The guard still inspects every request, because the builder is not a
security boundary: whatever arrives here is checked key by key against an allowlist. Anything
not listed (scripts, runtime fields, joins, point-in-time, stored queries, index names inside
the body, other aggregations) is a policy violation, not a syntax error.

Returns the set of referenced field names, which the query service checks against field caps.
A search on an unmapped field silently matches nothing, so the field check is the only thing
standing between a typo and a false "no events".
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from ogar.guard.policy import PolicyViolation

MAX_TEXT_BYTES = 32_000
MAX_SIZE = 10_000
MAX_DEPTH = 6
MAX_CLAUSES = 64
MAX_VALUES = 64
MAX_COMPOSITE_SOURCES = 3
MAX_COMPOSITE_PAGE = 1000
MAX_BUCKET_LIMIT = 10_000

_FIELD_RE = re.compile(r"^[@A-Za-z_][A-Za-z0-9_.@\-]*$")
_SCALAR = (str, int, float, bool)

_TOP_KEYS = {"search", "buckets"}
_SEARCH_KEYS = {"query", "size", "_source", "fields", "sort", "track_total_hits", "aggs"}
_BOOL_KEYS = {"filter", "must", "must_not", "should", "minimum_should_match"}
_RANGE_KEYS = {"gt", "gte", "lt", "lte"}
_METRICS = {"min", "max"}


class DslSyntaxError(ValueError):
    """The text is not a well-formed envelope."""


@dataclass
class DslInfo:
    referenced_fields: set[str] = field(default_factory=set)
    #: "rows" | "groups" | "stats"
    shape: str = "rows"
    clauses: int = 0


def _deny(what: str) -> PolicyViolation:
    return PolicyViolation(f"search envelope: {what} is not on the allowlist")


def _obj(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise DslSyntaxError(f"{where} must be an object")
    return value


def _only(obj: dict[str, Any], allowed: set[str], where: str) -> None:
    extra = sorted(set(obj) - allowed)
    if extra:
        raise _deny(f"{where} key {extra[0]!r}")


#: metadata field naming the index a hit came from; allowed only in ``fields`` and never
#: reported as a document field (it needs no field_caps entry)
INDEX_META = "_index"


def _field(name: Any, info: DslInfo) -> str:
    if not isinstance(name, str) or not _FIELD_RE.match(name):
        raise DslSyntaxError(f"invalid field name {name!r}")
    if name == INDEX_META:
        raise _deny(f"{INDEX_META!r} outside the 'fields' list")
    info.referenced_fields.add(name)
    return name


def _scalar(value: Any, where: str) -> None:
    if not isinstance(value, _SCALAR):
        raise DslSyntaxError(f"{where}: value must be a string, number or boolean")
    if isinstance(value, str) and len(value) > 2048:
        raise DslSyntaxError(f"{where}: value too long")


def _single(body: Any, where: str) -> tuple[str, Any]:
    obj = _obj(body, where)
    if len(obj) != 1:
        raise DslSyntaxError(f"{where} must name exactly one field")
    return next(iter(obj.items()))


def _clause(node: Any, info: DslInfo, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise DslSyntaxError("query nested too deeply")
    kind, body = _single(node, "query clause")
    info.clauses += 1
    if info.clauses > MAX_CLAUSES:
        raise DslSyntaxError(f"more than {MAX_CLAUSES} query clauses")

    if kind == "match_all":
        if _obj(body, "match_all"):
            raise _deny("match_all options")
    elif kind == "bool":
        obj = _obj(body, "bool")
        _only(obj, _BOOL_KEYS, "bool")
        for key in ("filter", "must", "must_not", "should"):
            for child in _list(obj.get(key, []), f"bool.{key}"):
                _clause(child, info, depth + 1)
        msm = obj.get("minimum_should_match", 1)
        if isinstance(msm, bool) or not isinstance(msm, int):
            raise DslSyntaxError("minimum_should_match must be an integer")
    elif kind == "exists":
        obj = _obj(body, "exists")
        _only(obj, {"field"}, "exists")
        _field(obj.get("field"), info)
    elif kind == "terms":
        name, values = _single(body, "terms")
        _field(name, info)
        if isinstance(values, dict):  # terms lookup reads another index
            raise _deny("terms lookup")
        items = _list(values, "terms values")
        if not items or len(items) > MAX_VALUES:
            raise DslSyntaxError(f"terms needs 1..{MAX_VALUES} values")
        for v in items:
            _scalar(v, "terms")
    elif kind in ("term", "wildcard"):
        name, spec = _single(body, kind)
        _field(name, info)
        obj = _obj(spec, kind)
        _only(obj, {"value", "case_insensitive"}, kind)
        if "value" not in obj:
            raise DslSyntaxError(f"{kind} needs a value")
        _scalar(obj["value"], kind)
        if kind == "wildcard" and not isinstance(obj["value"], str):
            raise DslSyntaxError("wildcard value must be a string")
        if not isinstance(obj.get("case_insensitive", False), bool):
            raise DslSyntaxError("case_insensitive must be a boolean")
    elif kind == "range":
        name, spec = _single(body, "range")
        _field(name, info)
        obj = _obj(spec, "range")
        _only(obj, _RANGE_KEYS, "range")
        if not obj:
            raise DslSyntaxError("range needs a bound")
        for v in obj.values():
            _scalar(v, "range")
    else:
        raise _deny(f"query clause {kind!r}")


def _list(value: Any, where: str) -> list[Any]:
    if not isinstance(value, list):
        raise DslSyntaxError(f"{where} must be a list")
    return value


def _int(value: Any, where: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise DslSyntaxError(f"{where} must be an integer in {low}..{high}")
    return value


def _metric(name: str, body: Any, info: DslInfo) -> None:
    kind, spec = _single(body, f"aggregation {name!r}")
    if kind not in _METRICS:
        raise _deny(f"aggregation {kind!r}")
    obj = _obj(spec, kind)
    _only(obj, {"field"}, kind)
    _field(obj.get("field"), info)


def _aggs(aggs: dict[str, Any], info: DslInfo) -> list[str]:
    """Validate the aggregations; returns the composite source names (empty for stats)."""
    if not aggs:
        raise DslSyntaxError("aggs must not be empty")
    if "groups" not in aggs:
        for name, body in aggs.items():
            _metric(name, body, info)
        info.shape = "stats"
        return []
    if set(aggs) != {"groups"}:
        raise _deny("an aggregation next to 'groups'")
    groups = _obj(aggs["groups"], "groups")
    _only(groups, {"composite", "aggs"}, "groups")
    comp = _obj(groups.get("composite"), "composite")
    _only(comp, {"size", "sources"}, "composite")  # no "after": the backend pages by itself
    _int(comp.get("size"), "composite size", 1, MAX_COMPOSITE_PAGE)
    sources = _list(comp.get("sources"), "composite sources")
    if not 1 <= len(sources) <= MAX_COMPOSITE_SOURCES:
        raise DslSyntaxError(f"composite needs 1..{MAX_COMPOSITE_SOURCES} sources")
    names: list[str] = []
    for src in sources:
        name, spec = _single(src, "composite source")
        kind, terms = _single(spec, "composite source")
        if kind != "terms":
            raise _deny(f"composite source {kind!r}")
        obj = _obj(terms, "terms source")
        _only(obj, {"field", "missing_bucket"}, "terms source")
        _field(obj.get("field"), info)
        if not isinstance(obj.get("missing_bucket", False), bool):
            raise DslSyntaxError("missing_bucket must be a boolean")
        names.append(name)
    if len(set(names)) != len(names):
        raise DslSyntaxError("composite source names must be unique")
    for name, body in _obj(groups.get("aggs", {}), "groups.aggs").items():
        _metric(name, body, info)
    info.shape = "groups"
    return names


def inspect(text: str) -> DslInfo:
    """Parse and validate an envelope. Raises DslSyntaxError or PolicyViolation."""
    if len(text.encode()) > MAX_TEXT_BYTES:
        raise DslSyntaxError("search envelope too large")
    try:
        envelope = json.loads(text)
    except ValueError as exc:
        raise DslSyntaxError(f"not valid JSON: {exc}") from exc
    envelope = _obj(envelope, "envelope")
    _only(envelope, _TOP_KEYS, "envelope")
    search = _obj(envelope.get("search"), "search")
    _only(search, _SEARCH_KEYS, "search")

    info = DslInfo()
    _clause(search.get("query", {"match_all": {}}), info, 0)
    size = _int(search.get("size", 0), "size", 0, MAX_SIZE)
    if search.get("_source", False) is not False:
        raise _deny("_source (only false)")
    if not isinstance(search.get("track_total_hits", True), bool):
        raise DslSyntaxError("track_total_hits must be a boolean")

    for item in _list(search.get("fields", []), "fields"):
        if isinstance(item, dict):
            _only(item, {"field", "format"}, "fields entry")
            if not isinstance(item.get("format", ""), str):
                raise DslSyntaxError("fields format must be a string")
            item = item.get("field")
        if item == INDEX_META:
            continue
        name = _field(item, info)
        if "*" in name:
            raise _deny("a wildcard in fields")
    for item in _list(search.get("sort", []), "sort"):
        name, order = _single(item, "sort entry")
        _field(name, info)
        if order not in ("asc", "desc"):
            raise _deny("sort options other than asc/desc")

    sources: list[str] = []
    if "aggs" in search:
        if size != 0 or search.get("fields") or search.get("sort"):
            raise DslSyntaxError("a search with aggs must have size 0 and no fields or sort")
        sources = _aggs(_obj(search["aggs"], "aggs"), info)

    buckets = envelope.get("buckets")
    if (buckets is not None) != (info.shape == "groups"):
        raise DslSyntaxError("'buckets' is required with, and only with, a 'groups' aggregation")
    if buckets is not None:
        obj = _obj(buckets, "buckets")
        _only(obj, {"by", "order", "limit"}, "buckets")
        if obj.get("by") != sources:
            raise DslSyntaxError("buckets.by must list the composite sources in order")
        if obj.get("order") not in ("asc", "desc"):
            raise DslSyntaxError("buckets.order must be asc or desc")
        _int(obj.get("limit"), "buckets.limit", 1, MAX_BUCKET_LIMIT)
    return info
