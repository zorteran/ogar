"""render_kql: KQL text for Kibana threshold rules, written from structured filters."""

from __future__ import annotations

import pytest

from ogar.analytics.query_builder import BuildError, Filter, render_kql
from ogar.detection.models import ThresholdFilter
from tests.unit.test_query_builder import FIELDS


def flt(field: str, op: str = "eq", *values: str) -> Filter:
    return Filter(field=field, op=op, values=list(values))  # type: ignore[arg-type]


def kql(*filters: Filter, dataset: str | None = "x.y") -> str:
    return render_kql(dataset, list(filters), FIELDS)


def err(*filters: Filter, dataset: str | None = "x.y") -> str:
    with pytest.raises(BuildError) as exc:
        render_kql(dataset, list(filters), FIELDS)
    return str(exc.value)


def test_dataset_only_and_joined_with_and() -> None:
    assert kql() == 'event.dataset: "x.y"'
    assert kql(flt("host.name", "eq", "a"), dataset=None) == 'host.name: "a"'
    assert (
        kql(flt("destination.port", "eq", "23", "81"), flt("host.name", "ne", "a", "b"))
        == 'event.dataset: "x.y" and destination.port: (23 or 81) and not host.name: ("a" or "b")'
    )


def test_full_example() -> None:
    text = kql(
        flt("destination.port", "eq", "23", "81"),
        flt("source.ip", "ne", "10.0.0.0/8"),
        flt("network.bytes", "gt", "100"),
        flt("host.name", "exists"),
    )
    assert text == (
        'event.dataset: "x.y" and destination.port: (23 or 81) and not source.ip: "10.0.0.0/8"'
        " and network.bytes > 100 and host.name: *"
    )


def test_string_escaping_and_literal_wildcards() -> None:
    assert (
        kql(flt("host.name", "eq", 'a"b\\c')) == 'event.dataset: "x.y" and host.name: "a\\"b\\\\c"'
    )
    # inside quotes * is literal in KQL, and/or/not are plain text
    assert kql(flt("host.name", "eq", "x*", "and")).endswith('host.name: ("x*" or "and")')
    assert "control" in err(flt("host.name", "eq", "a\nb"))
    assert "control" in err(flt("host.name", "eq", "a\x00b"))


def test_numbers_are_bare_and_validated() -> None:
    assert kql(flt("destination.port", "eq", " 22 ")).endswith("destination.port: 22")
    assert kql(flt("event.duration", "lte", "1.5")).endswith("event.duration <= 1.5")
    assert kql(flt("destination.port", "ne", "22", "23")).endswith(
        "not destination.port: (22 or 23)"
    )
    assert kql(flt("destination.port", "gte", "1", "2")).endswith(
        "(destination.port >= 1 or destination.port >= 2)"
    )
    assert kql(flt("destination.port", "lt", "9")).endswith("destination.port < 9")
    assert "not a number" in err(flt("destination.port", "eq", "http"))
    assert "not a number" in err(flt("destination.port", "eq", "1 or 2"))


def test_ip_values_are_quoted_and_validated() -> None:
    assert kql(flt("source.ip", "eq", "1.2.3.4", "10.0.0.0/8")).endswith(
        'source.ip: ("1.2.3.4" or "10.0.0.0/8")'
    )
    assert "only eq/ne" in err(flt("source.ip", "gt", "1.2.3.4"))
    assert "not a valid IP" in err(flt("source.ip", "eq", "10.0.*"))


def test_boolean_and_date_fields() -> None:
    assert kql(flt("tls.established", "eq", "TRUE")).endswith("tls.established: true")
    assert kql(flt("tls.established", "ne", "false")).endswith("not tls.established: false")
    assert "true or false" in err(flt("tls.established", "eq", "yes"))
    assert "use eq/ne" in err(flt("tls.established", "gt", "1"))
    assert kql(flt("event.ingested", "gte", "2026-01-01T00:00:00Z")).endswith(
        'event.ingested >= "2026-01-01T00:00:00Z"'
    )
    assert "timezone" in err(flt("event.ingested", "gt", "2026-01-01T00:00:00"))
    assert "use gt/gte/lt/lte" in err(flt("event.ingested", "eq", "2026-01-01T00:00:00Z"))


def test_exists_and_missing() -> None:
    assert kql(flt("host.name", "exists")).endswith("and host.name: *")
    assert kql(flt("host.name", "missing")).endswith("and not host.name: *")
    assert "takes no values" in err(flt("host.name", "exists", "x"))
    assert "needs at least one value" in err(flt("host.name", "eq"))


def test_text_and_wildcard_ops_are_refused() -> None:
    for op in ("contains", "starts_with", "ends_with"):
        assert "not supported in a threshold rule" in err(flt("host.name", op, "x"))
    assert "text-only" in err(flt("message", "eq", "x"))
    assert kql(flt("message", "exists")).endswith("message: *")  # no value compared
    assert "use eq/ne" in err(flt("host.name", "gt", "x"))


def test_field_and_dataset_checks() -> None:
    assert "Unknown field" in err(flt("hostname", "eq", "x"))
    assert "Did you mean" in err(flt("hostname", "eq", "x"))
    assert "Invalid field name" in err(flt("host name", "eq", "x"))
    assert "@timestamp" in err(flt("@timestamp", "gt", "2026-01-01T00:00:00Z"))
    assert "event.dataset" in err(flt("event.dataset", "eq", "x"))
    assert "cannot be used" in err(flt("weird", "eq", "x"))
    assert "conflicting types" in err(flt("process.pid", "eq", "1"))
    assert "Invalid dataset" in err(dataset='x" or y')
    assert "At least one" in err(dataset=None)


def test_threshold_filter_model_rejects_text_ops_clearly() -> None:
    with pytest.raises(ValueError, match="case-sensitive"):
        ThresholdFilter(field="host.name", op="contains", values=["x"])
    assert ThresholdFilter(field="host.name", op="missing").op == "missing"
