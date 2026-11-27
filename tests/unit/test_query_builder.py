from __future__ import annotations

import pytest

from ogar.analytics.query_builder import BuildError, Filter, build_events_query
from ogar.backends.base import FieldInfo


def _f(name: str, *types: str) -> tuple[str, FieldInfo]:
    return name, FieldInfo(name=name, types=types)


FIELDS = dict(
    [
        _f("@timestamp", "date"),
        _f("event.dataset", "keyword"),
        _f("event.code", "keyword"),
        _f("event.duration", "long"),
        _f("event.ingested", "date"),
        _f("process.executable", "keyword"),
        _f("process.command_line", "keyword", "text"),
        _f("process.parent.pid", "long"),
        _f("process.pid", "long", "keyword"),
        _f("message", "text"),
        _f("source.ip", "ip"),
        _f("destination.ip", "ip"),
        _f("destination.port", "long"),
        _f("network.protocol", "keyword"),
        _f("network.transport", "keyword"),
        _f("network.bytes", "long"),
        _f("source.bytes", "long"),
        _f("host.name", "keyword"),
        _f("user_agent.original", "keyword"),
        _f("dns.answers.data", "keyword"),
        _f("dns.resolved_ip", "ip"),
        _f("tls.established", "boolean"),
        _f("labels", "flattened"),
        _f("geo", "object"),
        _f("weird", "unsupported"),
    ]
)
PFX = 'FROM logs-* | WHERE event.dataset == "x.y"'
SEP = "\x01"  # joins the values of a multi-valued field for LIKE


def build(filters: list[Filter] | None = None, **kw: object) -> str:
    return build_events_query(
        source="logs-*",
        dataset="x.y",
        filters=filters or [],
        fields=FIELDS,
        **kw,  # type: ignore[arg-type]
    )


def flt(field: str, op: str = "eq", *values: str) -> Filter:
    return Filter(field=field, op=op, values=list(values))  # type: ignore[arg-type]


def err(*args: object, **kw: object) -> str:
    with pytest.raises(BuildError) as ei:
        build(*args, **kw)  # type: ignore[arg-type]
    return str(ei.value)


def test_rows_default_columns() -> None:
    assert build([flt("event.code", "eq", "1")]) == (
        f'{PFX} AND MATCH(event.code, "1") | KEEP @timestamp, event.code '
        "| SORT @timestamp DESC | LIMIT 25"
    )


def test_rows_show_dedup_timestamp_first() -> None:
    q = build(
        [flt("host.name", "eq", "a")],
        show=["host.name", "@timestamp", "host.name"],
        limit=5,
    )
    assert q.endswith("| KEEP @timestamp, host.name | SORT @timestamp DESC | LIMIT 5")


def test_no_filters() -> None:
    assert build() == f"{PFX} | KEEP @timestamp | SORT @timestamp DESC | LIMIT 25"


def test_grouped_and_rare() -> None:
    stats = (
        "STATS count = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) "
        "BY host.name, network.protocol"
    )
    q = build(group_by=["host.name", "network.protocol"], limit=10)
    assert q == f"{PFX} | {stats} | SORT count DESC | LIMIT 10"
    assert build(group_by=["host.name", "network.protocol"], rare=True).endswith(
        "| SORT count ASC | LIMIT 25"
    )


def test_unknown_field_suggests_alias_and_populated_preferred() -> None:
    msg = err([flt("process.image", "eq", "x")])
    assert "Unknown field 'process.image'" in msg and "process.executable" in msg
    assert "event.code" in err([flt("EventID", "eq", "1")])
    assert "network.transport" in err([flt("protocol", "eq", "tcp")])
    assert "dns.answers.data" in err([flt("dns.answers", "eq", "x")])
    msg = err([flt("hostname", "eq", "x")], populated={"host.name"})
    assert "host.name" in msg


def test_suggestion_same_last_segment_and_close_match() -> None:
    assert "destination.port" in err([flt("dest.port", "eq", "1")])
    assert "process.pid" in err([flt("proces.pid", "eq", "1")])


def test_suggestions_capped_at_six() -> None:
    fields = dict(_f(f"a{i}.name", "keyword") for i in range(20))
    with pytest.raises(BuildError) as ei:
        build_events_query(
            source="s",
            dataset="d",
            filters=[flt("name")],
            fields=fields,
        )
    assert str(ei.value).count("a") >= 1
    assert len(str(ei.value).split("Did you mean: ")[1].split(", ")) <= 6


def test_unknown_in_group_by_and_show() -> None:
    assert "Unknown field 'nope'" in err(group_by=["nope"])
    assert "Unknown field 'nope'" in err(show=["nope"])


def test_not_populated_field_still_builds() -> None:
    q = build([flt("host.name", "eq", "a")], populated={"event.code"})
    assert 'MATCH(host.name, "a")' in q


def test_name_and_dataset_validation() -> None:
    assert "Invalid field name" in err([flt("a b", "eq", "1")])
    with pytest.raises(BuildError, match="Invalid dataset"):
        build_events_query(source="s", dataset='x" OR 1', filters=[], fields=FIELDS)


@pytest.mark.parametrize("name", ["labels", "geo", "weird", "process.pid"])
def test_unusable_types(name: str) -> None:
    assert "cannot be used in queries" in err([flt(name, "exists")])


def test_forbidden_filter_fields() -> None:
    assert "time window" in err([flt("@timestamp", "gt", "2025-01-01T00:00:00Z")])
    assert "dataset argument" in err([flt("event.dataset", "eq", "z")])


def test_string_eq_in_ne() -> None:
    assert 'MATCH(event.code, "1")' in build([flt("event.code", "eq", "1")])
    assert '(MATCH(event.code, "1") OR MATCH(event.code, "3"))' in build(
        [flt("event.code", "eq", "1", "3")]
    )
    assert 'NOT MATCH(host.name, "a")' in build([flt("host.name", "ne", "a")])
    assert 'NOT (MATCH(host.name, "a") OR MATCH(host.name, "b"))' in build(
        [flt("host.name", "ne", "a", "b")]
    )


def test_string_quoting() -> None:
    q = build([flt("host.name", "eq", 'a"b\\c')])
    assert r'MATCH(host.name, "a\"b\\c")' in q
    assert "control" in err([flt("host.name", "eq", "a\nb")])


def test_like_ops_lowercase_and_escape() -> None:
    joined = f'TO_LOWER(MV_CONCAT(process.executable, "{SEP}"))'
    q = build([flt("process.executable", "contains", "C:\\Temp")])
    assert f"{joined} LIKE " + r'"*c:\\\\temp*"' in q
    q = build([flt("process.executable", "starts_with", "A*B?")])
    assert (
        f"({joined} LIKE "
        + r'"a\\*b\\?*"'
        + f" OR {joined} LIKE "
        + (r'"*' + SEP + r'a\\*b\\?*"')
        + ")"
        in q
    )
    q = build([flt("process.executable", "ends_with", ".EXE")])
    assert f'({joined} LIKE "*.exe" OR {joined} LIKE "*.exe{SEP}*")' in q
    q = build([flt("process.executable", "contains", "a", "b")])
    assert f'({joined} LIKE "*a*" OR {joined} LIKE "*b*")' in q


def test_string_comparison_rejected() -> None:
    assert "string" in err([flt("host.name", "gt", "a")])


def test_values_required_and_exists() -> None:
    assert "at least one value" in err([flt("host.name", "eq")])
    assert "IS NOT NULL" in build([flt("host.name", "exists")])
    assert "host.name IS NULL" in build([flt("host.name", "missing")])
    assert "no values" in err([flt("host.name", "exists", "x")])


def test_number_rendering_and_errors() -> None:
    assert "MATCH(destination.port, 80)" in build([flt("destination.port", "eq", "80")])
    assert "(MATCH(destination.port, 80) OR MATCH(destination.port, 443))" in build(
        [flt("destination.port", "eq", "80", "443")]
    )
    assert "NOT MATCH(destination.port, 80)" in build([flt("destination.port", "ne", "80")])
    assert "MV_MAX(destination.port) >= 1024" in build([flt("destination.port", "gte", "1024")])
    assert "MV_MIN(event.duration) < 1.5" in build([flt("event.duration", "lt", "1.5")])
    assert "numeric" in err([flt("destination.port", "eq", "http")])
    assert "numeric" in err([flt("destination.port", "contains", "8")])
    assert "finite" in err([flt("destination.port", "eq", "nan")])


def test_ip_rendering() -> None:
    assert 'MATCH(source.ip, "1.2.3.4")' in build([flt("source.ip", "eq", "1.2.3.4")])
    assert 'MATCH(source.ip, "10.0.0.0/8")' in build([flt("source.ip", "eq", "10.0.0.0/8")])
    q = build([flt("source.ip", "eq", "10.0.0.0/8", "192.168.0.0/16")])
    assert '(MATCH(source.ip, "10.0.0.0/8") OR MATCH(source.ip, "192.168.0.0/16"))' in q
    q = build([flt("source.ip", "eq", "1.2.3.4", "10.0.0.0/8")])
    assert '(MATCH(source.ip, "1.2.3.4") OR MATCH(source.ip, "10.0.0.0/8"))' in q
    q = build([flt("source.ip", "ne", "10.0.0.0/8")])
    assert 'NOT MATCH(source.ip, "10.0.0.0/8")' in q


def test_ip_errors() -> None:
    for op in ("contains", "starts_with", "ends_with", "gt", "lt"):
        assert "10.0.0.0/8" in err([flt("source.ip", op, "10.0.0.1")])
    assert "10.0.0.0/8" in err([flt("source.ip", "eq", "10.10.1.*")])
    assert "not a valid IP" in err([flt("source.ip", "eq", "300.1.1.1")])
    assert "not a valid IP" in err([flt("source.ip", "eq", "10.0.0.0/99")])


def test_date_filters() -> None:
    q = build([flt("event.ingested", "gte", "2025-01-01T00:00:00Z")])
    assert 'MV_MAX(event.ingested) >= "2025-01-01T00:00:00Z"' in q
    assert "timezone" in err([flt("event.ingested", "gt", "2025-01-01T00:00:00")])
    assert "ISO 8601" in err([flt("event.ingested", "gt", "yesterday")])
    assert "date" in err([flt("event.ingested", "eq", "2025-01-01T00:00:00Z")])
    assert "IS NOT NULL" in build([flt("event.ingested", "exists")])


def test_boolean() -> None:
    assert "MATCH(tls.established, true)" in build([flt("tls.established", "eq", "TRUE")])
    assert "NOT MATCH(tls.established, false)" in build([flt("tls.established", "ne", "false")])
    assert "true or false" in err([flt("tls.established", "eq", "yes")])
    assert "boolean" in err([flt("tls.established", "contains", "t")])


def test_group_by_type_rules() -> None:
    assert "group_by" in err(group_by=["event.ingested"])
    assert "group_by" in err(group_by=["message"])
    assert "BY source.ip" in build(group_by=["source.ip"])
    assert "BY tls.established" in build(group_by=["tls.established"])
    assert "BY process.command_line" in build(group_by=["process.command_line"])


def test_limits() -> None:
    f = flt("host.name", "exists")
    assert "At most 8 filters" in err([f] * 9)
    assert "At most 3 group_by" in err(group_by=["host.name"] * 4)
    assert "At most 12 show" in err(show=["host.name"] * 13)
    assert "limit" in err(limit=0)
    assert "limit" in err(limit=101)


def test_filters_anded_in_order() -> None:
    q = build([flt("host.name", "eq", "a"), flt("event.code", "eq", "1")])
    assert 'AND MATCH(host.name, "a") AND MATCH(event.code, "1") |' in q


def test_multi_valued_semantics_forms() -> None:
    # text-typed fields are analysed: MATCH would compare tokens, so the old forms stay
    assert 'process.command_line == "x"' in build([flt("process.command_line", "eq", "x")])
    # keyword: any value of a multi-valued field, several values OR-ed
    q = build([flt("event.code", "eq", "a", "b")])
    assert '(MATCH(event.code, "a") OR MATCH(event.code, "b"))' in q
    # ranges look at the extreme value
    assert "MV_MAX(destination.port) > 5" in build([flt("destination.port", "gt", "5")])
    assert "MV_MIN(destination.port) < 5" in build([flt("destination.port", "lt", "5")])
    # ip: an address and a CIDR are both MATCH literals
    q = build([flt("source.ip", "eq", "1.2.3.4", "10.0.0.0/8")])
    assert q.count("MATCH(source.ip, ") == 2
    assert 'MATCH(source.ip, "1.2.3.4")' in q and 'MATCH(source.ip, "10.0.0.0/8")' in q
