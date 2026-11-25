from __future__ import annotations

from datetime import timedelta

import pytest
from pydantic import ValidationError

from ogar.domain.models import TimeRange
from ogar.guard import esql_inspect
from ogar.guard.policy import PolicyViolation, check_esql_policy
from ogar.guard.scope import ScopeViolation, check_targets, check_time_range, target_allowed
from tests.conftest import T0, make_scope


@pytest.mark.parametrize(
    ("target", "allowed", "expected"),
    [
        ("logs-zeek.conn-default", ["logs-*"], True),
        ("logs-zeek-*", ["logs-*"], True),
        ("logs-*", ["logs-zeek-*"], False),
        ("*", ["logs-*"], False),
        ("secret-hr", ["logs-*"], False),
        ("logs-a", ["logs-?"], False),  # `?` is literal, not a wildcard
        ("sonda1:logs-zeek-*", ["logs-*"], False),  # remote needs an explicit remote pattern
        ("sonda1:logs-zeek-*", ["sonda*:logs-*"], True),
        ("logs-x", ["sonda*:logs-*"], False),
        ("*:logs-x", ["sonda*:logs-*"], False),
    ],
)
def test_target_allowed(target: str, allowed: list[str], expected: bool) -> None:
    assert target_allowed(target, allowed) is expected


def test_check_targets_ignores_exclusions_but_needs_a_target() -> None:
    scope = make_scope()
    check_targets(["logs-*", "-logs-noisy-*"], scope)
    with pytest.raises(ScopeViolation):
        check_targets([], scope)
    with pytest.raises(ScopeViolation, match="outside the operation scope"):
        check_targets(["logs-a", "secret-hr"], scope)


def test_time_range_must_be_inside_operation_window() -> None:
    scope = make_scope()
    check_time_range(TimeRange(start=T0, end=T0 + timedelta(hours=1)), scope)
    with pytest.raises(ScopeViolation):
        check_time_range(TimeRange(start=T0 - timedelta(days=30), end=T0), scope)


@pytest.mark.parametrize("pattern", ["*", "_all", "*:*", "-logs-*", "a,b", ""])
def test_scope_rejects_overbroad_patterns(pattern: str) -> None:
    with pytest.raises(ValidationError):
        make_scope(index_patterns=[pattern])


def test_scope_requires_aware_ordered_window() -> None:
    with pytest.raises(ValidationError):
        make_scope(time_from=T0, time_to=T0 - timedelta(days=1))
    with pytest.raises(ValidationError):
        make_scope(time_from=T0.replace(tzinfo=None))


# ------------------------------------------------------------------ ES|QL inspection


def test_inspect_targets_fields_and_definitions() -> None:
    info = esql_inspect.inspect(
        """
        FROM logs-zeek-*, "sonda1:logs-suricata-*" METADATA _index // comment | DROP x
        | WHERE destination.port == 443 AND NOT source.ip IN ("10.0.0.1") /* a | b */
        | EVAL minutes = DATE_DIFF("minute", event.start, @timestamp), big = bytes::long > 5
        | STATS n = COUNT(*), last = MAX(@timestamp) BY source.ip, bucket = BUCKET(@timestamp, 1 hour)
        | WHERE n > 10 AND minutes < 5
        | RENAME source.ip AS src
        | SORT n DESC NULLS LAST
        | KEEP src, n, zeek.*
        | LIMIT 50
        """
    )
    assert info.targets == ["logs-zeek-*", "sonda1:logs-suricata-*"]
    assert [c.name for c in info.commands] == [
        "FROM", "WHERE", "EVAL", "STATS", "WHERE", "RENAME", "SORT", "KEEP", "LIMIT",
    ]  # fmt: skip
    assert info.referenced_fields == {
        "destination.port", "source.ip", "event.start", "@timestamp", "bytes",
    }  # fmt: skip
    assert {"minutes", "big", "n", "last", "bucket", "src"} <= info.defined_names


def test_inspect_dissect_and_grok_define_names() -> None:
    info = esql_inspect.inspect(
        'FROM logs-a | DISSECT message "%{verb} %{path}" '
        '| GROK url.original "%{IP:client_ip} (?<rest>.*)" | WHERE verb == "GET" AND rest != ""'
    )
    assert info.referenced_fields == {"message", "url.original"}


def test_inspect_lookup_join_target_is_scoped() -> None:
    info = esql_inspect.inspect("FROM logs-a | LOOKUP JOIN secret-hr ON user.name | LIMIT 1")
    assert info.targets == ["logs-a", "secret-hr"]
    assert "user.name" in info.referenced_fields


@pytest.mark.parametrize(
    "text",
    [
        "",
        "FROM",
        "FROM logs a",  # whitespace inside an index name
        "FROM <logs-{now/d}>",  # date math
        "FROM (FROM logs-a)",
        "FROM logs-a | LOOKUP JOIN x",
    ],
)
def test_inspect_rejects_malformed(text: str) -> None:
    with pytest.raises(esql_inspect.EsqlSyntaxError):
        esql_inspect.inspect(text)


@pytest.mark.parametrize(
    "text",
    [
        "ROW a = 1",
        "SHOW INFO",
        "FROM logs-a | ENRICH policy ON host.name",
        "FROM logs-a | FORK (WHERE a == 1) (WHERE a == 2)",
        "FROM logs-a | COMPLETION x",
        "EXPLAIN (FROM logs-a)",
    ],
)
def test_policy_is_an_allowlist(text: str) -> None:
    with pytest.raises((PolicyViolation, esql_inspect.EsqlSyntaxError)):
        check_esql_policy(esql_inspect.inspect(text))


def test_policy_accepts_ordinary_hunting_query() -> None:
    check_esql_policy(
        esql_inspect.inspect("FROM logs-a | WHERE a == 1 | STATS n = COUNT(*) BY b | SORT n DESC")
    )
