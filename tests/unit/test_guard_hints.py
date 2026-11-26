from __future__ import annotations

import pytest
from sqlalchemy import select

from ogar.agents import roles
from ogar.agents.deps import Deps
from ogar.agents.worker_tools import build_worker_tools
from ogar.db.models import QueryLedgerRow
from ogar.domain.models import Operation
from ogar.guard.hints import MAX_HINT_CHARS, repair_hint
from ogar.hunt.service import short
from tests.conftest import ANALYST

V = "rejected_validation"


def hint(reason: str, language: str = "esql", status: str = V) -> str:
    result = repair_hint(language, status, reason)
    assert result is not None, reason
    return result


@pytest.mark.parametrize("status", [V, "error"])
def test_enterprise_licence_refusal_is_not_a_query_error(status: str) -> None:
    h = hint(
        "dry-run failed: A valid Enterprise license is required to run ES|QL cross-cluster "
        "searches. License mode is [basic]",
        status=status,
    )
    assert "licence limit" in h and "not a query error" in h and "will not help" in h
    assert len(h) <= MAX_HINT_CHARS


def test_aggregate_outside_stats() -> None:
    h = hint("aggregate function [COUNT(*)] not allowed outside STATS command")
    assert "STATS n = COUNT(*) BY field" in h


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("COUNT_IF", "COUNT(CASE(cond, 1, null))"),
        ("COUNT_DISTINCT_IF", "COUNT_DISTINCT(CASE(cond, field, null))"),
        ("LEN", "LENGTH(s)"),
        ("STRLEN", "LENGTH(s)"),
        ("CONTAINS", 's LIKE "*x*"'),
        ("REGEXP", "RLIKE"),
        ("IF", "CASE(cond, a, b)"),
        ("ISNULL", "x IS NULL"),
        ("DATE_HISTOGRAM", "BUCKET(@timestamp, 1 hour)"),
        ("UNIQ", "COUNT_DISTINCT(x)"),
        ("SUBSTR", "SUBSTRING(s, start, len)"),
        ("LOWER", "TO_LOWER"),
    ],
)
def test_unknown_function_known_idioms(name: str, expected: str) -> None:
    assert expected in hint(f"Unknown function [{name}]")


def test_unknown_function_generic_with_es_suggestion() -> None:
    h = hint("line 1:30: Unknown function [FOO_BAR], did you mean any of [FLOOR, ROUND]?")
    assert "FOO_BAR is not an ES|QL function" in h and "FLOOR, ROUND" in h
    assert "ES suggests" not in hint("Unknown function [FOO_BAR]")


def test_type_conflicts() -> None:
    amb = hint(
        "Cannot use field [source.ip] due to ambiguities being mapped as [2] incompatible "
        "types: [ip, keyword] in [logs-a], [keyword] in [logs-b]"
    )
    assert "TO_STRING(source.ip)" in amb and "different types" in amb
    uns = hint("Cannot use field [x.y] with unsupported type [object]")
    assert "x.y" in uns and "find_fields" in uns


def test_unknown_column_does_not_duplicate_suggestions() -> None:
    h = hint("Unknown column [destination.prot] | fields not present in scope: destination.prot")
    assert "find_fields" in h and "did you mean" not in h
    assert "find_fields" in hint("unknown fields | fields not present in scope: a.b")


def test_grouping_rules() -> None:
    a = hint("cannot use an aggregate [COUNT(*)] for grouping")
    b = hint("cannot use grouping function [BUCKET(@timestamp, 1 hour)] outside of a STATS command")
    assert "BUCKET(@timestamp, 1 hour)" in a and "BUCKET(@timestamp, 1 hour)" in b


def test_dataset_used_as_index() -> None:
    reason = "index target 'zeek.dns' is outside the operation scope (allowed: filebeat-*, logs-*)"
    h = hint(reason, status="rejected_scope")
    assert 'FROM filebeat-*,logs-* | WHERE event.dataset == "zeek.dns"' in h
    assert repair_hint("eql", "rejected_scope", reason) is not None  # language independent
    for target in ("secret-hr", "logs-zeek*", "idx-2026.01.02", "a.b-2026"):
        other = f"index target '{target}' is outside the operation scope (allowed: logs-*)"
        assert repair_hint("esql", "rejected_scope", other) is None, target


def test_type_argument_rules() -> None:
    assert "TO_LONG" in hint(
        "argument of [port + 1] must be [numeric], found value [port] type [keyword]"
    )
    assert "TO_IP" in hint("[==] has arguments with incompatible types [ip] and [keyword]")


def test_like_pattern() -> None:
    assert "RLIKE" in hint("Invalid pattern for LIKE [[a-z]+]: bad wildcard")


def test_parse_errors() -> None:
    quote = hint("line 1:40: token recognition error at: '\"'")
    assert "double quotes" in quote and '"""' in quote
    for reason in ("line 1:5: mismatched input 'x' expecting {'|'}", "extraneous input ')'"):
        assert "syntax" in hint(reason)


def test_no_match_and_non_esql_and_non_rejections() -> None:
    assert repair_hint("esql", V, "something entirely different") is None
    assert repair_hint("esql", V, "") is None
    assert repair_hint("eql", V, "Unknown function [COUNT_IF]") is None
    assert repair_hint("ppl", V, "Unknown column [x]") is None
    assert repair_hint("esql", "ok", "Unknown column [x]") is None


def test_length_cap() -> None:
    h = hint("Unknown function [" + "X" * 500 + "], did you mean [" + "Y" * 500 + "]?")
    assert len(h) <= MAX_HINT_CHARS
    long_allowed = ", ".join(f"pattern-{i}-*" for i in range(100))
    h = hint(
        f"index target 'a.b' is outside the operation scope (allowed: {long_allowed})",
        status="rejected_scope",
    )
    assert len(h) <= MAX_HINT_CHARS


def test_first_match_wins() -> None:
    both = "Unknown function [COUNT_IF]; Unknown column [x]"
    assert "COUNT(CASE" in hint(both)
    scope_first = (
        "index target 'zeek.dns' is outside the operation scope (allowed: logs-*) "
        "Unknown function [IF]"
    )
    assert "dataset" in hint(scope_first, status="rejected_scope")


async def test_worker_tool_output_has_hint_but_ledger_keeps_raw_reason(
    deps: Deps, operation: Operation
) -> None:
    mission = await deps.hunt.create_mission(operation, title="m", input_text="x", actor=ANALYST)
    hyp_id, _ = await deps.hunt.add_hypothesis(
        mission.id, statement="h", technique_ids=[], data_sources=["zeek.connection"], actor=ANALYST
    )
    intent_id = await deps.hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="d", profile="network", actor=ANALYST
    )
    ctx = roles.WorkerContext(deps, operation, mission.id, intent_id)
    tools = {t.name: t for t in build_worker_tools(ctx, "network")}
    tool = tools["esql_query"]
    out = await tool.handler(tool.args(query="FROM zeek.connection | LIMIT 1"))
    assert "REJECTED:" in out and "\nHINT: " in out and "event.dataset" in out
    async with deps.sessions() as session:
        rows = (await session.execute(select(QueryLedgerRow))).scalars().all()
    assert rows and all("HINT" not in (r.reject_reason or "") for r in rows)
    assert (
        rows[-1].reject_reason is not None
        and "outside the operation scope" in rows[-1].reject_reason
    )
