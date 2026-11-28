"""SIEM warnings: parsed, classified, kept in the ledger, shown to the model, and a result with
dropped rows can neither refute nor be asked for again with the same mistake."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from sqlalchemy import select

from ogar.agents import roles
from ogar.analytics.render import render_outcome
from ogar.backends import search_envelope as envelope
from ogar.backends.base import QueryLanguage, QueryRequest, QueryResult
from ogar.backends.elastic.backend import ElasticBackend, parse_clusters
from ogar.backends.elastic.warnings import parse_warning_headers, response_warnings
from ogar.backends.memory import MemorySiemBackend
from ogar.backends.warnings import (
    MAX_WARNING_CHARS,
    MAX_WARNINGS,
    WarningCode,
    classify,
    clean_warnings,
    rows_may_be_missing,
)
from ogar.config import DEFAULT_SOURCE, ElasticConfig
from ogar.db.models import QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.domain.models import Operation, QueryContext, TimeRange
from ogar.guard import esql_inspect
from ogar.guard.multi_value import fields_in_expression
from ogar.guard.policy import SuspectQuery, check_esql_pitfalls
from ogar.hunt.service import HuntError, short
from ogar.services.query import QueryService, QueryStatus
from tests.conftest import ANALYST, T0

ESQL = QueryLanguage.ESQL

DROPPED = (
    '299 Elasticsearch-8.15.0-abc "evaluation of [event.action == \\"start\\"] failed, '
    'treating result as null. Only first 20 failures recorded."'
)
CAUSE = (
    '299 Elasticsearch-8.15.0-abc "java.lang.IllegalArgumentException: '
    'single-value function encountered multi-value"'
)


# ------------------------------------------------------------------ header parser


def test_parser_reads_quoted_escaped_texts() -> None:
    (text,) = parse_warning_headers([DROPPED])
    assert text == (
        'evaluation of [event.action == "start"] failed, treating result as null. '
        "Only first 20 failures recorded."
    )


def test_parser_reads_several_warnings_in_one_line_and_a_date() -> None:
    dated = f'{DROPPED} "Fri, 28 Nov 2026 10:00:00 GMT", {CAUSE}'
    texts = parse_warning_headers([dated])
    assert len(texts) == 2
    assert texts[0].startswith("evaluation of [event.action")
    assert texts[1] == (
        "java.lang.IllegalArgumentException: single-value function encountered multi-value"
    )


def test_parser_decodes_percent_escapes_and_dedups() -> None:
    value = '299 Elasticsearch-9.0.0 "caf%C3%A9 is deprecated"'
    assert parse_warning_headers([value, value]) == ["café is deprecated"]


def test_parser_ignores_garbage_and_bounds_output() -> None:
    assert parse_warning_headers(["", "not a warning header"]) == []
    many = [f'299 Elasticsearch-9.0.0 "w{i} {"x" * 500}"' for i in range(30)]
    out = parse_warning_headers(many)
    assert len(out) == MAX_WARNINGS and all(len(w) <= MAX_WARNING_CHARS for w in out)


def test_response_warnings_reads_every_warning_header_line() -> None:
    response = httpx.Response(200, headers=[("Warning", DROPPED), ("warning", CAUSE)], json={})
    assert len(response_warnings(response)) == 2


def test_clean_warnings_dedups_and_cuts() -> None:
    out = clean_warnings(["a", "a", "b" * 1000, ""])
    assert out[0] == "a" and len(out) == 2 and len(out[1]) == MAX_WARNING_CHARS


# ------------------------------------------------------------------ classifier


def test_classifier_maps_the_multi_value_family_to_rows_dropped() -> None:
    (first, second) = parse_warning_headers([DROPPED, CAUSE])
    hit = classify(first)
    assert hit is not None and hit.code is WarningCode.ROWS_DROPPED
    assert hit.expr == 'event.action == "start"'
    other = classify(second)
    assert other is not None and other.code is WarningCode.ROWS_DROPPED and other.expr is None
    assert classify("Line 1:3: deprecated function [X]") is None
    assert rows_may_be_missing([first]) and rows_may_be_missing([second])
    assert not rows_may_be_missing(["something else"]) and not rows_may_be_missing(None)


# ------------------------------------------------------------------ elastic transport


async def test_elastic_backend_returns_header_warnings() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers=[("Warning", DROPPED), ("Warning", CAUSE)],
            json={"columns": [{"name": "n", "type": "long"}], "values": []},
        )

    backend = ElasticBackend(
        ElasticConfig(url="https://es.test:9200"), es_transport=httpx.MockTransport(handler)
    )
    result = await backend.execute(
        QueryRequest(
            language=ESQL,
            text='FROM logs-* | WHERE event.action == "start"',
            time_range=TimeRange(start=T0, end=T0.replace(year=T0.year + 1)),
        )
    )
    assert result.rows == [] and rows_may_be_missing(result.warnings)
    assert len(result.warnings) == 2


async def test_search_envelope_reports_shard_failures_and_header_warnings() -> None:
    sent: list[dict[str, Any]] = []

    async def post(path: str, body: dict[str, Any], timeout_s: float) -> httpx.Response:
        sent.append(body)
        return httpx.Response(
            200,
            headers=[("Warning", '299 Elasticsearch-9.0.0 "something is deprecated"')],
            json={
                "took": 1,
                "_shards": {
                    "total": 5,
                    "failed": 2,
                    "failures": [{"reason": {"reason": "shard went away"}}],
                },
                "hits": {"total": {"value": 0}, "hits": []},
            },
        )

    request = QueryRequest(
        language=QueryLanguage.DSL,
        text='{"search": {"query": {"term": {"event.dataset": "x"}}, "fields": ["host.name"]}}',
        time_range=TimeRange(start=T0, end=T0.replace(year=T0.year + 1)),
        target="logs-*",
    )
    result = await envelope.execute(
        post,
        request,
        "@timestamp",
        clusters=parse_clusters,
        response_warnings=response_warnings,
    )
    assert result.warnings == [
        "something is deprecated",
        "2 of 5 shards failed: shard went away",
    ]


# ------------------------------------------------------------------ guard


@pytest.mark.parametrize(
    "query",
    [
        'FROM logs-* | WHERE event.action == "start"',
        'FROM logs-* | WHERE event.dataset == "endpoint.events.process" AND event.action == "start"',
        'FROM logs-* | WHERE event.type != "end"',
        'FROM logs-* | WHERE event.category IN ("process", "network")',
        'FROM logs-* | WHERE related.user LIKE "adm*"',
        'FROM logs-* | WHERE process.args RLIKE ".*-enc.*"',
        'FROM logs-* | WHERE "start" == event.action',
        'FROM logs-* | WHERE NOT event.type == "end"',
        'FROM logs-* | WHERE event.type NOT IN ("end")',
        'FROM logs-* | EVAL s = event.action == "start" | STATS n = COUNT(*) BY s',
        'FROM logs-* | WHERE `event.action` == "start"',
        'FROM logs-* | WHERE tags == "x" OR host.name == "a"',
        'FROM logs-* | WHERE host.ip == "10.0.0.5"',
    ],
)
def test_guard_refuses_comparison_on_multi_valued_field(query: str) -> None:
    with pytest.raises(SuspectQuery, match="can hold several values") as err:
        check_esql_pitfalls(esql_inspect.inspect(query))
    assert "MV_CONTAINS" in str(err.value) or "MV_CONCAT" in str(err.value)


def test_guard_message_names_field_and_rewrite() -> None:
    with pytest.raises(SuspectQuery) as err:
        check_esql_pitfalls(esql_inspect.inspect('FROM l | WHERE event.action == "start"'))
    assert str(err.value) == (
        "field event.action can hold several values: 'event.action == \"start\"' silently "
        'drops such rows. Write MV_CONTAINS(event.action, "start") or MATCH(event.action, '
        '"start"), or use find_events.'
    )


@pytest.mark.parametrize(
    "query",
    [
        'FROM logs-* | WHERE MV_CONTAINS(event.action, "start")',
        'FROM logs-* | WHERE MATCH(event.action, "start")',
        'FROM logs-* | WHERE NOT MATCH(event.type, "end")',
        'FROM logs-* | WHERE MV_FIRST(event.action) == "start"',
        "FROM logs-* | WHERE MV_COUNT(event.type) == 2",
        'FROM logs-* | WHERE MV_CONCAT(related.user, ",") LIKE "*adm*"',
        'FROM logs-* | MV_EXPAND event.action | WHERE event.action == "start"',
        'FROM logs-* | EVAL event.action = MV_FIRST(event.action) | WHERE event.action == "x"',
        'FROM logs-* | WHERE message == "event.action == \\"start\\""',
        'FROM logs-* | WHERE host.name == "event.type"',
        "FROM logs-* | WHERE event.action IS NOT NULL | STATS n = COUNT(*) BY event.action",
        'FROM logs-* | WHERE event.dataset == "x" AND source.ip == "10.0.0.1"',
        'FROM logs-* | WHERE event.action : "start"',
        'FROM logs-* | WHERE my.tags == "x"',
    ],
)
def test_guard_leaves_safe_forms_alone(query: str) -> None:
    check_esql_pitfalls(esql_inspect.inspect(query))


def test_learned_fields_extend_the_list() -> None:
    query = 'FROM l | WHERE custom.multi == "x"'
    check_esql_pitfalls(esql_inspect.inspect(query))
    with pytest.raises(SuspectQuery, match=r"custom\.multi"):
        check_esql_pitfalls(esql_inspect.inspect(query), {"custom.multi"})
    assert fields_in_expression('custom.multi == "x" AND event.action IN ("a")') == [
        "custom.multi",
        "event.action",
    ]
    assert fields_in_expression("((( broken") == []


# ------------------------------------------------------------------ service, ledger, tool text


async def _ledger_rows(sessions: SessionFactory) -> list[QueryLedgerRow]:
    async with sessions() as session:
        return list((await session.execute(select(QueryLedgerRow))).scalars())


async def test_warnings_reach_outcome_ledger_and_tool_text(
    service: QueryService, ctx: QueryContext, sessions: SessionFactory, backend: MemorySiemBackend
) -> None:
    backend.warn_rows_dropped()
    backend.warnings.append("Line 1:2: a harmless deprecation")
    out = await service.run(ctx, language=ESQL, text="FROM logs-zeek* | STATS n = COUNT(*)")
    assert out.status is QueryStatus.OK and out.rows_may_be_missing
    assert len(out.warnings) == 2
    (row,) = await _ledger_rows(sessions)
    assert row.warnings == out.warnings

    text = render_outcome(out)
    lines = text.splitlines()
    assert lines[0].startswith("ledger_id:")
    assert lines[1].startswith("WARNING: the SIEM skipped rows while evaluating this query")
    assert "INCOMPLETE and proves nothing about absence" in lines[1]
    assert "MV_CONTAINS(<field>" in lines[1]
    assert lines[2] == "SIEM warning: Line 1:2: a harmless deprecation"
    assert sum("treating result as null" in line for line in lines) == 0


async def test_clean_answer_has_no_warning_lines(
    service: QueryService, ctx: QueryContext, sessions: SessionFactory
) -> None:
    out = await service.run(ctx, language=ESQL, text="FROM logs-zeek* | STATS n = COUNT(*)")
    assert out.warnings == [] and not out.rows_may_be_missing
    assert "WARNING" not in render_outcome(out)
    (row,) = await _ledger_rows(sessions)
    assert row.warnings is None


async def test_guard_learns_a_field_from_a_warning(
    service: QueryService, ctx: QueryContext, backend: MemorySiemBackend
) -> None:
    backend.warn_rows_dropped('custom.multi == "x"')
    query = 'FROM logs-zeek* | WHERE source.ip == "10.0.0.5"'
    assert (await service.run(ctx, language=ESQL, text=query)).ok  # nothing multi-valued yet
    risky = 'FROM logs-zeek* | WHERE custom.multi == "x"'
    out = await service.run(ctx, language=ESQL, text=risky)
    assert out.status is QueryStatus.REJECTED_VALIDATION
    assert "custom.multi can hold several values" in (out.reason or "")


async def test_known_multi_valued_field_is_refused_before_the_backend(
    service: QueryService, ctx: QueryContext, backend: MemorySiemBackend
) -> None:
    out = await service.run(
        ctx, language=ESQL, text='FROM logs-* | WHERE event.action == "start" | LIMIT 5'
    )
    assert out.status is QueryStatus.REJECTED_VALIDATION
    assert out.reason is not None and out.reason.startswith("field event.action can hold several")
    assert backend.executed == []


# ------------------------------------------------------------------ hunt: no refutation


async def test_result_with_dropped_rows_cannot_refute(deps: Any, operation: Operation) -> None:
    hunt = deps.hunt
    mission = await hunt.create_mission(
        operation, title="t", input_text="Look for process starts.", actor=ANALYST
    )
    hyp_id, _ = await hunt.add_hypothesis(
        mission.id,
        statement="If X then Y",
        technique_ids=[],
        data_sources=["zeek.connection"],
        actor=ANALYST,
    )
    intent_id = await hunt.add_intent(
        mission.id, hypothesis_ref=short(hyp_id), description="d", profile="host", actor=ANALYST
    )
    wctx = roles.WorkerContext(deps, operation, mission.id, intent_id)
    deps.query.backend_of(DEFAULT_SOURCE).warn_rows_dropped()
    dropped = await wctx.esql("FROM logs-zeek* | STATS n = COUNT(*)")
    assert dropped.rows_may_be_missing

    with pytest.raises(HuntError, match="cannot refute anything") as err:
        await hunt.record_observation(
            mission.id,
            intent_id=intent_id,
            text="nothing",
            ledger_ref=short(dropped.ledger_id),
            stance="refutes",
            actor=ANALYST,
        )
    assert "Re-run the query correctly" in str(err.value)
    for stance in ("supports", "neutral"):
        await hunt.record_observation(
            mission.id,
            intent_id=intent_id,
            text="seen",
            ledger_ref=short(dropped.ledger_id),
            stance=stance,
            actor=ANALYST,
        )

    backend = deps.query.backend_of(DEFAULT_SOURCE)
    backend.warnings.clear()
    clean = await wctx.esql("FROM logs-zeek* | STATS n = COUNT(*)")
    await hunt.record_observation(
        mission.id,
        intent_id=intent_id,
        text="nothing",
        ledger_ref=short(clean.ledger_id),
        stance="refutes",
        actor=ANALYST,
    )


def test_memory_result_carries_the_hook_warnings() -> None:
    backend = MemorySiemBackend({})
    backend.warn_rows_dropped()
    assert backend.warnings == [
        'evaluation of [event.action == "start"] failed, treating result as null.'
    ]
    assert QueryResult(columns=[], rows=[], warnings=["a", "a"]).warnings == ["a"]
