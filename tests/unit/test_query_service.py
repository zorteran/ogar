"""Guard pipeline end to end on the in-memory backend: the stage-0 DoD in miniature."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import timedelta

from sqlalchemy import select

from ogar.backends.base import BackendError, QueryLanguage, QueryRequest, QueryResult
from ogar.backends.memory import MemorySiemBackend
from ogar.db.models import AuditLogRow, EvidenceObjectRow, QueryLedgerRow
from ogar.db.session import SessionFactory
from ogar.domain.models import QueryContext, TimeRange
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.services.query import QueryService, QueryStatus
from tests.conftest import T0

ESQL = QueryLanguage.ESQL


async def _ledger(sessions: SessionFactory) -> list[QueryLedgerRow]:
    async with sessions() as session:
        return list((await session.execute(select(QueryLedgerRow))).scalars())


async def _audit(sessions: SessionFactory) -> list[AuditLogRow]:
    async with sessions() as session:
        return list((await session.execute(select(AuditLogRow))).scalars())


async def test_in_scope_query_lands_in_ledger_and_evidence(
    service: QueryService,
    ctx: QueryContext,
    sessions: SessionFactory,
    evidence_store: FilesystemEvidenceStore,
) -> None:
    out = await service.run(
        ctx,
        language=ESQL,
        text="FROM logs-zeek* | WHERE destination.port == 443 | KEEP source.ip, destination.ip",
    )
    assert out.status is QueryStatus.OK
    assert out.summary is not None and out.summary.row_count == 10
    dest = next(c for c in out.summary.columns if c.name == "destination.ip")
    assert dest.cardinality == 2 and dest.top[0][1] == 5

    (row,) = await _ledger(sessions)
    assert row.id == out.ledger_id
    assert (row.status, row.hit_count, row.backend, row.actor) == (
        "ok",
        10,
        "memory",
        "human:tester",
    )
    assert row.evidence_ref == out.evidence_ref

    raw = evidence_store.get(row.evidence_ref or "")
    assert hashlib.sha256(raw).hexdigest() == row.evidence_ref
    assert len(json.loads(raw)["rows"]) == 10
    async with sessions() as session:
        assert await session.get(EvidenceObjectRow, row.evidence_ref) is not None
    assert [a.action for a in await _audit(sessions)] == ["query.execute"]


async def test_out_of_scope_index_is_blocked_and_never_executed(
    service: QueryService, ctx: QueryContext, sessions: SessionFactory, backend: MemorySiemBackend
) -> None:
    for text in (
        "FROM secret-hr | LIMIT 5",
        "FROM logs-zeek*, secret-hr | LIMIT 5",
        "FROM * | LIMIT 5",
        "FROM logs-zeek* | LOOKUP JOIN secret-hr ON source.ip",
    ):
        out = await service.run(ctx, language=ESQL, text=text)
        assert out.status is QueryStatus.REJECTED_SCOPE, text
        assert out.summary is None and out.evidence_ref is None
    assert backend.executed == []
    rows = await _ledger(sessions)
    assert {r.status for r in rows} == {"rejected_scope"} and len(rows) == 4
    assert {a.action for a in await _audit(sessions)} == {"query.blocked"}


async def test_time_range_outside_operation_window_is_blocked(
    service: QueryService, ctx: QueryContext, backend: MemorySiemBackend
) -> None:
    out = await service.run(
        ctx,
        language=ESQL,
        text="FROM logs-zeek* | LIMIT 1",
        time_range=TimeRange(start=T0 - timedelta(days=90), end=T0),
    )
    assert out.status is QueryStatus.REJECTED_SCOPE
    assert backend.executed == []


async def test_time_window_is_imposed_by_the_program(
    service: QueryService, ctx: QueryContext
) -> None:
    out = await service.run(
        ctx,
        language=ESQL,
        text="FROM logs-zeek* | STATS n = COUNT(*)",
        time_range=TimeRange(start=T0, end=T0 + timedelta(minutes=4)),
    )
    assert out.summary is not None
    assert out.summary.samples == [{"n": 4}]


async def test_denied_commands_are_blocked(
    service: QueryService, ctx: QueryContext, backend: MemorySiemBackend
) -> None:
    for text in ("ROW a = 1", "SHOW INFO", "FROM logs-zeek* | ENRICH pol ON source.ip"):
        out = await service.run(ctx, language=ESQL, text=text)
        assert out.status is QueryStatus.REJECTED_POLICY, text
    assert backend.executed == []


async def test_unknown_field_is_rejected_with_suggestion(
    service: QueryService, ctx: QueryContext, backend: MemorySiemBackend
) -> None:
    out = await service.run(
        ctx, language=ESQL, text="FROM logs-zeek* | WHERE destination.prot == 443 | LIMIT 1"
    )
    assert out.status is QueryStatus.REJECTED_VALIDATION
    assert out.reason is not None and "destination.port" in out.reason
    assert backend.executed == []


async def test_unsupported_language_and_syntax_errors_are_validation_rejections(
    service: QueryService, ctx: QueryContext
) -> None:
    eql = await service.run(
        ctx, language=QueryLanguage.EQL, text="process where true", target="logs-endpoint*"
    )
    assert eql.status is QueryStatus.REJECTED_VALIDATION
    bad = await service.run(ctx, language=ESQL, text="FROM logs a b")
    assert bad.status is QueryStatus.REJECTED_VALIDATION


async def test_budget_per_intent(
    service: QueryService, ctx: QueryContext, backend: MemorySiemBackend
) -> None:
    intent_ctx = ctx.model_copy(update={"intent_id": uuid.uuid4()})
    statuses = [
        (await service.run(intent_ctx, language=ESQL, text="FROM logs-zeek* | LIMIT 1")).status
        for _ in range(4)
    ]
    assert statuses == [QueryStatus.OK] * 3 + [QueryStatus.REJECTED_BUDGET]
    assert len(backend.executed) == 3
    # another intent has its own budget
    other = ctx.model_copy(update={"intent_id": uuid.uuid4()})
    assert (await service.run(other, language=ESQL, text="FROM logs-zeek* | LIMIT 1")).ok


async def test_row_cap_and_truncation(service: QueryService, ctx: QueryContext) -> None:
    out = await service.run(ctx, language=ESQL, text="FROM logs-zeek*", max_rows=3)
    assert out.summary is not None
    assert out.summary.row_count == 3 and out.summary.truncated is True


async def test_window_wider_than_limit_is_a_budget_rejection(
    service: QueryService, ctx: QueryContext
) -> None:
    limits = ctx.operation.scope.limits.model_copy(update={"max_window_days": 1})
    scope = ctx.operation.scope.model_copy(update={"limits": limits})
    narrow = ctx.model_copy(update={"operation": ctx.operation.model_copy(update={"scope": scope})})
    out = await service.run(narrow, language=ESQL, text="FROM logs-zeek* | LIMIT 1")
    assert out.status is QueryStatus.REJECTED_BUDGET


async def test_backend_failure_is_recorded_as_error(
    sessions: SessionFactory,
    ctx: QueryContext,
    evidence_store: FilesystemEvidenceStore,
) -> None:
    class Flaky(MemorySiemBackend):
        async def execute(self, request: QueryRequest) -> QueryResult:
            raise BackendError("connection reset")

    from tests.conftest import sample_indices

    service = QueryService(sessions, Flaky(sample_indices()), evidence_store)
    out = await service.run(ctx, language=ESQL, text="FROM logs-zeek* | LIMIT 1")
    assert out.status is QueryStatus.ERROR and out.reason == "connection reset"
    (row,) = await _ledger(sessions)
    assert row.status == "error" and row.evidence_ref is None


async def test_memory_backend_match_and_not_match_see_every_value_of_a_list() -> None:
    backend = MemorySiemBackend(
        {
            "logs-x": [
                {"id": "multi", "event.type": ["connection", "end"]},
                {"id": "single", "event.type": "connection"},
            ]
        }
    )
    window = TimeRange(start=T0, end=T0 + timedelta(hours=1))

    async def ids(where: str) -> list[object]:
        text = f"FROM logs-x | WHERE {where} | KEEP id"
        out = await backend.execute(
            QueryRequest(language=QueryLanguage.ESQL, text=text, time_range=window)
        )
        return [r[0] for r in out.rows]

    assert await ids('MATCH(event.type, "end")') == ["multi"]
    assert await ids('NOT MATCH(event.type, "end")') == ["single"]
