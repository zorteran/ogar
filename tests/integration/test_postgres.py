"""Real Postgres: migrations apply, the audit log is append-only, the guard works on JSONB."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DBAPIError

from ogar.backends.base import QueryLanguage
from ogar.backends.memory import MemorySiemBackend
from ogar.config import ClassificationConfig
from ogar.db import migrate
from ogar.db.models import AuditLogRow, QueryLedgerRow
from ogar.db.session import SessionFactory, make_engine, make_session_factory
from ogar.discovery.job import run_discovery
from ogar.domain.models import QueryContext
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.services import operations
from ogar.services.query import QueryService, QueryStatus
from tests.conftest import ANALYST, make_scope, sample_indices

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def pg_url() -> Iterator[str]:
    if url := os.environ.get("OGAR_TEST_PG_URL"):
        yield url
        return
    from testcontainers.postgres import PostgresContainer

    with PostgresContainer("pgvector/pgvector:pg16", driver="asyncpg") as pg:
        yield pg.get_connection_url()


@pytest.fixture
async def pg_sessions(pg_url: str) -> AsyncIterator[SessionFactory]:
    engine = make_engine(pg_url)
    async with engine.begin() as conn:
        await conn.execute(text("DROP SCHEMA public CASCADE"))
        await conn.execute(text("CREATE SCHEMA public"))
    import asyncio

    await asyncio.to_thread(migrate.upgrade, pg_url)
    yield make_session_factory(engine)
    await engine.dispose()


async def test_migrated_schema_supports_the_full_flow(
    pg_sessions: SessionFactory, tmp_path: Path
) -> None:
    async with pg_sessions() as session, session.begin():
        op = await operations.create_operation(
            session,
            name="op-pg",
            scope=make_scope(),
            classification="JAWNE",
            classifications=ClassificationConfig(),
            actor=ANALYST,
        )
    backend = MemorySiemBackend(sample_indices())
    summary = await run_discovery(pg_sessions, backend, op, actor=ANALYST)
    assert summary.zeek_datasets == ["zeek.connection"]
    service = QueryService(pg_sessions, backend, FilesystemEvidenceStore(tmp_path))
    ctx = QueryContext(operation=op, actor=ANALYST)
    ok = await service.run(ctx, language=QueryLanguage.ESQL, text="FROM logs-zeek* | LIMIT 2")
    blocked = await service.run(ctx, language=QueryLanguage.ESQL, text="FROM secret-hr")
    assert (ok.status, blocked.status) == (QueryStatus.OK, QueryStatus.REJECTED_SCOPE)
    async with pg_sessions() as session:
        statuses = (await session.execute(select(QueryLedgerRow.status))).scalars().all()
        assert sorted(statuses) == ["ok", "ok", "rejected_scope"]


async def test_audit_log_is_append_only(pg_sessions: SessionFactory) -> None:
    async with pg_sessions() as session, session.begin():
        await operations.create_operation(
            session,
            name="op-audit",
            scope=make_scope(),
            classification="JAWNE",
            classifications=ClassificationConfig(),
            actor=ANALYST,
        )
    for stmt in (update(AuditLogRow).values(outcome="tampered"), delete(AuditLogRow)):
        async with pg_sessions() as session:
            with pytest.raises(DBAPIError, match="append-only"):
                await session.execute(stmt)
    async with pg_sessions() as session:
        with pytest.raises(DBAPIError, match="append-only"):
            await session.execute(text("TRUNCATE audit_log"))
    async with pg_sessions() as session:
        rows = (await session.execute(select(AuditLogRow.outcome))).scalars().all()
        assert rows == ["ok"]
