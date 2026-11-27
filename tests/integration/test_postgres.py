"""Real Postgres: migrations apply, the audit log is append-only, the guard works on JSONB."""

from __future__ import annotations

import os
import uuid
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


async def test_finding_review_is_append_only_and_facts_have_a_status(
    pg_sessions: SessionFactory,
) -> None:
    from ogar.db.models import AssetFactRow, FindingReviewRow

    async with pg_sessions() as session, session.begin():
        session.add(
            FindingReviewRow(
                environment="default",
                operation_id=uuid.uuid4(),
                finding_key="content:abc",
                finding_title="t",
                verdict="benign",
                reason="r",
                reviewer="human:x",
                classification="JAWNE",
            )
        )
        session.add(
            AssetFactRow(
                environment="default",
                subject_kind="process",
                subject="inventory.ps1",
                role="other",
                statement="s",
                author_type="agent",
                author_id="reporter",
                classification="JAWNE",
                status="proposed",
                proposed_by="agent:reporter",
            )
        )
    for stmt in (update(FindingReviewRow).values(reason="tampered"), delete(FindingReviewRow)):
        async with pg_sessions() as session:
            with pytest.raises(DBAPIError, match="append-only"):
                await session.execute(stmt)
    async with pg_sessions() as session:
        with pytest.raises(DBAPIError, match="append-only"):
            await session.execute(text("TRUNCATE finding_review"))
    async with pg_sessions() as session:
        assert (await session.execute(select(FindingReviewRow.reason))).scalars().all() == ["r"]
        assert (await session.execute(select(AssetFactRow.status))).scalars().all() == ["proposed"]


async def test_migration_0008_downgrade_drops_proposals_instead_of_activating_them(
    pg_url: str, pg_sessions: SessionFactory
) -> None:
    import asyncio

    from ogar.db.models import AssetFactRow

    async def add(subject: str, status: str) -> None:
        async with pg_sessions() as session, session.begin():
            session.add(
                AssetFactRow(
                    environment="default",
                    subject_kind="host",
                    subject=subject,
                    role="other",
                    statement="s",
                    author_type="human",
                    author_id="x",
                    classification="JAWNE",
                    status=status,
                )
            )

    await add("kept", "active")
    await add("waiting", "proposed")
    await add("declined", "rejected")
    await asyncio.to_thread(migrate.downgrade, pg_url, "0007")
    async with pg_sessions() as session:
        left = (await session.execute(text("SELECT subject FROM asset_fact"))).scalars().all()
        assert left == ["kept"]
        tables = (
            (
                await session.execute(
                    text(
                        "SELECT table_name FROM information_schema.tables WHERE table_name = 'finding_review'"
                    )
                )
            )
            .scalars()
            .all()
        )
        assert tables == []
    await asyncio.to_thread(migrate.upgrade, pg_url)
    async with pg_sessions() as session:
        status = (await session.execute(text("SELECT status FROM asset_fact"))).scalars().all()
        assert status == ["active"]  # existing rows become active


async def test_mission_lease_excludes_another_process(
    pg_sessions: SessionFactory, pg_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The advisory lock, not the in-process guard: a second engine stands in for a second
    process, and the lock goes away with the connection that took it."""
    from ogar.hunt import lease

    mission = uuid.uuid4()
    other_engine = make_engine(pg_url)
    other = make_session_factory(other_engine)
    try:
        async with lease.mission_lease(pg_sessions, mission):
            monkeypatch.setattr(lease, "_local", set())  # "another process" knows nothing local
            with pytest.raises(lease.MissionBusyError, match="another process"):
                async with lease.mission_lease(other, mission):
                    pass
            async with lease.mission_lease(other, uuid.uuid4()):  # other missions stay free
                pass
        async with lease.mission_lease(other, mission):  # released: the other side may run
            pass
    finally:
        await other_engine.dispose()
