"""Real Postgres: mission / queue leases hold a session advisory lock on a dedicated connection
and always release it, even with a tiny request pool that churns underneath."""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import AsyncIterator, Iterator

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from ogar.db.session import SessionFactory, make_session_factory
from ogar.hunt.lease import MissionBusyError, QueueBusyError, mission_lease, queue_lease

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
async def small_pool(pg_url: str) -> AsyncIterator[tuple[AsyncEngine, SessionFactory]]:
    engine = create_async_engine(pg_url, pool_size=2, max_overflow=0, pool_timeout=10)
    yield engine, make_session_factory(engine)
    await engine.dispose()


async def _advisory_locks(pg_url: str) -> int:
    """Advisory locks held by anybody, seen from a fresh connection."""
    probe = create_async_engine(pg_url)
    try:
        async with probe.connect() as conn:
            found = await conn.scalar(
                text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'")
            )
    finally:
        await probe.dispose()
    return int(found or 0)


async def _churn(sessions: SessionFactory, n: int = 6) -> None:
    async def one() -> None:
        async with sessions() as session:
            await session.scalar(text("SELECT pg_sleep(0.02)"))

    await asyncio.gather(*(one() for _ in range(n)))


async def test_leases_leave_no_advisory_lock_with_a_tiny_pool(
    pg_url: str, small_pool: tuple[AsyncEngine, SessionFactory]
) -> None:
    _, sessions = small_pool
    for _ in range(20):
        async with mission_lease(sessions, uuid.uuid4()):
            await _churn(sessions)  # the 2-connection pool is reused while the lease is held
        async with queue_lease(sessions, uuid.uuid4()):
            await _churn(sessions)
    await _churn(sessions)
    assert await _advisory_locks(pg_url) == 0


async def test_a_second_lease_on_the_same_mission_is_busy_until_released(
    pg_url: str, small_pool: tuple[AsyncEngine, SessionFactory]
) -> None:
    _, sessions = small_pool
    mission = uuid.uuid4()
    async with mission_lease(sessions, mission):
        assert await _advisory_locks(pg_url) == 1
        with pytest.raises(MissionBusyError):
            async with mission_lease(sessions, mission):
                pytest.fail("a second driver got the lease")
    # the in-process guard is gone too: once released the mission can be leased again
    async with mission_lease(sessions, mission):
        pass
    assert await _advisory_locks(pg_url) == 0


async def test_the_database_lock_alone_excludes_another_process(
    pg_url: str, small_pool: tuple[AsyncEngine, SessionFactory]
) -> None:
    """A lease taken by another process (separate engine, empty in-process guard) is busy."""
    _, sessions = small_pool
    from ogar.hunt import lease

    mission = uuid.uuid4()
    other = make_session_factory(create_async_engine(pg_url))
    try:
        async with mission_lease(other, mission):
            lease._local.discard(mission)  # simulate a different process: no shared memory
            with pytest.raises(MissionBusyError, match="another process"):
                async with mission_lease(sessions, mission):
                    pytest.fail("the advisory lock did not exclude the second process")
            lease._local.add(mission)
    finally:
        bind = other.kw["bind"]
        await bind.dispose()
    assert await _advisory_locks(pg_url) == 0


async def test_a_failing_or_cancelled_lease_body_releases_the_lock(
    pg_url: str, small_pool: tuple[AsyncEngine, SessionFactory]
) -> None:
    _, sessions = small_pool
    mission = uuid.uuid4()
    for _ in range(5):
        with pytest.raises(RuntimeError):
            async with mission_lease(sessions, mission):
                await _churn(sessions)
                raise RuntimeError("body failed")
    assert await _advisory_locks(pg_url) == 0

    started = asyncio.Event()

    async def run() -> None:
        async with queue_lease(sessions, mission):
            started.set()
            await asyncio.sleep(60)

    for _ in range(5):
        started.clear()
        task = asyncio.create_task(run())
        await started.wait()
        assert await _advisory_locks(pg_url) == 1
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await _churn(sessions)
    assert await _advisory_locks(pg_url) == 0
    async with queue_lease(sessions, mission):  # and it can be taken again
        pass


async def test_leases_do_not_take_request_pool_slots(
    pg_url: str, small_pool: tuple[AsyncEngine, SessionFactory]
) -> None:
    """More concurrent leases than the pool holds, and ordinary sessions still get through."""
    _, sessions = small_pool
    ids = [uuid.uuid4() for _ in range(5)]

    async def hold(ident: uuid.UUID, release: asyncio.Event, ready: asyncio.Event) -> None:
        async with mission_lease(sessions, ident):
            ready.set()
            await release.wait()

    release = asyncio.Event()
    readies = [asyncio.Event() for _ in ids]
    tasks = [asyncio.create_task(hold(i, release, r)) for i, r in zip(ids, readies, strict=True)]
    try:
        await asyncio.wait_for(asyncio.gather(*(r.wait() for r in readies)), 20)
        await asyncio.wait_for(_churn(sessions), 20)  # pool_size=2, 5 leases held
        with pytest.raises(QueueBusyError):
            async with queue_lease(sessions, ids[0]), queue_lease(sessions, ids[0]):
                pass
    finally:
        release.set()
        await asyncio.gather(*tasks)
    assert await _advisory_locks(pg_url) == 0
