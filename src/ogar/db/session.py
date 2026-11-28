"""Async engine / session factory."""

from __future__ import annotations

import weakref

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

SessionFactory = async_sessionmaker[AsyncSession]

_lease_engines: weakref.WeakKeyDictionary[AsyncEngine, AsyncEngine] = weakref.WeakKeyDictionary()


def make_engine(url: str) -> AsyncEngine:
    return create_async_engine(url, pool_pre_ping=True)


def make_session_factory(engine: AsyncEngine) -> SessionFactory:
    return async_sessionmaker(engine, expire_on_commit=False)


def session_engine(sessions: SessionFactory) -> AsyncEngine | None:
    """The engine a session factory is bound to (``None`` when it is not bound to one)."""
    bind = sessions.kw.get("bind")
    return bind if isinstance(bind, AsyncEngine) else None


def lease_engine(sessions: SessionFactory) -> AsyncEngine | None:
    """A separate, pool-less engine for long-held connections (advisory-lock leases).

    Every lease pins one database connection for as long as a mission or a queue run lasts.
    ``NullPool`` opens a fresh connection per lease and closes it at the end, so leases never
    take a slot from the request pool (N running missions cannot starve ordinary sessions) and
    a connection that held a session lock is never handed to anybody else. Their number is
    bounded by the running missions/jobs, which the job registry already caps."""
    engine = session_engine(sessions)
    if engine is None:
        return None
    found = _lease_engines.get(engine)
    if found is None:
        found = create_async_engine(engine.url, poolclass=NullPool)
        _lease_engines[engine] = found
    return found
