"""Minimal read-only HTTP API for stage 0 (health, operations, ledger)."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from sqlalchemy import select, text

from ogar.config import get_settings
from ogar.db.models import QueryLedgerRow
from ogar.db.session import SessionFactory, make_engine, make_session_factory
from ogar.domain.models import Operation
from ogar.services import operations


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    engine = make_engine(get_settings().database.url)
    app.state.sessions = make_session_factory(engine)
    yield
    await engine.dispose()


app = FastAPI(title="OGAR", lifespan=lifespan, docs_url=None, redoc_url=None)


def _sessions(request: Request) -> SessionFactory:
    sessions: SessionFactory = request.app.state.sessions
    return sessions


@app.get("/healthz")
async def healthz(request: Request) -> dict[str, str]:
    async with _sessions(request)() as session:
        await session.execute(text("SELECT 1"))
    return {"status": "ok"}


@app.get("/api/operations")
async def list_operations(request: Request) -> list[Operation]:
    async with _sessions(request)() as session:
        return await operations.list_operations(session)


@app.get("/api/operations/{operation_id}/ledger")
async def ledger(
    request: Request, operation_id: uuid.UUID, limit: int = 100
) -> list[dict[str, Any]]:
    async with _sessions(request)() as session:
        try:
            await operations.get_operation(session, operation_id)
        except operations.OperationNotFoundError as exc:
            raise HTTPException(status_code=404, detail="operation not found") from exc
        rows = (
            await session.execute(
                select(QueryLedgerRow)
                .where(QueryLedgerRow.operation_id == operation_id)
                .order_by(QueryLedgerRow.created_at.desc())
                .limit(min(limit, 1000))
            )
        ).scalars()
        return [
            {c.name: getattr(row, c.name) for c in QueryLedgerRow.__table__.columns} for row in rows
        ]
