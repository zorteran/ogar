from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import StaticPool

from ogar.backends.base import RuleInfo
from ogar.backends.memory import MemorySiemBackend
from ogar.db.models import Base, OperationRow
from ogar.db.session import SessionFactory, make_session_factory
from ogar.domain.models import Actor, Limits, Operation, QueryContext, Scope
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.services.query import QueryService

T0 = datetime(2026, 11, 1, tzinfo=UTC)
ANALYST = Actor(type="human", id="tester")


def ts(minutes: int) -> str:
    return (T0 + timedelta(minutes=minutes)).isoformat()


def sample_indices() -> dict[str, list[dict[str, Any]]]:
    zeek_conn = [
        {
            "@timestamp": ts(i),
            "event.dataset": "zeek.connection",
            "event.module": "zeek",
            "observer.name": "sonda-dmz",
            "observer.type": "ids",
            "source.ip": "10.0.0.5",
            "destination.ip": "203.0.113.7" if i % 2 else "198.51.100.9",
            "destination.port": 443,
            "network.community_id": f"1:abc{i}",
            "zeek.connection.state": "SF",
        }
        for i in range(10)
    ]
    suricata = [
        {
            "@timestamp": ts(i),
            "event.dataset": "suricata.eve",
            "event.module": "suricata",
            "observer.name": "sonda-dmz",
            "source.ip": "10.0.0.5",
            "network.community_id": "1:abc1",
            "suricata.eve.alert.signature": "ET TEST",
        }
        for i in range(3)
    ]
    endpoint = [
        {
            "@timestamp": ts(i),
            "event.dataset": "endpoint.events.process",
            "event.module": "endpoint",
            "host.os.type": "windows",
            "host.name": "ws-01",
            "process.name": "powershell.exe",
        }
        for i in range(4)
    ]
    return {
        "logs-zeek.connection-default": zeek_conn,
        "logs-suricata.eve-default": suricata,
        "logs-endpoint.events.process-default": endpoint,
        "secret-hr": [{"@timestamp": ts(0), "employee.salary": 1}],
    }


@pytest.fixture
def backend() -> MemorySiemBackend:
    return MemorySiemBackend(
        sample_indices(),
        rules=[
            RuleInfo(rule_id="r-1", name="Encoded PowerShell", technique_ids=["T1059.001"]),
            RuleInfo(rule_id="r-2", name="Bogus mapping", technique_ids=["T9999"]),
        ],
    )


@pytest.fixture
async def sessions() -> AsyncIterator[SessionFactory]:
    engine = create_async_engine(
        "sqlite+aiosqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield make_session_factory(engine)
    await engine.dispose()


def make_scope(**over: Any) -> Scope:
    base: dict[str, Any] = {
        "index_patterns": ["logs-*"],
        "time_from": T0 - timedelta(days=1),
        "time_to": T0 + timedelta(days=7),
        "limits": Limits(max_queries_per_intent=3),
    }
    return Scope(**(base | over))


@pytest.fixture
async def operation(sessions: SessionFactory) -> Operation:
    op = Operation(id=uuid.uuid4(), name="op-test", classification="JAWNE", scope=make_scope())
    async with sessions() as session, session.begin():
        session.add(
            OperationRow(
                id=op.id,
                name=op.name,
                phase=op.phase.value,
                classification=op.classification,
                scope=op.scope.model_dump(mode="json"),
            )
        )
    return op


@pytest.fixture
def ctx(operation: Operation) -> QueryContext:
    return QueryContext(operation=operation, actor=ANALYST)


@pytest.fixture
def evidence_store(tmp_path: Path) -> FilesystemEvidenceStore:
    return FilesystemEvidenceStore(tmp_path / "evidence")


@pytest.fixture
def service(
    sessions: SessionFactory, backend: MemorySiemBackend, evidence_store: FilesystemEvidenceStore
) -> QueryService:
    return QueryService(sessions, backend, evidence_store)


@pytest.fixture
async def deps(sessions: SessionFactory, operation: Operation, tmp_path: Path) -> Any:
    """Agent dependencies on the memory backend with discovery and the mini ATT&CK bundle."""
    from ogar.agents.deps import Deps
    from ogar.attack.stix_loader import load_bundle
    from ogar.config import Settings
    from ogar.discovery.job import run_discovery
    from ogar.domain.models import SYSTEM
    from ogar.hunt.service import HuntService
    from ogar.llm.client import ScriptedLLM
    from tests.helpers import BUNDLE, beacon_docs

    indices = sample_indices()
    indices["logs-zeek.connection-default"] += beacon_docs()
    backend = MemorySiemBackend(indices)
    async with sessions() as session, session.begin():
        await load_bundle(session, BUNDLE, classification="JAWNE", actor=SYSTEM)
    await run_discovery(sessions, backend, operation, actor=SYSTEM)
    return Deps(
        settings=Settings(language="en", api={"auth": "none"}),
        sessions=sessions,
        llm=ScriptedLLM([]),
        hunt=HuntService(sessions),
        query=QueryService(sessions, backend, FilesystemEvidenceStore(tmp_path / "ev")),
    )
