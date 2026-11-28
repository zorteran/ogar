"""The alert sync of the first sieve against a real Elasticsearch: the grouped query and the
separate hours query (ADR-026) go through ``QueryService.run`` and the guard, and the number of
distinct active hours comes back per (signature, host)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import StaticPool

from ogar.agents.deps import Deps
from ogar.config import Settings
from ogar.db.models import Base, OperationRow
from ogar.db.session import make_session_factory
from ogar.domain.models import Actor, Limits, Operation, Scope
from ogar.evidence.store import FilesystemEvidenceStore
from ogar.hunt import alert_queue
from ogar.hunt.service import HuntService
from ogar.llm.client import ScriptedLLM
from ogar.services.query import QueryService
from tests.integration import es_fixture

pytestmark = pytest.mark.integration

START = datetime(2026, 1, 1, 0, 30, tzinfo=UTC)
RULE = "Suspicious PowerShell Command"


def _alert(at: datetime, host: str) -> dict[str, object]:
    return {
        "@timestamp": at.isoformat(),
        "kibana.alert.rule.name": RULE,
        "kibana.alert.severity": "high",
        "host.name": host,
    }


async def test_the_sync_counts_distinct_active_hours_per_group(tmp_path: Path) -> None:
    noisy = [
        _alert(START + timedelta(hours=h, minutes=m), "ws-noise") for h in range(14) for m in (0, 7)
    ]
    quiet = [_alert(START + timedelta(minutes=5), "ws-quiet")]
    docs = [*noisy, *quiet]
    async with es_fixture.seeded_elastic_backend({"logs-alerts-hours": docs}) as backend:
        engine = create_async_engine(
            "sqlite+aiosqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False}
        )
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        sessions = make_session_factory(engine)
        op = Operation(
            id=uuid.uuid4(),
            name="op-hours",
            classification="JAWNE",
            scope=Scope(
                index_patterns=["logs-*"],
                time_from=START - timedelta(days=1),
                time_to=START + timedelta(days=2),
                limits=Limits(max_queries_per_intent=10),
            ),
        )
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
        deps = Deps(
            settings=Settings(language="en", api={"auth": "none"}),
            sessions=sessions,
            llm=ScriptedLLM([]),
            hunt=HuntService(sessions),
            query=QueryService(sessions, backend, FilesystemEvidenceStore(tmp_path / "ev")),
        )
        result = await alert_queue.sync(
            deps, op, Actor(type="human", id="tester"), now=START + timedelta(days=1)
        )
        found = {g.props.entity: g.props for g in await alert_queue.list_groups(sessions, op)}
        await engine.dispose()
    assert not result.errors and not result.warnings, (result.errors, result.warnings)
    # one hours query per signature field present; other tests' indices in the shared
    # Elasticsearch container may add a second field
    assert result.hours_queries >= 1
    assert {"ws-noise", "ws-quiet"} <= set(found)
    assert (found["ws-noise"].count, found["ws-noise"].hours_active) == (28, 14)
    assert (found["ws-quiet"].count, found["ws-quiet"].hours_active) == (1, 1)
    # 28 alerts in 14 hours is background (20 / 12 by default); one alert is not
    assert found["ws-noise"].pretriage is not None
    assert found["ws-noise"].pretriage.disposition == "recurring"
    assert found["ws-quiet"].pretriage is not None
    assert found["ws-quiet"].pretriage.disposition == "to_triage"
