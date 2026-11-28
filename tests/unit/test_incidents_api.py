"""Incidents at read time: API shapes, summary counts, SITREP and mission report lines."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from ogar.agents.deps import Deps
from ogar.agents.reporter import render_report
from ogar.api.app import app
from ogar.db.models import GraphNodeRow, OperationRow
from ogar.dco import reports
from ogar.domain.models import Operation
from ogar.graphs.kinds import Graph
from ogar.hunt.service import short
from ogar.knowledge.models import AssetInput, AssetKind, Origin
from tests.conftest import ANALYST, make_scope

T0 = datetime(2026, 11, 20, 10, 0, tzinfo=UTC)
DUMP = ["ws-01", "C:\\Windows\\Temp\\lsass.dmp"]


@pytest.fixture
async def client(deps: Deps) -> AsyncIterator[httpx.AsyncClient]:
    app.state.deps = deps
    app.state.tasks = set()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://ogar.test"
    ) as http:
        yield http


async def add_finding(
    deps: Deps,
    operation: Operation,
    mission_id: uuid.UUID,
    title: str,
    *,
    techniques: list[str],
    entities: list[str],
    severity: str,
    at: datetime | None,
    age_s: int = 0,
) -> uuid.UUID:
    """A finding and its one observation, written straight to the graph (the incident logic
    only reads them)."""
    obs_id, finding_id = uuid.uuid4(), uuid.uuid4()
    data = {"rows": 1, "time_from": at.isoformat(), "time_to": at.isoformat()} if at else None
    when = T0 + timedelta(seconds=age_s)
    async with deps.sessions() as session, session.begin():
        for node_id, kind, props in (
            (
                obs_id,
                "observation",
                {
                    "text": f"obs of {title}",
                    "intent_id": "x",
                    "ledger_id": "x",
                    "evidence_ref": "e" * 64,
                    "stance": "supports",
                    "data": data,
                },
            ),
            (
                finding_id,
                "finding",
                {
                    "title": title,
                    "description": f"description of {title}",
                    "severity": severity,
                    "technique_ids": techniques,
                    "observation_ids": [str(obs_id)],
                    "entities": entities,
                },
            ),
        ):
            session.add(
                GraphNodeRow(
                    id=node_id,
                    graph=Graph.HUNT.value,
                    scope=str(mission_id),
                    mission_id=mission_id,
                    kind=kind,
                    dedup_key=str(node_id),
                    props=props,
                    classification="JAWNE",
                    created_by="agent:test",
                    created_at=when,
                    updated_at=when,
                )
            )
    return finding_id


class Seed:
    pass


async def seed(deps: Deps, operation: Operation) -> Seed:
    s = Seed()
    s.m1 = await deps.hunt.create_mission(operation, title="hunt A", input_text="a", actor=ANALYST)
    s.m2 = await deps.hunt.create_mission(
        operation, title="alert B", input_text="b", input_kind="alert", actor=ANALYST
    )
    other = Operation(id=uuid.uuid4(), name="op-other", classification="JAWNE", scope=make_scope())
    async with deps.sessions() as session, session.begin():
        session.add(
            OperationRow(
                id=other.id,
                name=other.name,
                phase=other.phase.value,
                classification=other.classification,
                scope=other.scope.model_dump(mode="json"),
            )
        )
    s.other = other
    s.m3 = await deps.hunt.create_mission(other, title="hunt C", input_text="c", actor=ANALYST)
    # the inventory knows ws-01 by its address: an IP in a finding is that host
    await deps.knowledge.upsert_assets(
        operation.environment,
        [AssetInput(kind=AssetKind.HOST, key="ws-01", ips=["192.0.2.10"])],
        actor=ANALYST,
        origin=Origin.DISCOVERY,
        source="test",
    )
    s.f1 = await add_finding(
        deps, operation, s.m1.id, "LSASS memory dump", techniques=["T1003.001"], entities=DUMP,
        severity="high", at=T0, age_s=1,
    )  # fmt: skip
    # the same event, other wording and entities, three minutes later
    s.f2 = await add_finding(
        deps, operation, s.m2.id, "Credential theft on ws-01", techniques=["T1003"],
        entities=["192.0.2.10", "lsass.dmp", "procdump.exe"], severity="critical",
        at=T0 + timedelta(minutes=3), age_s=2,
    )  # fmt: skip
    # same technique and host, another artifact: another incident
    s.f3 = await add_finding(
        deps, operation, s.m2.id, "Dump of SAM hive", techniques=["T1003.002"],
        entities=["ws-01", "sam.save"], severity="high", at=T0, age_s=3,
    )  # fmt: skip
    # no technique: never grouped
    s.f4 = await add_finding(
        deps, operation, s.m2.id, "Odd logon", techniques=[], entities=["ws-01"], severity="low",
        at=T0, age_s=4,
    )  # fmt: skip
    # the same event as f3 in another operation of the environment, and an Atomic-named account
    s.f5 = await add_finding(
        deps, other, s.m3.id, "SAM hive saved", techniques=["T1003.002"],
        entities=["ws-01", "sam.save"], severity="medium", at=T0 + timedelta(minutes=2), age_s=5,
    )  # fmt: skip
    s.f6 = await add_finding(
        deps, operation, s.m1.id, "Local account created", techniques=["T1136.001"],
        entities=["ws-01", "T1136.001_CMD"], severity="medium", at=T0, age_s=6,
    )  # fmt: skip
    return s


async def test_incidents_endpoint_summary_and_finding_fields(
    client: httpx.AsyncClient, deps: Deps, operation: Operation
) -> None:
    s = await seed(deps, operation)
    # an analyst rates ONE finding of the first incident: shown on the incident, not copied
    await deps.reviews.review_finding(
        operation, short(s.f1), verdict="confirmed", reason="real dump", actor=ANALYST
    )

    summary = (await client.get(f"/api/operations/{operation.id}/summary")).json()
    # the finding counts keep their meaning (all six findings of this operation's missions)
    assert summary["findings"] == {"critical": 1, "high": 2, "medium": 1, "low": 1}
    assert summary["incidents"] == {
        "total": 3,
        "by_severity": {"critical": 1, "high": 1, "medium": 1},
        "unreviewed": 2,
    }

    body = (await client.get(f"/api/operations/{operation.id}/incidents")).json()
    assert body["operation"] == operation.name and body["other_operations"] == ["op-other"]
    assert body["summary"] == summary["incidents"]
    dump = next(
        g for g in body["groups"] if {f["id"] for f in g["findings"]} == {str(s.f1), str(s.f2)}
    )
    assert dump["severity"] == "critical" and dump["hosts"] == ["ws-01"]
    assert dump["artifact"] == "lsass.dmp" and not dump["time_unknown"]
    assert dump["first_seen"] == T0.isoformat() and len(dump["missions"]) == 2
    assert dump["review"]["verdict"] == "confirmed" and dump["review"]["finding_id"] == str(s.f1)
    sam = next(g for g in body["groups"] if str(s.f3) in {f["id"] for f in g["findings"]})
    assert sorted(g["operation"] for g in sam["findings"]) == ["op-other", operation.name]
    assert sam["review"] is None
    assert [u["id"] for u in body["ungrouped"]] == [str(s.f4)]
    atomic = next(g for g in body["groups"] if str(s.f6) in {f["id"] for f in g["findings"]})
    assert atomic["emulation"]["traces"][0]["kind"] == "atomic_convention"
    assert atomic["emulation"]["traces"][0]["match"] == "T1136.001_CMD"

    findings = {
        n["id"]: n for n in (await client.get(f"/api/operations/{operation.id}/findings")).json()
    }
    f2 = findings[str(s.f2)]
    assert f2["incident"]["id"] == dump["incident_id"] and f2["incident"]["size"] == 2
    assert {m["id"] for m in f2["incident"]["missions"]} == {str(s.m1.id), str(s.m2.id)}
    assert f2["incident"]["first_seen"] and f2["incident"]["last_seen"]
    assert f2["review"] is None  # display only: no review was copied to the other member
    assert f2["incident"]["review"]["verdict"] == "confirmed"
    assert findings[str(s.f4)]["incident"] is None
    assert findings[str(s.f6)]["emulation_traces"][0]["match"] == "T1136.001_CMD"
    assert findings[str(s.f1)]["emulation_traces"] == []

    mission = (await client.get(f"/api/missions/{s.m2.id}")).json()
    nodes = {n["id"]: n for n in mission["nodes"] if n["kind"] == "finding"}
    assert nodes[str(s.f2)]["incident"]["size"] == 2
    assert nodes[str(s.f3)]["incident"]["size"] == 2  # counts the other operation's member
    assert nodes[str(s.f4)]["incident"] is None

    # the other operation sees the same group, with this operation's findings read-only
    other = (await client.get(f"/api/operations/{s.other.id}/incidents")).json()
    assert len(other["groups"]) == 1 and other["other_operations"] == [operation.name]
    assert (await client.get(f"/api/operations/{s.other.id}/summary")).json()["incidents"][
        "total"
    ] == 1


async def test_sitrep_final_and_mission_report_count_incidents(
    deps: Deps, operation: Operation
) -> None:
    s = await seed(deps, operation)
    text = await reports.sitrep(deps, operation, hours=24 * 365 * 5)
    assert (
        "**Incydenty:** 3 incydenty, w tym 1 krytyczny, 1 wysoki; łącznie 4 ustalenia w 2 misjach; "
        "ponadto 1 bez techniki ATT&CK (poza grupowaniem)" in text
    )
    # each incident once, its members underneath; the other operation's member is a note
    assert text.count("incydent `") == 3
    assert f"`{short(s.f1)}`" in text and f"`{short(s.f2)}`" in text
    assert "to samo zdarzenie w innych operacjach: 1 (op-other)" in text
    assert "Wygląda na ślad emulacji (konwencja Atomic Red Team): `T1136.001_CMD`" in text
    assert "Ustalenia bez techniki ATT&CK:" in text and "Odd logon" in text

    final = await reports.final_report(deps, operation)
    assert "**Incydenty:** 3 incydenty" in final

    report = await render_report(deps, operation, s.m2.id, "summary")
    assert "- same event: 2 findings in 2 missions, first seen 2026-11-20" in report
    assert "Looks like an emulation trace" not in report  # f6 belongs to the other mission
    first = await render_report(deps, operation, s.m1.id, "summary")
    assert "same event: 2 findings in 2 missions" in first
    assert "Looks like an emulation trace: `T1136.001_CMD` (Atomic Red Team convention)" in first
    assert "context, not a verdict" in first


async def test_report_line_is_in_polish_and_absent_for_a_single_mission(
    deps: Deps, operation: Operation
) -> None:
    s = await seed(deps, operation)
    deps.settings.language = "pl"
    report = await render_report(deps, operation, s.m2.id, "podsumowanie")
    assert "- to samo zdarzenie: 2 ustalenia w 2 misjach, pierwsze 2026-11-20" in report
    # f3 shares its incident with f5 (another operation's mission): a second line
    assert report.count("to samo zdarzenie") == 2
    only = await deps.hunt.create_mission(operation, title="lone", input_text="x", actor=ANALYST)
    await add_finding(
        deps, operation, only.id, "Lone", techniques=["T1059.001"], entities=["dc-01", "a.ps1"],
        severity="low", at=T0,
    )  # fmt: skip
    assert "to samo zdarzenie" not in await render_report(deps, operation, only.id, "x")


async def test_alert_triage_reason_names_the_incident_found_by_a_hunt(
    deps: Deps, operation: Operation
) -> None:
    from ogar.hunt.alert_queue import _same_incident_suffix

    s = await seed(deps, operation)
    suffix = await _same_incident_suffix(deps, operation, s.m2.id)
    assert suffix == f" — same incident as finding {short(s.f1)} in mission {short(s.m1.id)}"
    # the hunt's own mission has nothing earlier to point at except the alert mission's finding,
    # which is neither reviewed nor a hunt
    assert await _same_incident_suffix(deps, operation, s.m3.id) == ""
